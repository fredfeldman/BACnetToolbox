using System.Globalization;

namespace BACnetToolbox.Project.Capture;

/// <summary>Where captured packets go: one PCAPNG file, or a rolling set of them.</summary>
public interface IPacketWriter : IDisposable, IAsyncDisposable
{
    long Packets { get; }

    void WritePacket(DateTime timestampUtc, ReadOnlySpan<byte> data, PacketMarks flags = PacketMarks.Inbound, string? comment = null);
}

public static class PacketLog
{
    /// <summary>One file, or with <paramref name="rotateMegabytes"/> a rolling log of at most <paramref name="keepFiles"/> files of that size.</summary>
    public static IPacketWriter Create(string path, ushort linkType, string interfaceName, string? description = null, ulong? bitsPerSecond = null, double? rotateMegabytes = null, int keepFiles = 10) =>
        rotateMegabytes is { } mb
            ? new RollingPcapNgWriter(path, linkType, interfaceName, (long)(mb * 1024 * 1024), keepFiles, description, bitsPerSecond)
            : PcapNgWriter.Create(path, linkType, interfaceName, description, bitsPerSecond);

    /// <summary>
    /// <paramref name="path"/> if no file is there yet, otherwise the first free "name (2).pcapng", "name (3).pcapng" …,
    /// so a new capture never replaces an earlier one. (A rolling log numbers its own files and needs no new name.)
    /// </summary>
    public static string FreePath(string path)
    {
        if (!File.Exists(path))
        {
            return path;
        }

        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        var stem = Path.GetFileNameWithoutExtension(path);
        var extension = Path.GetExtension(path);
        for (var n = 2; ; n++)
        {
            var candidate = Path.Combine(folder, string.Create(CultureInfo.InvariantCulture, $"{stem} ({n}){extension}"));
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }
    }

    /// <summary>What the log is saved as, for messages: the file, or the rolling pattern.</summary>
    public static string Describe(IPacketWriter writer, string path) => writer is RollingPcapNgWriter r
        ? $"{Path.Combine(Path.GetDirectoryName(Path.GetFullPath(path))!, Path.GetFileNameWithoutExtension(path))}-NNNN.pcapng ({r.Files.Count} file(s), now {Path.GetFileName(r.CurrentPath)})"
        : path;
}

/// <summary>
/// A traffic log to disk with size limits [PLAN §3.11]: PCAPNG files of at most <c>maxBytes</c> each, named
/// <c>name-0001.pcapng</c>, <c>name-0002.pcapng</c> …; when there are more than <c>keepFiles</c>, the oldest is
/// deleted. Each file is complete on its own and opens in Wireshark or the analyzers.
/// </summary>
public sealed class RollingPcapNgWriter : IPacketWriter
{
    private readonly string _folder;
    private readonly string _stem;
    private readonly ushort _linkType;
    private readonly string _interfaceName;
    private readonly string? _description;
    private readonly ulong? _bitsPerSecond;
    private readonly long _maxBytes;
    private readonly int _keepFiles;
    private readonly Queue<string> _files = new();
    private readonly object _lock = new();
    private FileStream? _stream;
    private PcapNgWriter? _writer;
    private int _index;

    /// <param name="path">Base path, e.g. <c>D:\logs\site.pcapng</c>; files become <c>site-0001.pcapng</c> and so on.</param>
    public RollingPcapNgWriter(string path, ushort linkType, string interfaceName, long maxBytes, int keepFiles, string? description = null, ulong? bitsPerSecond = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxBytes, 4096);
        ArgumentOutOfRangeException.ThrowIfLessThan(keepFiles, 1);
        var full = Path.GetFullPath(path);
        _folder = Path.GetDirectoryName(full)!;
        _stem = Path.GetFileNameWithoutExtension(full);
        _linkType = linkType;
        _interfaceName = interfaceName;
        _description = description;
        _bitsPerSecond = bitsPerSecond;
        _maxBytes = maxBytes;
        _keepFiles = keepFiles;
        Directory.CreateDirectory(_folder);

        // Carry on numbering after files left by an earlier run, and count them against the limit.
        foreach (var f in Directory.GetFiles(_folder, _stem + "-*.pcapng").Where(f => NumberOf(f) is not null).OrderBy(f => NumberOf(f)))
        {
            _files.Enqueue(f);
            _index = Math.Max(_index, NumberOf(f)!.Value);
        }

        Open();
    }

    /// <summary>The file being written.</summary>
    public string CurrentPath { get; private set; } = "";

    public long Packets { get; private set; }

    /// <summary>Files on disk now, oldest first.</summary>
    public IReadOnlyList<string> Files
    {
        get
        {
            lock (_lock)
            {
                return [.. _files];
            }
        }
    }

    public void WritePacket(DateTime timestampUtc, ReadOnlySpan<byte> data, PacketMarks flags = PacketMarks.Inbound, string? comment = null)
    {
        lock (_lock)
        {
            ObjectDisposedException.ThrowIf(_writer is null, this);
            if (_stream!.Length > 0 && _stream.Length + data.Length + 64 > _maxBytes && Packets > 0)
            {
                Close();
                Open();
            }

            _writer!.WritePacket(timestampUtc, data, flags, comment);
            Packets++;
        }
    }

    private int? NumberOf(string file)
    {
        var name = Path.GetFileNameWithoutExtension(file);
        return name.Length == _stem.Length + 5 && name[_stem.Length] == '-'
            && int.TryParse(name.AsSpan(_stem.Length + 1), NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
    }

    private void Open()
    {
        _index = _index >= 9999 ? 1 : _index + 1;
        CurrentPath = Path.Combine(_folder, string.Create(CultureInfo.InvariantCulture, $"{_stem}-{_index:0000}.pcapng"));
        _stream = new FileStream(CurrentPath, FileMode.Create, FileAccess.Write, FileShare.Read);
        _writer = new PcapNgWriter(_stream, _linkType, _interfaceName, _description, _bitsPerSecond, leaveOpen: true);
        _files.Enqueue(CurrentPath);
        while (_files.Count > _keepFiles)
        {
            var old = _files.Dequeue();
            try
            {
                File.Delete(old);
            }
            catch (IOException)
            {
                // Open in another program: leave it.
            }
        }
    }

    private void Close()
    {
        _writer?.Dispose();
        _stream?.Dispose();
        _writer = null;
        _stream = null;
    }

    public void Dispose()
    {
        lock (_lock)
        {
            Close();
        }
    }

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }
}
