using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Project.Capture;

/// <summary>
/// Raw serial log (<c>.bactbraw</c>): every chunk of line octets exactly as read, with its timestamp and the
/// UART errors, so a real trunk (noise and broken frames included) can be replayed through the analyzer.
/// Layout: "BACTBRAW", u16 version, u8 timestamp source, i32 baud, i64 start (UTC ticks), then records of
/// i64 nanoseconds since start, i32 line errors, i32 length, octets. All little-endian.
/// </summary>
public sealed class OctetLogWriter : IAsyncDisposable
{
    private static readonly byte[] Magic = "BACTBRAW"u8.ToArray();
    private readonly Stream _stream;
    private readonly CaptureClock _clock;

    public OctetLogWriter(string path, int baudRate, TimestampSource source, CaptureClock clock)
    {
        _stream = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
        _clock = clock;
        var header = new byte[8 + 2 + 1 + 4 + 8];
        Magic.CopyTo(header, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(8), 1);
        header[10] = (byte)source;
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(11), baudRate);
        BinaryPrimitives.WriteInt64LittleEndian(header.AsSpan(15), clock.AnchorUtc.Ticks);
        _stream.Write(header);
    }

    public void Write(SerialChunk chunk)
    {
        var record = new byte[16 + chunk.Octets.Length];
        var ns = (long)((chunk.Timestamp - _clock.AnchorTimestamp) * (1e9 / Stopwatch.Frequency));
        BinaryPrimitives.WriteInt64LittleEndian(record, ns);
        BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(8), (int)chunk.Errors);
        BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(12), chunk.Octets.Length);
        chunk.Octets.CopyTo(record, 16);
        _stream.Write(record);
    }

    public ValueTask DisposeAsync() => _stream.DisposeAsync();

    internal static ReadOnlySpan<byte> MagicBytes => Magic;
}

/// <summary>Replays a <c>.bactbraw</c> log as an octet source, as fast as possible or in real time.</summary>
public sealed class OctetLogSource : IOctetSource
{
    private readonly string _path;
    private readonly bool _realTime;

    private OctetLogSource(string path, int baud, TimestampSource source, DateTime startUtc, bool realTime)
    {
        _path = path;
        BaudRate = baud;
        TimestampSource = source;
        StartUtc = startUtc;
        _realTime = realTime;
        Clock = new CaptureClock(startUtc, 0);
    }

    public static OctetLogSource Open(string path, bool realTime = false)
    {
        using var stream = File.OpenRead(path);
        var header = new byte[23];
        stream.ReadExactly(header);
        if (!header.AsSpan(0, 8).SequenceEqual(OctetLogWriter.MagicBytes))
        {
            throw new InvalidDataException($"{path} is not a BACnet Tool Box raw serial log.");
        }

        return new OctetLogSource(path, BinaryPrimitives.ReadInt32LittleEndian(header.AsSpan(11)), (TimestampSource)header[10], new DateTime(BinaryPrimitives.ReadInt64LittleEndian(header.AsSpan(15)), DateTimeKind.Utc), realTime);
    }

    public static bool IsOctetLog(string path)
    {
        using var stream = File.OpenRead(path);
        var magic = new byte[8];
        return stream.ReadAtLeast(magic, 8, throwOnEndOfStream: false) == 8 && magic.AsSpan().SequenceEqual(OctetLogWriter.MagicBytes);
    }

    public string Name => $"{Path.GetFileName(_path)} @ {BaudRate}";

    public int BaudRate { get; }

    public TimestampSource TimestampSource { get; }

    public DateTime StartUtc { get; }

    /// <summary>Replayed timestamps count from 0 at <see cref="StartUtc"/>.</summary>
    public CaptureClock Clock { get; }

    public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(_path);
        stream.Position = 23;
        var head = new byte[16];
        var started = Stopwatch.GetTimestamp();
        while (await stream.ReadAtLeastAsync(head, 16, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false) == 16)
        {
            var ns = BinaryPrimitives.ReadInt64LittleEndian(head);
            var errors = (SerialLineErrors)BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(8));
            var octets = new byte[BinaryPrimitives.ReadInt32LittleEndian(head.AsSpan(12))];
            await stream.ReadExactlyAsync(octets, cancellationToken).ConfigureAwait(false);
            var timestamp = (long)(ns * (Stopwatch.Frequency / 1e9));
            if (_realTime)
            {
                var wait = Stopwatch.GetElapsedTime(started, started + timestamp) - Stopwatch.GetElapsedTime(started);
                if (wait > TimeSpan.Zero)
                {
                    await Task.Delay(wait, cancellationToken).ConfigureAwait(false);
                }
            }

            yield return new SerialChunk(octets, timestamp, errors);
        }
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
