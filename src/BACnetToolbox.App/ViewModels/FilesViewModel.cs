using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One File object on the selected device.</summary>
public sealed record FileRow(ObjectIdentifier Id, string Name, string Access, string Size, string FileType, bool ReadOnly, bool Configuration)
{
    public string Object => Id.ToString();

    public string Flags => string.Join(", ", new[] { ReadOnly ? "read-only" : null, Configuration ? "configuration" : null }.OfType<string>());
}

/// <summary>
/// The files tab: the selected device's File objects, reading and writing one (AtomicReadFile / AtomicWriteFile in
/// chunks that fit Max_APDU), and backup / restore [135 §19.1]. Writes and restores always ask first. The
/// ReinitializeDevice password comes from the window's PasswordBox for each run and is never stored, not even in
/// the backup file.
/// </summary>
public sealed partial class FilesViewModel : ObservableObject, IDisposable
{
    private const string BackupFilter = "Device backups (*.json)|*.json|All files (*.*)|*.*";
    private const string AnyFilter = "All files (*.*)|*.*";
    private readonly MainViewModel _main;
    private CancellationTokenSource? _stop;

    public FilesViewModel(MainViewModel main) => _main = main;

    public ObservableCollection<FileRow> Files { get; } = [];

    /// <summary>Asks the window for a file to open: title, filter.</summary>
    public Func<string, string, string?> PickOpenFile { get; set; } = (_, _) => null;

    /// <summary>Asks the window where to save: suggested name, filter.</summary>
    public Func<string, string, string?> PickSaveFile { get; set; } = (_, _) => null;

    /// <summary>Reads the Reinitialize password from the window's PasswordBox (never bound, never stored).</summary>
    public Func<string> GetPassword { get; set; } = () => "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ListFilesCommand), nameof(ReadFileCommand), nameof(WriteFileCommand), nameof(BackupCommand), nameof(RestoreCommand), nameof(StopCommand))]
    private bool _isRunning;

    [ObservableProperty]
    private string _deviceText = "Select a device in the network map (Connect, Discover, then click a device).";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ReadFileCommand), nameof(WriteFileCommand))]
    private FileRow? _selectedFile;

    [ObservableProperty]
    private string _progressText = "";

    [ObservableProperty]
    private string _preview = "";

    [ObservableProperty]
    private string _status = "List the device's files, read or write one, or back up and restore its configuration.";

    public ObservableCollection<string> Steps { get; } = [];

    /// <summary>The network map's selection changed.</summary>
    public void DeviceChanged(DeviceNode? node)
    {
        var text = node is null
            ? "Select a device in the network map (Connect, Discover, then click a device)."
            : $"Device {node.Device.Instance}{(node.Name is { } n ? " " + n : "")} at {node.Device.Address}";
        if (text != DeviceText)
        {
            DeviceText = text;
            Files.Clear();
            Preview = "";
        }
    }

    private bool Idle() => !IsRunning;

    private bool CanTransfer() => !IsRunning && SelectedFile is not null;

    private bool CanStop() => IsRunning;

    private (BacnetClient Client, DeviceNode Device) Target()
    {
        var client = _main.Client ?? throw new InvalidOperationException("Connect first.");
        var node = _main.CurrentDevice ?? throw new InvalidOperationException("Select a device in the network map first.");
        return (client, node);
    }

    private Task RunAsync(string what, Func<CancellationToken, Task> action) => _main.RunAsync(what, async () =>
    {
        // Each run owns its token, so a run that ends never disposes or clears another's.
        using var stop = new CancellationTokenSource();
        _stop = stop;
        IsRunning = true;
        ProgressText = "";
        try
        {
            await action(stop.Token);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            Status = $"{what}: stopped.";
            _main.Write(Status);
        }
        catch (Exception ex)
        {
            Status = $"{what}: {ErrorText.Of(ex)}";
            throw;
        }
        finally
        {
            if (ReferenceEquals(_stop, stop))
            {
                _stop = null;
                IsRunning = false;
            }
        }
    });

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void Stop() => _stop?.Cancel();

    /// <summary>Progress reported on the transfer's thread, shown on the UI thread.</summary>
    private Progress<(long Done, long? Total)> Meter(string what) =>
        new(x => ProgressText = $"{what} {x.Done:N0}{(x.Total is { } t ? $" of {t:N0}" : "")} octets");

    private void Step(string message)
    {
        System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => Steps.Add($"{DateTime.Now:HH:mm:ss}  {message}"));
        _main.Write(message);
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task ListFiles() => RunAsync("List files", async ct =>
    {
        var (client, node) = Target();
        await LoadFilesAsync(client, node, ct);
    });

    private async Task LoadFilesAsync(BacnetClient client, DeviceNode node, CancellationToken ct)
    {
        var objects = await client.ReadArrayAsync(node.Address, node.Id, PropertyIdentifier.ObjectList, cancellationToken: ct);
        var ids = objects.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value).Where(i => i.Type == ObjectType.File).ToList();
        var configuration = new HashSet<ObjectIdentifier>();
        try
        {
            configuration.UnionWith(await new DeviceFiles(client).ConfigurationFilesAsync(node.Address, node.Id, ct));
        }
        catch (BacnetServiceException)
        {
            // No Configuration_Files: the device does not do backup and restore.
        }

        var rows = new List<FileRow>();
        foreach (var id in ids.Union(configuration))
        {
            rows.Add(await DescribeAsync(client, node, id, configuration.Contains(id), ct));
        }

        Files.Clear();
        foreach (var r in rows)
        {
            Files.Add(r);
        }

        SelectedFile = Files.FirstOrDefault();
        Status = $"{rows.Count} File object(s); {configuration.Count} in Configuration_Files{(configuration.Count == 0 ? " (no backup and restore)" : "")}.";
    }

    private static async Task<FileRow> DescribeAsync(BacnetClient client, DeviceNode node, ObjectIdentifier id, bool configuration, CancellationToken ct)
    {
        async Task<IReadOnlyList<BacnetValue>?> Get(PropertyIdentifier p)
        {
            try
            {
                return await client.ReadPropertyAsync(node.Address, id, p, cancellationToken: ct);
            }
            catch (BacnetServiceException)
            {
                return null;
            }
        }

        var name = await Get(PropertyIdentifier.ObjectName) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : "";
        var record = await Get(PropertyIdentifier.FileAccessMethod) is [BacnetValue.EnumeratedValue { Value: 0 }];
        var size = await Get(record ? PropertyIdentifier.RecordCount : PropertyIdentifier.FileSize) is [BacnetValue.UnsignedValue u]
            ? record ? $"{u.Value:N0} records" : $"{u.Value:N0} octets"
            : "?";
        var type = await Get(PropertyIdentifier.FileType) is [BacnetValue.CharacterStringValue t] ? t.Value.Value : "";
        var readOnly = await Get(PropertyIdentifier.ReadOnly) is [BacnetValue.BooleanValue { Value: true }];
        return new FileRow(id, name, record ? "record" : "stream", size, type, readOnly, configuration);
    }

    [RelayCommand(CanExecute = nameof(CanTransfer))]
    private async Task ReadFile()
    {
        var row = SelectedFile!;
        var path = PickSaveFile(SafeName(row) + (row.Access == "record" ? ".csv" : ".txt"), AnyFilter);
        if (path is null)
        {
            return;
        }

        await RunAsync($"Read {row.Object}", async ct =>
        {
            var (client, node) = Target();
            var files = new DeviceFiles(client);
            var content = await files.ReadAsync(node.Address, row.Id, Meter("Read"), ct);
            var octets = content.RecordAccess ? [.. content.Records.SelectMany(r => r.Append((byte)'\n'))] : content.Octets;
            await File.WriteAllBytesAsync(path, octets, ct);
            Preview = PreviewOf(octets);
            Status = $"Read {row.Object}: {(content.RecordAccess ? $"{content.Records.Count:N0} records" : $"{octets.Length:N0} octets")} in chunks of up to {files.ChunkSize(node.Address)} octets → {path}";
            _main.Write(Status);
        });
    }

    [RelayCommand(CanExecute = nameof(CanTransfer))]
    private async Task WriteFile()
    {
        var row = SelectedFile!;
        var path = PickOpenFile($"Replace {row.Object} with", AnyFilter);
        if (path is null)
        {
            return;
        }

        byte[] data;
        try
        {
            data = await File.ReadAllBytesAsync(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            CouldNotOpen(path, ex);
            return;
        }

        if (!_main.Confirm($"Replace the contents of {row.Object} \"{row.Name}\" on {DeviceText} with {Path.GetFileName(path)} ({data.Length:N0} octets)?\n\nThe device's file is overwritten; what it does with it is up to the device."))
        {
            return;
        }

        await RunAsync($"Write {row.Object}", async ct =>
        {
            var (client, node) = Target();
            var files = new DeviceFiles(client);
            var content = row.Access == "record" ? FileContent.OfRecords(SplitLines(data)) : FileContent.Stream(data);
            await files.WriteAsync(node.Address, row.Id, content, Meter("Written"), ct);
            Preview = PreviewOf(data);
            Status = $"Wrote {row.Object}: {(content.RecordAccess ? $"{content.Records.Count:N0} records" : $"{data.Length:N0} octets")}.";
            _main.Write(Status);
            var index = Files.IndexOf(row);
            if (index >= 0)
            {
                Files[index] = await DescribeAsync(client, node, row.Id, row.Configuration, ct);
                SelectedFile = Files[index];
            }
        });
    }

    /// <summary>A file the user picked could not be read (open in another program, no access, not a backup).</summary>
    private void CouldNotOpen(string path, Exception ex)
    {
        Status = $"Could not open {Path.GetFileName(path)}: {ErrorText.Of(ex)}";
        _main.Status = Status;
        _main.Write(Status);
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task Backup()
    {
        var node = _main.CurrentDevice;
        var path = PickSaveFile($"backup-{node?.Device.Instance}-{DateTime.Now:yyyyMMdd-HHmm}.json", BackupFilter);
        if (path is null)
        {
            return;
        }

        Steps.Clear();
        await RunAsync("Backup", async ct =>
        {
            var (client, target) = Target();
            var password = GetPassword();
            var backup = await new DeviceFiles(client).BackupAsync(target.Address, target.Device.Instance, password.Length > 0 ? password : null, Step, ct);
            backup.Save(path);
            Status = $"Backup of device {backup.Device} \"{backup.DeviceName}\" ({backup.Vendor} {backup.Model} {backup.Firmware}): {backup.Files.Count} file(s) → {path}";
            _main.Write(Status);
        });
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task Restore()
    {
        var path = PickOpenFile("Restore which backup?", BackupFilter);
        if (path is null)
        {
            return;
        }

        DeviceBackup backup;
        try
        {
            backup = DeviceBackup.Load(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException or InvalidDataException or FormatException or NotSupportedException)
        {
            CouldNotOpen(path, ex);
            return;
        }

        if (backup.Files is not { Count: > 0 })
        {
            CouldNotOpen(path, new InvalidDataException("it holds no configuration files; is it a backup saved by this tool?"));
            return;
        }

        var node = _main.CurrentDevice;
        var other = node is not null && node.Device.Instance != backup.Device ? $"\n\nThis backup is from a DIFFERENT device ({backup.Device})." : "";
        if (!_main.Confirm($"Restore {backup.Files.Count} configuration file(s) from device {backup.Device} \"{backup.DeviceName}\", taken {backup.Taken:yyyy-MM-dd HH:mm}, to {DeviceText}?{other}\n\nThe device's configuration is replaced and it may restart or change what it does."))
        {
            return;
        }

        Steps.Clear();
        await RunAsync("Restore", async ct =>
        {
            var (client, target) = Target();
            var password = GetPassword();
            await new DeviceFiles(client).RestoreAsync(target.Address, target.Device.Instance, backup, password.Length > 0 ? password : null, Step, ct);
            Preview = "";
            try
            {
                // Show the sizes the device now reports (it may still be restarting: then keep the old list).
                await LoadFilesAsync(client, target, ct);
            }
            catch (BacnetServiceException)
            {
            }
            catch (TimeoutException)
            {
            }

            Status = $"Restored {backup.Files.Count} file(s) to device {target.Device.Instance}.";
            _main.Write(Status);
        });
    }

    /// <summary>Stop a transfer when the window closes.</summary>
    public void Dispose() => _stop?.Cancel();

    private static string SafeName(FileRow row)
    {
        var name = row.Name.Length > 0 ? row.Name : $"file-{row.Id.Instance}";
        return string.Concat(name.Select(c => Path.GetInvalidFileNameChars().Contains(c) ? '_' : c));
    }

    /// <summary>The first 4 kB as text, or a hex dump if it isn't text.</summary>
    private static string PreviewOf(byte[] octets)
    {
        var head = octets.AsSpan(0, Math.Min(octets.Length, 4096));
        var text = head.ToArray().All(b => b is 9 or 10 or 13 || (b >= 32 && b != 127) || b >= 128);
        var shown = text ? Encoding.UTF8.GetString(head) : string.Join(Environment.NewLine, head.ToArray().Chunk(16).Select((c, i) => $"{i * 16:X6}  {Convert.ToHexString(c)}"));
        return octets.Length > head.Length ? shown + $"{Environment.NewLine}… ({octets.Length - head.Length:N0} more octets)" : shown;
    }

    private static List<byte[]> SplitLines(byte[] data) =>
        [.. Encoding.UTF8.GetString(data).TrimEnd('\n', '\r').Split('\n').Select(l => Encoding.UTF8.GetBytes(l.TrimEnd('\r')))];
}
