using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Hosting;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One audit operation the query can be limited to.</summary>
public sealed partial class AuditOperationChoice(AuditOperation operation) : ObservableObject
{
    public AuditOperation Operation { get; } = operation;

    public string Name { get; } = BacnetNames.Of(operation);

    [ObservableProperty]
    private bool _isChecked;
}

/// <summary>
/// The Audit tab: read the selected device's Audit Log with AuditLogQuery [135-2020 §13.19], by target or by
/// source, filtered and paged; save it as CSV; and listen for audit notifications sent to this PC. Reads only:
/// nothing here changes a device.
/// </summary>
public sealed partial class AuditViewModel : ObservableObject, IDisposable
{
    public static readonly string[] QueryModes = ["changes made to a device (by target)", "changes asked for by a source (by source)"];

    private readonly MainViewModel _main;
    private readonly List<AuditLogRecordResult> _records = [];
    private CancellationTokenSource? _stop;
    private CancellationTokenSource? _listen;

    /// <summary>The query that filled the list and where "Read more" carries on (null: read to the end).</summary>
    private (DeviceNode Node, ObjectIdentifier Log, AuditLogQueryParameters Query, ulong? Next)? _last;

    public AuditViewModel(MainViewModel main)
    {
        _main = main;
        Operations = [.. Enum.GetValues<AuditOperation>().Select(o => new AuditOperationChoice(o))];
    }

    public Func<string, string?> PickSaveFile { get; set; } = _ => null;

    public ObservableCollection<string> Logs { get; } = [];

    public ObservableCollection<AuditOperationChoice> Operations { get; }

    public ObservableCollection<AuditLine> Lines { get; } = [];

    public ObservableCollection<string> Notifications { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(FindLogsCommand), nameof(QueryCommand), nameof(MoreCommand), nameof(StopCommand), nameof(ExportCommand))]
    private bool _isRunning;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartListeningCommand), nameof(StopListeningCommand))]
    private bool _isListening;

    [ObservableProperty]
    private string _deviceText = "Select a device in the network map (Connect, Discover, then click a device).";

    [ObservableProperty]
    private string _status = "Read who changed what on a device from its Audit Log (BACnet 2020). Reads only.";

    [ObservableProperty]
    private string _listenText = "Not listening.";

    /// <summary>The Audit Log to read, e.g. audit-log:1; empty: the device's first.</summary>
    [ObservableProperty]
    private string _logText = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ByTarget), nameof(BySource))]
    private string _queryMode = QueryModes[0];

    public bool ByTarget => QueryMode == QueryModes[0];

    public bool BySource => !ByTarget;

    /// <summary>By target: the device the changes were made to; empty: the selected device.</summary>
    [ObservableProperty]
    private string _targetDevice = "";

    [ObservableProperty]
    private string _objectText = "";

    [ObservableProperty]
    private string _propertyText = "";

    [ObservableProperty]
    private string _priorityText = "";

    [ObservableProperty]
    private string _sourceDevice = "";

    [ObservableProperty]
    private string _sourceAddress = "";

    [ObservableProperty]
    private bool _successfulOnly;

    [ObservableProperty]
    private string _maxText = "500";

    [ObservableProperty]
    private string _summary = "";

    [ObservableProperty]
    private AuditLine? _selectedLine;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(MoreCommand))]
    private bool _hasMore;

    /// <summary>The network map's selection changed.</summary>
    public void DeviceChanged(DeviceNode? node)
    {
        DeviceText = node is null
            ? "Select a device in the network map (Connect, Discover, then click a device)."
            : $"Device {node.Device.Instance}{(node.Name is { } n ? " " + n : "")} at {node.Device.Address}";
        if (_last is { } last && last.Node.Device.Instance != node?.Device.Instance)
        {
            Logs.Clear();
            LogText = "";
        }
    }

    private bool Idle() => !IsRunning;

    private bool CanStop() => IsRunning;

    private bool CanMore() => !IsRunning && HasMore;

    private bool CanExport() => !IsRunning && _records.Count > 0;

    private bool CanStartListening() => !IsListening;

    private bool CanStopListening() => IsListening;

    private BacnetClient Client() => _main.Client ?? throw new InvalidOperationException(MainViewModel.NotConnected);

    private DeviceNode Device() => _main.CurrentDevice ?? throw new InvalidOperationException("Select a device in the network map first.");

    private Task RunAsync(string what, Func<CancellationToken, Task> action) => _main.RunAsync(what, async () =>
    {
        using var stop = new CancellationTokenSource();
        _stop = stop;
        IsRunning = true;
        try
        {
            await action(stop.Token);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            Status = $"{what}: stopped.";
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

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task FindLogs() => RunAsync("Find audit logs", async ct =>
    {
        var node = Device();
        var found = await AuditLogs.FindAsync(_main.ConnectedExplorer, node.Address, node.Id, ct);
        Logs.Clear();
        foreach (var l in found)
        {
            Logs.Add(l.ToString());
        }

        LogText = Logs.FirstOrDefault() ?? "";
        Status = found.Count == 0 ? $"Device {node.Device.Instance} has no Audit Log object." : $"Device {node.Device.Instance} has {found.Count} Audit Log(s).";
    });

    /// <summary>The query from the fields; throws FormatException with a message for the status line.</summary>
    private async Task<AuditLogQueryParameters> BuildQueryAsync(BacnetClient client, DeviceNode node, CancellationToken ct)
    {
        static uint Instance(string text, string what) =>
            uint.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n <= ObjectIdentifier.MaxInstance
                ? n
                : throw new FormatException($"{what} is a device instance 0 … {ObjectIdentifier.MaxInstance}.");

        var ops = Operations.Where(o => o.IsChecked).Select(o => o.Operation).ToList();
        var flags = ops.Count == 0 ? null : AuditLogQueryParameters.Flags(ops);
        ObjectIdentifier? obj = ObjectText.Trim() is { Length: > 0 } o ? BacnetParse.ParseObject(o) : null;
        if (BySource)
        {
            if (SourceDevice.Trim().Length == 0 && SourceAddress.Trim().Length == 0)
            {
                throw new FormatException("By source: give the source device instance, its address, or both.");
            }

            var device = SourceDevice.Trim().Length > 0 ? Instance(SourceDevice, "Source device") : ObjectIdentifier.MaxInstance;
            var address = SourceAddress.Trim() is { Length: > 0 } a ? BacnetRecipient.OfAddress(0, await LinkAddress.ParseAsync(client.Network.Port, a, ct)) : null;
            return new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, device)) { Address = address, Object = obj, Operations = flags, SuccessfulOnly = SuccessfulOnly };
        }

        PropertyIdentifier? prop = PropertyText.Trim() is { Length: > 0 } p ? BacnetParse.ParseProperty(p) : null;
        byte? priority = PriorityText.Trim() is { Length: > 0 } pr
            ? byte.TryParse(pr, NumberStyles.None, CultureInfo.InvariantCulture, out var b) && b is >= 1 and <= 16 ? b : throw new FormatException("Priority is 1 … 16.")
            : null;
        var target = TargetDevice.Trim().Length > 0 ? Instance(TargetDevice, "Target device") : node.Device.Instance;
        return new AuditQueryByTarget(new ObjectIdentifier(ObjectType.Device, target)) { Object = obj, Property = prop, Priority = priority, Operations = flags, SuccessfulOnly = SuccessfulOnly };
    }

    private int Max() =>
        int.TryParse(MaxText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n is >= 1 and <= 100_000 ? n : throw new FormatException("Records to read is 1 … 100000.");

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task Query()
    {
        int max;
        try
        {
            max = Max();
        }
        catch (FormatException ex)
        {
            Status = $"Query: {ex.Message}";
            return;
        }

        await RunAsync("Query audit log", async ct =>
        {
            var (client, node) = (Client(), Device());
            AuditLogQueryParameters query;
            try
            {
                query = await BuildQueryAsync(client, node, ct);
            }
            catch (FormatException ex)
            {
                Status = $"Query: {ex.Message}";
                return;
            }

            ObjectIdentifier log;
            if (LogText.Trim() is { Length: > 0 } text)
            {
                log = BacnetParse.ParseObject(text);
            }
            else
            {
                var found = await AuditLogs.FindAsync(_main.ConnectedExplorer, node.Address, node.Id, ct);
                if (found.Count == 0)
                {
                    Status = $"Device {node.Device.Instance} has no Audit Log object (it may not support BACnet 2020 auditing).";
                    return;
                }

                Logs.Clear();
                foreach (var l in found)
                {
                    Logs.Add(l.ToString());
                }

                log = found[0];
                LogText = log.ToString();
            }

            _records.Clear();
            Lines.Clear();
            _last = null;
            HasMore = false;
            await ReadAsync(client, node, log, query, null, max, ct);
        });
    }

    [RelayCommand(CanExecute = nameof(CanMore))]
    private async Task More()
    {
        if (_last is not { Next: { } next } last)
        {
            return;
        }

        int max;
        try
        {
            max = Max();
        }
        catch (FormatException ex)
        {
            Status = $"Read more: {ex.Message}";
            return;
        }

        await RunAsync("Read more", ct => ReadAsync(Client(), last.Node, last.Log, last.Query, next, max, ct));
    }

    private async Task ReadAsync(BacnetClient client, DeviceNode node, ObjectIdentifier log, AuditLogQueryParameters query, ulong? start, int max, CancellationToken ct)
    {
        var progress = new Progress<int>(n => Status = $"Reading {log}: {n + _records.Count} record(s)…");
        var (records, complete) = await new AuditLogs(client).QueryAllAsync(node.Address, log, query, start, max, progress: progress, cancellationToken: ct);
        _records.AddRange(records);
        foreach (var r in records)
        {
            Lines.Add(AuditCsv.Line(r));
        }

        var next = complete || records.Count == 0 ? (ulong?)null : records[^1].SequenceNumber + 1;
        _last = (node, log, query, next);
        HasMore = next is not null;
        var failed = Lines.Count(l => l.Failed);
        Summary = $"{_records.Count} record(s) from {log} of device {node.Device.Instance}{(failed > 0 ? $", {failed} failed" : "")}{(HasMore ? "; more in the log (Read more)" : "; end of the log")}.";
        Status = $"Read {records.Count} record(s).";
        ExportCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanExport))]
    private void Export()
    {
        var name = _last is { } last ? $"audit-{last.Node.Device.Instance}-{last.Log.Instance}.csv" : "audit.csv";
        if (PickSaveFile(name) is not { } path)
        {
            return;
        }

        try
        {
            using var w = new StreamWriter(path);
            AuditCsv.Write(w, _records);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Typically the file is open in Excel.
            Status = $"Could not save {Path.GetFileName(path)}: {ErrorText.Of(ex)}";
            _main.Write($"Export audit CSV failed: {ex.Message}");
            return;
        }

        _main.Write($"Exported {_records.Count} audit records to {path}.");
        Status = $"Saved {path}.";
    }

    [RelayCommand(CanExecute = nameof(CanStartListening))]
    private void StartListening()
    {
        if (_main.Client is not { } client)
        {
            Status = MainViewModel.NotConnected;
            return;
        }

        var listen = new CancellationTokenSource();
        _listen = listen;
        IsListening = true;
        ListenText = "Listening for audit notifications sent to this PC…";
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        _ = Task.Run(async () =>
        {
            try
            {
                await new AuditLogs(client).ListenAsync(Timeout.InfiniteTimeSpan, h => dispatcher?.BeginInvoke(() =>
                {
                    Notifications.Insert(0, $"{h.TimeUtc.ToLocalTime():HH:mm:ss}  from {h.From}{(h.Confirmed ? " (confirmed)" : "")}  {h.Notification}");
                    while (Notifications.Count > 1000)
                    {
                        Notifications.RemoveAt(Notifications.Count - 1);
                    }

                    ListenText = $"Listening: {Notifications.Count} notification(s).";
                }), listen.Token);
            }
            catch (OperationCanceledException)
            {
            }
        }, CancellationToken.None);
    }

    [RelayCommand(CanExecute = nameof(CanStopListening))]
    private void StopListening()
    {
        _listen?.Cancel();
        _listen?.Dispose();
        _listen = null;
        IsListening = false;
        ListenText = "Not listening.";
    }

    /// <summary>Called on disconnect, before the client goes.</summary>
    public void Disconnected()
    {
        Stop();
        if (IsListening)
        {
            StopListening();
        }
    }

    public void Dispose()
    {
        _stop?.Cancel();
        _listen?.Cancel();
        _listen?.Dispose();
    }
}
