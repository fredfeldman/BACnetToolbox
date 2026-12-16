using System.Collections.ObjectModel;
using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A device heard sending Who-Am-I (no device instance yet).</summary>
public sealed record UnconfiguredRow(UnconfiguredDevice Device)
{
    public string Address => Device.Address.ToString();

    public string Vendor => Device.VendorId.ToString(CultureInfo.InvariantCulture);

    public string Model => Device.ModelName;

    public string Serial => Device.SerialNumber;
}

/// <summary>
/// The device management tab: the selected device's clock (read, TimeSynchronization / UTCTimeSynchronization),
/// CreateObject and DeleteObject, Who-Has, text messages, Who-Am-I / You-Are and ReadRange [135 §15.3, §15.4,
/// §15.8, §16.5–16.12]. Everything that changes a device asks first and is written to the log; broadcasts are
/// separate buttons that say so.
/// </summary>
public sealed partial class ManageViewModel : ObservableObject, IDisposable
{
    public static readonly string[] RangeModes = ["whole list", "by position", "by sequence number", "by time"];

    public static readonly string[] CommonTypes =
    [
        "analog-value", "binary-value", "multi-state-value", "analog-input", "analog-output", "binary-input", "binary-output",
        "multi-state-input", "multi-state-output", "calendar", "notification-class", "schedule", "trend-log",
    ];

    private readonly MainViewModel _main;
    private CancellationTokenSource? _stop;

    public ManageViewModel(MainViewModel main) => _main = main;

    public ObservableCollection<string> Results { get; } = [];

    public ObservableCollection<UnconfiguredRow> Unconfigured { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ReadClockCommand), nameof(SyncClockCommand), nameof(SyncAllCommand), nameof(CreateObjectCommand), nameof(DeleteObjectCommand),
        nameof(WhoHasCommand), nameof(SendTextCommand), nameof(ListenCommand), nameof(AssignCommand), nameof(ReadRangeCommand), nameof(StopCommand))]
    private bool _isRunning;

    [ObservableProperty]
    private string _deviceText = "Select a device in the network map (Connect, Discover, then click a device).";

    [ObservableProperty]
    private string _status = "Set clocks, create and delete objects, find objects, send text messages, configure new devices and read lists by range.";

    // ---- clock

    [ObservableProperty]
    private string _clockText = "";

    [ObservableProperty]
    private bool _useUtc;

    /// <summary>The time to send; empty: this PC's clock when sending.</summary>
    [ObservableProperty]
    private string _timeText = "";

    // ---- objects

    [ObservableProperty]
    private string _createType = "analog-value";

    [ObservableProperty]
    private string _createInstance = "";

    [ObservableProperty]
    private string _createName = "";

    [ObservableProperty]
    private string _createValues = "";

    [ObservableProperty]
    private string _deleteTarget = "";

    [ObservableProperty]
    private string _findText = "";

    // ---- text message

    [ObservableProperty]
    private string _messageText = "";

    [ObservableProperty]
    private bool _urgent;

    [ObservableProperty]
    private string _messageClass = "";

    [ObservableProperty]
    private bool _textToAll;

    // ---- Who-Am-I / You-Are

    [ObservableProperty]
    private string _listenSeconds = "10";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(AssignCommand))]
    private UnconfiguredRow? _selectedUnconfigured;

    [ObservableProperty]
    private string _assignInstance = "";

    // ---- ReadRange

    [ObservableProperty]
    private string _rangeObject = "trend-log:1";

    [ObservableProperty]
    private string _rangeProperty = "log-buffer";

    [ObservableProperty]
    private string _rangeMode = RangeModes[0];

    [ObservableProperty]
    private string _rangeFrom = "";

    [ObservableProperty]
    private string _rangeCount = "20";

    /// <summary>The network map's selection changed.</summary>
    public void DeviceChanged(DeviceNode? node)
    {
        DeviceText = node is null
            ? "Select a device in the network map (Connect, Discover, then click a device)."
            : $"Device {node.Device.Instance}{(node.Name is { } n ? " " + n : "")} at {node.Device.Address}";
        ClockText = "";
    }

    private bool Idle() => !IsRunning;

    private bool CanAssign() => !IsRunning && SelectedUnconfigured is not null;

    private bool CanStop() => IsRunning;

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

    private void Show(string title, IEnumerable<string> lines)
    {
        Results.Clear();
        Results.Add($"{DateTime.Now:HH:mm:ss}  {title}");
        foreach (var line in lines)
        {
            Results.Add("    " + line);
        }
    }

    /// <summary>A change was made: status line, results and the log (the audit trail of what this window did).</summary>
    private void Done(string text)
    {
        Status = text;
        Show(text, []);
        _main.Write(text);
    }

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void Stop() => _stop?.Cancel();

    // ---- clock -------------------------------------------------------------------------------------

    private DateTime TimeToSend() =>
        TimeText.Trim() is { Length: > 0 } text
            ? DateTime.Parse(text, CultureInfo.CurrentCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.AdjustToUniversal).ToLocalTime()
            : DateTime.Now;

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task ReadClock() => RunAsync("Read clock", async ct =>
    {
        var (client, node) = (Client(), Device());
        async Task<string> Of(PropertyIdentifier p)
        {
            try
            {
                return await client.ReadPropertyAsync(node.Address, node.Id, p, cancellationToken: ct) is [var v, ..] ? v.ToString() : "—";
            }
            catch (BacnetServiceException)
            {
                return "—";
            }
        }

        var date = await Of(PropertyIdentifier.LocalDate);
        var time = await Of(PropertyIdentifier.LocalTime);
        var offset = await Of(PropertyIdentifier.UtcOffset);
        ClockText = $"Device: {date} {time}{(offset == "—" ? "" : $" (UTC offset {offset} min)")}    This PC: {DateTime.Now:yyyy-MM-dd HH:mm:ss}";
        Status = "Read the device's clock.";
    });

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task SyncClock()
    {
        var node = _main.CurrentDevice;
        var at = TimeToSend();
        if (node is null || !_main.Confirm($"Set the clock of {DeviceText} to {at:yyyy-MM-dd HH:mm:ss}{(UseUtc ? $" (UTCTimeSynchronization, UTC {at.ToUniversalTime():HH:mm:ss})" : " (TimeSynchronization, local time)")}?\n\nSchedules, calendars and trend logs in the device follow its clock."))
        {
            Status = node is null ? "Select a device in the network map first." : Status;
            return;
        }

        await RunAsync("Set clock", async ct =>
        {
            await new DeviceManagement(Client()).SynchronizeTimeAsync(node.Address, TimeText.Length == 0 ? DateTime.Now : at, UseUtc, ct);
            Done($"Clock of device {node.Device.Instance} set to {at:yyyy-MM-dd HH:mm:ss}{(UseUtc ? " (UTC time sync)" : "")}.");
        });
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task SyncAll()
    {
        var at = TimeToSend();
        if (!_main.Confirm($"Set the clock of EVERY device that hears a global broadcast on this network to {at:yyyy-MM-dd HH:mm:ss}{(UseUtc ? " (UTC)" : "")}?\n\nThis reaches devices you have not selected, and other sites' devices if broadcasts are forwarded by BBMDs."))
        {
            return;
        }

        await RunAsync("Set clocks", async ct =>
        {
            await new DeviceManagement(Client()).SynchronizeTimeAsync(BacnetAddress.GlobalBroadcast, TimeText.Length == 0 ? DateTime.Now : at, UseUtc, ct);
            Done($"Clock set to {at:yyyy-MM-dd HH:mm:ss}{(UseUtc ? " (UTC time sync)" : "")} on every device that hears a global broadcast.");
        });
    }

    // ---- objects -----------------------------------------------------------------------------------

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task CreateObject()
    {
        var node = _main.CurrentDevice;
        ObjectType type;
        uint? instance;
        List<PropertyValue> values;
        try
        {
            type = BacnetParse.ParseObjectType(CreateType);
            instance = CreateInstance.Trim() is { Length: > 0 } i ? uint.Parse(i, NumberStyles.None, CultureInfo.InvariantCulture) : null;
            values = [.. BacnetParse.ParsePropertyValues(CreateValues, new ObjectIdentifier(type, instance ?? 0))];
            if (CreateName.Trim() is { Length: > 0 } name)
            {
                values.Insert(0, new PropertyValue(PropertyIdentifier.ObjectName, null, [BacnetValue.String(name)]));
            }
        }
        catch (FormatException ex)
        {
            Status = $"Create object: {ex.Message}";
            return;
        }
        catch (OverflowException)
        {
            Status = "Create object: the instance is a number 0 … 4194302.";
            return;
        }

        var what = instance is { } n ? new ObjectIdentifier(type, n).ToString() : $"a new {BacnetNames.Of(type)}";
        var list = values.Count == 0 ? "" : "\n\nInitial values:\n" + string.Join("\n", values.Select(v => $"  {BacnetNames.Of(v.Property)} = {BacnetText.FormatValue(new ObjectIdentifier(type, instance ?? 0), v.Property, v.Value[0])}"));
        if (node is null || !_main.Confirm($"Create {what} in {DeviceText}?{list}"))
        {
            Status = node is null ? "Select a device in the network map first." : Status;
            return;
        }

        await RunAsync("Create object", async ct =>
        {
            var created = await new DeviceManagement(Client()).CreateObjectAsync(node.Address, type, instance, values, ct);
            Done($"Created {created} in device {node.Device.Instance}.");
            DeleteTarget = created.ToString();
            await _main.ReloadObjectsAsync(node);
        });
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task DeleteObject()
    {
        var node = _main.CurrentDevice;
        ObjectIdentifier id;
        try
        {
            id = BacnetParse.ParseObject(DeleteTarget.Trim());
        }
        catch (FormatException ex)
        {
            Status = $"Delete object: {ex.Message}";
            return;
        }

        if (node is null || !_main.Confirm($"Delete {id} from {DeviceText}?\n\nThe object and its settings are gone from the device; this cannot be undone from here."))
        {
            Status = node is null ? "Select a device in the network map first." : Status;
            return;
        }

        await RunAsync("Delete object", async ct =>
        {
            await new DeviceManagement(Client()).DeleteObjectAsync(node.Address, id, ct);
            Done($"Deleted {id} from device {node.Device.Instance}.");
            await _main.ReloadObjectsAsync(node);
        });
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task WhoHas() => RunAsync("Who-Has", async ct =>
    {
        var text = FindText.Trim();
        if (text.Length == 0)
        {
            throw new FormatException("Type an object (e.g. av:1) or an object name.");
        }

        ObjectIdentifier? id = null;
        try
        {
            id = BacnetParse.ParseObject(text);
        }
        catch (FormatException)
        {
        }

        var found = await new DeviceManagement(Client()).WhoHasAsync(id, id is null ? text : null, null, null, TimeSpan.FromSeconds(3), cancellationToken: ct);
        Show($"Who-Has {(id is { } o ? o.ToString() : $"\"{text}\"")}: {found.Count} answer(s)",
            found.Select(f => $"device {f.Device.Instance,-8} {f.ObjectId,-24} \"{f.Name}\"  at {f.Address}"));
        Status = found.Count == 0 ? "No device said it has it (devices without Who-Has, or broadcasts that do not reach them, stay silent)." : $"{found.Count} device(s) have it.";
    });

    // ---- text message ------------------------------------------------------------------------------

    [RelayCommand(CanExecute = nameof(Idle))]
    private async Task SendText()
    {
        var node = _main.CurrentDevice;
        if (MessageText.Trim().Length == 0)
        {
            Status = "Type a message first.";
            return;
        }

        if (!TextToAll && node is null)
        {
            Status = "Select a device in the network map first, or tick 'every device'.";
            return;
        }

        var to = TextToAll ? "EVERY device that hears a global broadcast" : DeviceText;
        if (!_main.Confirm($"Send this {(Urgent ? "urgent " : "")}text message to {to}?\n\n\"{MessageText.Trim()}\"\n\nIt may show on an operator's screen."))
        {
            return;
        }

        var cls = MessageClass.Trim();
        uint? numeric = uint.TryParse(cls, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
        await RunAsync("Send text", async ct =>
        {
            var address = TextToAll ? BacnetAddress.GlobalBroadcast : node!.Address;
            await new DeviceManagement(Client()).SendTextAsync(address, MessageText.Trim(), confirmed: !TextToAll, Urgent ? MessagePriority.Urgent : MessagePriority.Normal,
                numeric, numeric is null && cls.Length > 0 ? cls : null, cancellationToken: ct);
            Done(TextToAll ? "Sent an UnconfirmedTextMessage to every device that hears a global broadcast." : $"Device {node!.Device.Instance} acknowledged the text message.");
        });
    }

    // ---- Who-Am-I / You-Are ------------------------------------------------------------------------

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task Listen() => RunAsync("Listen for Who-Am-I", async ct =>
    {
        if (!double.TryParse(ListenSeconds, NumberStyles.Float, CultureInfo.CurrentCulture, out var seconds) || seconds is <= 0 or > 600)
        {
            throw new FormatException("Listen for 1 … 600 seconds.");
        }

        Status = $"Listening for Who-Am-I for {seconds:0.#} s …";
        var heard = await new DeviceManagement(Client()).ListenWhoAmIAsync(TimeSpan.FromSeconds(seconds), ct);
        Unconfigured.Clear();
        foreach (var d in heard)
        {
            Unconfigured.Add(new UnconfiguredRow(d));
        }

        SelectedUnconfigured = Unconfigured.FirstOrDefault();
        Status = heard.Count == 0 ? "No Who-Am-I heard: no device here is waiting for an instance." : $"{heard.Count} device(s) without an instance. Pick one and give it an instance.";
    });

    [RelayCommand(CanExecute = nameof(CanAssign))]
    private async Task Assign()
    {
        var row = SelectedUnconfigured!;
        if (!uint.TryParse(AssignInstance.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var instance) || instance >= ObjectIdentifier.MaxInstance)
        {
            Status = "Give the device instance to assign: 0 … 4194302.";
            return;
        }

        if (!_main.Confirm($"Make the device at {row.Address} (vendor {row.Vendor}, model {row.Model}, serial {row.Serial}) device {instance}?\n\nIt keeps this instance; changing it later needs the device's own tools."))
        {
            return;
        }

        await RunAsync("Assign instance", async ct =>
        {
            var client = Client();
            try
            {
                var clash = await client.ResolveAsync(instance, TimeSpan.FromSeconds(1), null, ct);
                throw new InvalidOperationException($"Device {instance} already answers at {clash.Address}; pick another instance.");
            }
            catch (TimeoutException)
            {
            }

            await new DeviceManagement(client).YouAreAsync(row.Device, instance, null, ct);
            _main.Write($"Sent You-Are (device {instance}) to {row.Address} (serial {row.Serial}).");
            var iam = await client.ResolveAsync(instance, TimeSpan.FromSeconds(5), row.Device.Address, ct);
            Unconfigured.Remove(row);
            Done($"The device with serial {row.Serial} is now device {instance} at {iam.Address}. Discover to add it to the network map.");
        });
    }

    // ---- ReadRange ---------------------------------------------------------------------------------

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task ReadRange() => RunAsync("Read range", async ct =>
    {
        var node = Device();
        var id = BacnetParse.ParseObject(RangeObject.Trim());
        var property = BacnetParse.ParseProperty(RangeProperty.Trim().Length > 0 ? RangeProperty.Trim() : "log-buffer");
        var count = int.Parse(RangeCount.Trim(), NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
        if (count == 0 || Math.Abs(count) > short.MaxValue)
        {
            throw new FormatException("Count is 1 … 32767, or negative to read backwards.");
        }

        var from = RangeFrom.Trim();
        ReadRangeRequest.RangeSpec? range = Array.IndexOf(RangeModes, RangeMode) switch
        {
            1 => new(ReadRangeRequest.RangeKind.ByPosition, uint.Parse(from, CultureInfo.InvariantCulture), null, count),
            2 => new(ReadRangeRequest.RangeKind.BySequenceNumber, uint.Parse(from, CultureInfo.InvariantCulture), null, count),
            3 => new(ReadRangeRequest.RangeKind.ByTime, 0, At(DateTime.Parse(from, CultureInfo.CurrentCulture, DateTimeStyles.AssumeLocal)), count),
            _ => null,
        };

        var ack = await new DeviceManagement(Client()).ReadRangeAsync(node.Address, id, property, null, range, ct);
        var flags = string.Join(", ", new[] { ack.FirstItem ? "first item" : null, ack.LastItem ? "last item" : null, ack.MoreItems ? "more items" : null }.OfType<string>());
        Show($"{id} {BacnetNames.Of(property)}: {ack.ItemCount} item(s){(ack.FirstSequenceNumber is { } f ? $" from sequence {f}" : "")}{(flags.Length > 0 ? $" ({flags})" : "")}",
            ack.ItemCount == 0 ? [] : BacnetText.FormatProperty(id, property, null, ack.ItemData));
        Status = $"Read {ack.ItemCount} item(s).";
    });

    private static BacnetDateTime At(DateTime t) =>
        new(BacnetDate.FromDate(DateOnly.FromDateTime(t)), new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10)));

    public void Dispose() => _stop?.Cancel();
}
