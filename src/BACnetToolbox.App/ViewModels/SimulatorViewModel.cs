using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Threading;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Mstp;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A Reliability value [135 §21] the control panel can force.</summary>
public sealed record ReliabilityChoice(uint Value, string Name)
{
    public static readonly IReadOnlyList<ReliabilityChoice> All =
    [
        new(0, "no-fault-detected"), new(1, "no-sensor"), new(2, "over-range"), new(3, "under-range"), new(4, "open-loop"),
        new(5, "shorted-loop"), new(6, "no-output"), new(7, "unreliable-other"), new(8, "process-error"),
        new(9, "multi-state-fault"), new(10, "configuration-error"), new(12, "communication-failure"),
    ];

    public static string NameOf(uint value) => All.FirstOrDefault(r => r.Value == value)?.Name ?? value.ToString(CultureInfo.InvariantCulture);

    public override string ToString() => Name;
}

/// <summary>One object of the running simulated device, refreshed every second.</summary>
public sealed partial class SimObjectRow(ObjectIdentifier id, string type, ValueFunction? function) : ObservableObject
{
    public ObjectIdentifier Id { get; } = id;

    public string IdText => $"{BacnetNames.Of(Id.Type)}:{Id.Instance}";

    public string Type { get; } = type;

    /// <summary>The function the object started with (null: it has none).</summary>
    public ValueFunction? StartFunction { get; } = function;

    [ObservableProperty]
    private string _name = "";

    [ObservableProperty]
    private string _value = "";

    [ObservableProperty]
    private bool _outOfService;

    [ObservableProperty]
    private string _reliability = "";

    [ObservableProperty]
    private bool _isFault;

    [ObservableProperty]
    private string _flags = "";

    [ObservableProperty]
    private string _priority = "";

    [ObservableProperty]
    private string _function = "";
}

/// <summary>
/// The Simulator tab: run a simulated (or emulated) device on B/IP inside the app and drive it like a control
/// panel: change values, force Out_Of_Service and Reliability, hold or resume the value functions, take the device
/// off line, and add or remove fault rules while it runs. It answers on the chosen network, so starting it on
/// anything but loopback asks first.
/// </summary>
public sealed partial class SimulatorViewModel : ObservableObject
{
    private const int MaxLog = 500;
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _timer;
    private SimulatedDevice? _sim;
    private MstpPort? _mstp;

    public const string RoleMaster = "Master";
    public const string RoleLowImpact = "Low-impact master";
    public const string RoleSlave = "Slave";

    public SimulatorViewModel(MainViewModel main)
    {
        _main = main;
        // This PC only, until the user picks a network: a bench simulator must not answer a site's Who-Is.
        _interface = main.Interfaces.First(i => IPAddress.IsLoopback(i.Address));
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => Refresh();
    }

    public ObservableCollection<SimObjectRow> Objects { get; } = [];

    public ObservableCollection<string> Faults { get; } = [];

    public ObservableCollection<string> Log { get; } = [];

    public static IReadOnlyList<ReliabilityChoice> Reliabilities => ReliabilityChoice.All;

    public IEnumerable<InterfaceChoice> Interfaces => _main.Interfaces;

    public static IReadOnlyList<string> MstpRoles { get; } = [RoleMaster, RoleLowImpact, RoleSlave];

    /// <summary>Serial ports of this PC, for the MS/TP line (none is picked for you; pipe:NAME can be typed).</summary>
    public ObservableCollection<string> SerialPorts { get; } = [];

    /// <summary>Asks the window for a profile to open.</summary>
    public Func<string, string, string?> PickOpenFile { get; set; } = (_, _) => null;

    /// <summary>The running device (null when stopped).</summary>
    public SimulatedDevice? Device => _sim;

    [ObservableProperty]
    private string _instance = "1234";

    [ObservableProperty]
    private string _deviceName = "Simulated device";

    [ObservableProperty]
    private string _objectCounts = "ai:4,ao:2,av:2,bi:2,bo:2,bv:2,msi:1,mso:1,msv:1,tl:1";

    [ObservableProperty]
    private string _profilePath = "";

    [ObservableProperty]
    private InterfaceChoice _interface;

    [ObservableProperty]
    private string _port = "47808";

    [ObservableProperty]
    private string _password = "";

    /// <summary>Run the device on MS/TP instead of B/IP.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(OnBip), nameof(MstpImpact))]
    private bool _onMstp;

    /// <summary>COM3, or pipe:NAME for a named pipe (YABE-style virtual bus).</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpImpact))]
    private string _mstpLine = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpImpact))]
    private string _mstpBaud = "38400";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpImpact))]
    private string _mstpMac = "1";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpImpact))]
    private string _mstpMaxMaster = "127";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpImpact))]
    private string _mstpRole = RoleMaster;

    public bool OnBip => !OnMstp;

    /// <summary>What the chosen MS/TP node costs the bus, or why the settings are not valid.</summary>
    public string MstpImpact
    {
        get
        {
            try
            {
                return MstpOptions().DescribeImpact();
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            {
                return ex.Message;
            }
        }
    }

    /// <summary>The MS/TP node settings from the fields (checked).</summary>
    public MstpNodeOptions MstpOptions()
    {
        static int Parse(string text, string what, int max) =>
            int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v) && v <= max ? v : throw new FormatException($"'{text}' is not a valid {what}.");
        var options = new MstpNodeOptions
        {
            Mac = (byte)Parse(MstpMac, "MAC address (0–254)", 254),
            MaxMaster = (byte)Parse(MstpMaxMaster, "Max_Master (0–127)", 127),
            BaudRate = Parse(MstpBaud, "baud rate", 115200) is var b and >= 9600 ? b : throw new FormatException($"'{MstpBaud}' is not an MS/TP baud rate (9600–115200)."),
            Slave = MstpRole == RoleSlave,
            LowImpact = MstpRole == RoleLowImpact,
        };
        options.Validate();
        return options;
    }

    private static bool IsPipe(string line) => line.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) || line.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase);

    /// <summary>List the PC's serial ports again (the line is never chosen for you).</summary>
    [RelayCommand]
    public void RefreshPorts()
    {
        SerialPorts.Clear();
        foreach (var p in SerialOctetSource.PortNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            SerialPorts.Add(p);
        }
    }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartCommand), nameof(StopCommand), nameof(AnnounceCommand), nameof(ApplyValueCommand),
        nameof(ToggleOutOfServiceCommand), nameof(ApplyReliabilityCommand), nameof(ToggleFunctionCommand), nameof(AddFaultCommand), nameof(RemoveFaultCommand))]
    private bool _isRunning;

    [ObservableProperty]
    private string _status = "Stopped. Pick the objects (or a profile) and press Start.";

    [ObservableProperty]
    private string _counters = "";

    [ObservableProperty]
    private bool _offline;

    [ObservableProperty]
    private SimObjectRow? _selectedObject;

    [ObservableProperty]
    private string _editValue = "";

    [ObservableProperty]
    private ReliabilityChoice _editReliability = ReliabilityChoice.All[0];

    [ObservableProperty]
    private string _faultText = "service=read-property every=3 error=property:unknown-property";

    [ObservableProperty]
    private string? _selectedFault;

    partial void OnSelectedObjectChanged(SimObjectRow? value)
    {
        if (value is null)
        {
            return;
        }

        EditValue = value.Value;
        EditReliability = ReliabilityChoice.All.FirstOrDefault(r => r.Name == value.Reliability) ?? ReliabilityChoice.All[0];
    }

    partial void OnOfflineChanged(bool value)
    {
        if (_sim is { } sim && sim.Offline != value)
        {
            sim.Offline = value;
            Refresh();
        }
    }

    [RelayCommand]
    private void BrowseProfile()
    {
        if (PickOpenFile("Simulator or emulation profile", "Profiles (*.json)|*.json|All files (*.*)|*.*") is { } f)
        {
            ProfilePath = f;
        }
    }

    private bool CanStart() => !IsRunning;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private Task StartAsync() => _main.RunAsync("Start simulator", async () =>
    {
        if (OnMstp)
        {
            await StartMstpAsync();
            return;
        }

        if (!int.TryParse(Port, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port is 0 or > 65535)
        {
            throw new FormatException($"'{Port}' is not a UDP port.");
        }

        var (build, what) = Prepare(onMstp: false);
        if (!IPAddress.IsLoopback(Interface.Address)
            && !_main.Confirm("Start a simulator?", $"Start {what} on {Interface.Display}, UDP {port}?\n\nIt answers Who-Is, reads, writes and COV subscriptions from anything on that network. Do not run it on a live site without permission."))
        {
            Status = "Not started.";
            return;
        }

        // Share the port: the simulator hears broadcasts on it and answers from its own socket, so the client in
        // this window (and other BACnet software on this PC) can run beside it.
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = Interface.Address, Port = port, ReuseAddress = true });
        SimulatedDevice sim;
        try
        {
            sim = build(new NetworkLayer(bip));
        }
        catch
        {
            await bip.DisposeAsync();
            throw;
        }

        await RunAsync(sim, bip.Name);
    });

    /// <summary>The device on an MS/TP line as a master, low-impact master or slave node.</summary>
    private async Task StartMstpAsync()
    {
        var line = MstpLine.Trim();
        if (line.Length == 0)
        {
            throw new FormatException("Pick the serial port (or type pipe:NAME for a named pipe).");
        }

        var options = MstpOptions();
        var (build, what) = Prepare(onMstp: true);
        var pipe = IsPipe(line);
        if (!pipe && !_main.Confirm(MainViewModel.TransmitTitle, $"Start {what} on {line} at {options.BaudRate} baud as MS/TP {MstpRole.ToLowerInvariant()} {options.Mac}?\n\n"
            + $"This transmits on the RS-485 bus. {options.DescribeImpact()}\n\nDo not run it on a live site without permission."))
        {
            Status = "Not started.";
            return;
        }

        IOctetLine octets = pipe
            ? await PipeOctetLine.ConnectAsync(line.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) ? line[5..] : line, options.BaudRate, TimeSpan.FromSeconds(3))
            : SerialOctetLine.Open(line, options.BaudRate);
        MstpPort port;
        try
        {
            port = MstpPort.Start(octets, options);
        }
        catch
        {
            await octets.DisposeAsync();
            throw;
        }

        SimulatedDevice sim;
        try
        {
            sim = build(new NetworkLayer(port));
        }
        catch
        {
            await port.DisposeAsync();
            throw;
        }

        port.Log += m => AddLog("MS/TP: " + m);
        _mstp = port;
        AddLog($"{MstpRole} {options.Mac}: {options.DescribeImpact()}");
        await RunAsync(sim, port.Name);
    }

    private async Task RunAsync(SimulatedDevice sim, string where)
    {
        sim.Log += m => AddLog(m);
        sim.Written += w => AddLog($"Written from the network: {w.Object} {BacnetNames.Of(w.Property)} = {string.Join(", ", w.Value.Select(v => BacnetText.FormatValue(w.Object, w.Property, v)))}"
            + (w.Priority is { } p ? $" at priority {p}" : ""));
        await sim.StartAsync();
        _sim = sim;

        Objects.Clear();
        sim.RunLocked(() =>
        {
            foreach (var o in sim.Objects.Where(o => o.Type != ObjectType.Device))
            {
                Objects.Add(new SimObjectRow(o.Id, BacnetNames.Of(o.Type), o.Function));
            }
        });
        Faults.Clear();
        lock (sim.Faults)
        {
            foreach (var r in sim.Faults)
            {
                Faults.Add(r.ToString());
            }
        }

        Offline = false;
        IsRunning = true;
        Status = $"Running: device {sim.Id.Instance} \"{sim.Device.Name}\" on {where}.";
        AddLog($"Started device {sim.Id.Instance} on {where} with {Objects.Count} objects.");
        _main.Write($"Simulator: device {sim.Id.Instance} running on {where}.");
        Refresh();
        _timer.Start();
    }

    /// <summary>What to build: a .bacdev.json emulation profile, a simulator profile, or object counts.</summary>
    private (Func<NetworkLayer, SimulatedDevice> Build, string What) Prepare(bool onMstp)
    {
        var path = ProfilePath.Trim();
        if (path.EndsWith(".bacdev.json", StringComparison.OrdinalIgnoreCase))
        {
            var profile = DeviceProfile.Load(path);
            if (profile.HasScript)
            {
                AddLog($"{Path.GetFileName(path)} has a script; scripts run only in bactb (emulate --allow-scripts), so this device runs without it.");
            }

            return (network => profile.CreateDevice(network), $"the emulation of {Path.GetFileName(path)}");
        }

        var instance = string.IsNullOrWhiteSpace(Instance) ? (uint?)null
            : uint.TryParse(Instance.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var i) && i < ObjectIdentifier.MaxInstance ? i
            : throw new FormatException($"'{Instance}' is not a device instance (0–4194302).");
        var spec = path.Length > 0 ? SimProfile.Load(path) : SimProfile.FromCounts(ObjectCounts, new SimDeviceOptions());
        spec = spec with
        {
            Device = spec.Device with
            {
                Instance = instance ?? spec.Device.Instance,
                Name = string.IsNullOrWhiteSpace(DeviceName) ? spec.Device.Name : DeviceName.Trim(),
                Password = string.IsNullOrEmpty(Password) ? spec.Device.Password : Password,

                // MS/TP frames carry at most 501 octets of NPDU: 480 is the usual APDU limit there.
                MaxApduAccepted = onMstp ? Math.Min(spec.Device.MaxApduAccepted, 480) : spec.Device.MaxApduAccepted,
            },
        };
        var (objects, rules) = spec.Build();
        return (network =>
        {
            var sim = new SimulatedDevice(network, spec.Device, objects);
            sim.Faults.AddRange(rules);
            return sim;
        }, $"simulated device {spec.Device.Instance}");
    }

    private bool CanStop() => IsRunning;

    [RelayCommand(CanExecute = nameof(CanStop))]
    private async Task StopAsync()
    {
        _timer.Stop();
        _mstp = null;
        if (_sim is { } sim)
        {
            _sim = null;
            await sim.DisposeAsync();
            Counters = $"stopped · {sim.RequestsReceived} requests · {sim.FaultsInjected} faults injected · {sim.CovNotificationsSent} notifications sent";
            AddLog($"Stopped after {sim.RequestsReceived} requests.");
            _main.Write($"Simulator: device {sim.Id.Instance} stopped.");
        }

        IsRunning = false;
        Status = "Stopped.";
    }

    [RelayCommand(CanExecute = nameof(CanStop))]
    private Task AnnounceAsync() => _sim is { } sim ? sim.AnnounceAsync() : Task.CompletedTask;

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void ApplyValue() => Act(row =>
    {
        var sim = _sim!;
        var value = BacnetParse.ParseValue(EditValue.Trim(), null, row.Id, PropertyIdentifier.PresentValue);
        var held = sim.Find(row.Id) is { Function: not null, OutOfService: false };
        if (held)
        {
            sim.SetFunction(row.Id, null);
        }

        sim.SetPresentValue(row.Id, value);
        var commandable = sim.Find(row.Id)?.IsCommandable == true;
        return $"{row.IdText}: {(commandable ? "Relinquish_Default" : "Present_Value")} set to {BacnetText.FormatValue(row.Id, PropertyIdentifier.PresentValue, value)}"
            + (held ? " (its function is held)" : "");
    });

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void ToggleOutOfService() => Act(row =>
    {
        var oos = !(_sim!.Find(row.Id)?.OutOfService ?? false);
        _sim.SetProperty(row.Id, PropertyIdentifier.OutOfService, [BacnetValue.Of(oos)]);
        return $"{row.IdText}: Out_Of_Service {(oos ? "on" : "off")}";
    });

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void ApplyReliability() => Act(row =>
    {
        if (_sim!.Find(row.Id) is not { } o || !o.Has(PropertyIdentifier.Reliability))
        {
            throw new InvalidOperationException($"{row.IdText} has no Reliability property.");
        }

        _sim.SetProperty(row.Id, PropertyIdentifier.Reliability, [BacnetValue.Enumerated(EditReliability.Value)]);
        return $"{row.IdText}: Reliability {EditReliability.Name}";
    });

    /// <summary>Hold the value where it is, or let the object follow its function again.</summary>
    [RelayCommand(CanExecute = nameof(CanStop))]
    private void ToggleFunction() => Act(row =>
    {
        if (row.StartFunction is not { } f)
        {
            throw new InvalidOperationException($"{row.IdText} has no value function.");
        }

        var running = _sim!.Find(row.Id)?.Function is not null;
        _sim.SetFunction(row.Id, running ? null : f);
        return $"{row.IdText}: {(running ? "value held" : $"follows {f} again")}";
    });

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void AddFault()
    {
        try
        {
            var rule = FaultRule.Parse(FaultText.Trim());
            lock (_sim!.Faults)
            {
                _sim.Faults.Add(rule);
            }

            Faults.Add(rule.ToString());
            AddLog($"Fault rule added: {rule}");
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            Status = $"Fault rule: {ex.Message}";
        }
    }

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void RemoveFault()
    {
        if (SelectedFault is not { } text || _sim is not { } sim)
        {
            return;
        }

        var index = Faults.IndexOf(text);
        lock (sim.Faults)
        {
            if (index >= 0 && index < sim.Faults.Count)
            {
                sim.Faults.RemoveAt(index);
            }
        }

        Faults.RemoveAt(index);
        AddLog($"Fault rule removed: {text}");
    }

    [RelayCommand]
    private void ClearLog() => Log.Clear();

    private void Act(Func<SimObjectRow, string> action)
    {
        if (_sim is null || SelectedObject is not { } row)
        {
            Status = "Select an object first.";
            return;
        }

        try
        {
            AddLog(action(row));
            Refresh();
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException or OverflowException)
        {
            Status = $"{row.IdText}: {ex.Message}";
        }
    }

    /// <summary>Copy the device's state into the rows (once a second, and after each change).</summary>
    public void Refresh()
    {
        if (_sim is not { } sim)
        {
            return;
        }

        sim.RunLocked(() =>
        {
            foreach (var row in Objects)
            {
                if (sim.Find(row.Id) is not { } o)
                {
                    continue;
                }

                row.Name = o.Name;
                var (pv, error) = sim.ReadValue(row.Id, PropertyIdentifier.PresentValue);
                row.Value = pv is [var v] ? BacnetText.FormatValue(row.Id, PropertyIdentifier.PresentValue, v)
                    : error is { Code: not ErrorCode.UnknownProperty } e ? BacnetNames.Of(e.Code) : "";
                row.OutOfService = o.OutOfService;
                var reliability = o.Get(PropertyIdentifier.Reliability) is [BacnetValue.EnumeratedValue r] ? r.Value : (uint?)null;
                row.Reliability = reliability is { } rv and not 0 ? ReliabilityChoice.NameOf(rv) : "";
                row.IsFault = reliability is not (null or 0);
                row.Flags = o.Get(PropertyIdentifier.StatusFlags) is [BacnetValue.BitStringValue b] ? FlagsText(b.Value) : "";
                row.Priority = o.IsCommandable ? o.ActivePriority is { } prio ? $"{prio}" : "default" : "";
                row.Function = row.StartFunction is null ? "" : o.Function is { } f ? (o.OutOfService ? $"{f} (paused: out of service)" : f.ToString()) : "held";
            }
        });

        var state = sim.Restarting ? "restarting" : sim.Offline ? "OFF LINE" : sim.Communication == EnableDisable.Disable ? "communication disabled (DCC)" : "on line";
        Counters = $"{state} · {sim.RequestsReceived} requests · {sim.FaultsInjected} faults injected · {sim.CovSubscriptionCount} COV subscriptions · {sim.CovNotificationsSent} notifications"
            + (_mstp is not { } m ? ""
                : m.Options.Slave ? $" · MS/TP slave: {m.RepliesMissed} replies missed, {m.FramesDropped} unsolicited frames dropped"
                : $" · MS/TP {(m.InRing ? $"in the ring, next station {m.NextStation}" : "out of the ring")}, {m.TokensReceived} tokens" + (m.Options.LowImpact ? $", {m.TokensDeclined} declined" : ""));
    }

    private static string FlagsText(BacnetBitString bits)
    {
        string[] names = ["in-alarm", "fault", "overridden", "out-of-service"];
        var set = names.Where((_, i) => i < bits.Count && bits[i]).ToList();
        return set.Count == 0 ? "—" : string.Join(", ", set);
    }

    private void AddLog(string message)
    {
        var line = $"{DateTime.Now:HH:mm:ss}  {message}";
        if (Application.Current?.Dispatcher is { } d && !d.CheckAccess())
        {
            d.BeginInvoke(() => Add(line));
        }
        else
        {
            Add(line);
        }

        void Add(string l)
        {
            Log.Insert(0, l);
            while (Log.Count > MaxLog)
            {
                Log.RemoveAt(Log.Count - 1);
            }
        }
    }

    /// <summary>Stop the device when the window closes.</summary>
    public Task ShutdownAsync() => IsRunning ? StopAsync() : Task.CompletedTask;
}
