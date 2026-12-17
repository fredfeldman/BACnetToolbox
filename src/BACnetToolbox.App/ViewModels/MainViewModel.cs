using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Windows;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Sc;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A local IPv4 address to bind to, or "all interfaces".</summary>
public sealed record InterfaceChoice(IPAddress Address, string Display)
{
    public override string ToString() => Display;
}

/// <summary>
/// The main window: connection (B/IP port, optional foreign-device registration), discovery into a network
/// map, and the panels for the selected node. Owns the client and the COV monitor while connected.
/// </summary>
public sealed partial class MainViewModel : ObservableObject, IAsyncDisposable
{
    private readonly Dictionary<uint, DeviceNode> _devices = [];

    public MainViewModel()
    {
        Interfaces = [new InterfaceChoice(IPAddress.Any, "All interfaces"), .. LocalInterfaces()];

        // With one network that is the choice; with several the user picks (Connect says so if they don't).
        var networks = Interfaces.Where(i => !i.Address.Equals(IPAddress.Any) && !IPAddress.IsLoopback(i.Address)).ToList();
        _selectedInterface = networks.Count == 1 ? networks[0] : Interfaces[0];
        Properties = new PropertiesViewModel(this);
        Cov = new CovViewModel(this);
        Schedule = new ScheduleViewModel(this);
        Trend = new TrendViewModel(this);
        Decoder = new DecoderViewModel(this);
        Sc = new ScViewModel(this);
        Simulator = new SimulatorViewModel(this);
        Analyzer = new AnalyzerViewModel(this);
        Mstp = new MstpAnalyzerViewModel(this);
        Testing = new TestingViewModel(this);
        Files = new FilesViewModel(this);
        Alarms = new AlarmsViewModel(this);
        Manage = new ManageViewModel(this);
        Audit = new AuditViewModel(this);
        Tools = new ToolsViewModel(this);
        Session.Log += Write;
        Session.DeviceHeard += OnIAm;
        Session.CovUpdated += Cov.OnUpdate;
        Session.ConnectionLost += ConnectionLost;
        Session.RouterHeard += r => Application.Current?.Dispatcher.BeginInvoke(() => AddRouter(r));
        Api = new ApiViewModel(this);
    }

    /// <summary>The connection and what hangs off it, shared with the integration API.</summary>
    public ToolboxSession Session { get; } = new();

    public ObservableCollection<InterfaceChoice> Interfaces { get; }

    public ObservableCollection<TreeNode> Networks { get; } = [];

    public ObservableCollection<string> Log { get; } = [];

    public PropertiesViewModel Properties { get; }

    public CovViewModel Cov { get; }

    public ScheduleViewModel Schedule { get; }

    public TrendViewModel Trend { get; }

    public DecoderViewModel Decoder { get; }

    public ScViewModel Sc { get; }

    public SimulatorViewModel Simulator { get; }

    public AnalyzerViewModel Analyzer { get; }

    public MstpAnalyzerViewModel Mstp { get; }

    public TestingViewModel Testing { get; }

    public FilesViewModel Files { get; }

    /// <summary>The device management tab.</summary>
    public ManageViewModel Manage { get; }

    /// <summary>The audit log tab.</summary>
    public AuditViewModel Audit { get; }

    public AlarmsViewModel Alarms { get; }

    public ToolsViewModel Tools { get; }

    /// <summary>The device selected in the network map (or the device of the selected object); the testing tab works on it.</summary>
    public DeviceNode? CurrentDevice { get; private set; }

    /// <summary>The datalinks the window can connect over.</summary>
    public IReadOnlyList<string> Datalinks { get; } = [BipLink, MstpLink, ScLink];

    public const string BipLink = "B/IP";

    public const string ScLink = "BACnet/SC";

    public BacnetClient? Client => Session.Client;

    public DeviceExplorer? Explorer => Session.Explorer;

    public CovMonitor? Monitor => Session.Monitor;

    public SchedulesAndTrends? SchedulesAndTrends => Session.Schedules;

    /// <summary>The message for an action that needs a connection (Disconnect, or a project opened without connecting).</summary>
    public const string NotConnected = "Not connected: press Connect first (an opened project only shows the devices last found).";

    /// <summary>The explorer, or a clear "connect first" error instead of a crash.</summary>
    public DeviceExplorer ConnectedExplorer => Explorer ?? throw new InvalidOperationException(NotConnected);

    /// <summary>The COV monitor, or a clear "connect first" error.</summary>
    public CovMonitor ConnectedMonitor => Monitor ?? throw new InvalidOperationException(NotConnected);

    /// <summary>Schedules and trend logs, or a clear "connect first" error.</summary>
    public SchedulesAndTrends ConnectedSchedules => SchedulesAndTrends ?? throw new InvalidOperationException(NotConnected);

    /// <summary>The OK/Cancel dialog (title, text, warning icon), set by the window.</summary>
    public Func<string, string, bool, bool> ConfirmDialog { get; set; } = (_, _, _) => true;

    /// <summary>Asks the user to confirm an action that changes a device.</summary>
    public bool Confirm(string text) => ConfirmDialog(DeviceChangeTitle, text, true);

    /// <summary>Asks the user to confirm something that is not a change to a device, under its own title.</summary>
    public bool Confirm(string title, string text, bool warning = true) => ConfirmDialog(title, text, warning);

    public const string DeviceChangeTitle = "Change a device?";
    public const string TransmitTitle = "Transmit on the bus?";

    /// <summary>A yes/no question that changes nothing on a device (set by the window).</summary>
    public Func<string, bool> Ask { get; set; } = _ => false;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsBip), nameof(IsSc))]
    private string _datalink = BipLink;

    /// <summary>B/IP settings (interface, port, BBMD) apply.</summary>
    public bool IsBip => Datalink == BipLink;

    /// <summary>BACnet/SC: its settings are on its tab.</summary>
    public bool IsSc => Datalink == ScLink;

    [ObservableProperty]
    private InterfaceChoice _selectedInterface;

    [ObservableProperty]
    private string _port = "47808";

    [ObservableProperty]
    private string _bbmd = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(ConnectCommand), nameof(DisconnectCommand), nameof(DiscoverCommand))]
    private bool _isConnected;

    [ObservableProperty]
    private string _status = "Not connected. Choose an interface and press Connect.";

    [ObservableProperty]
    private string _whoIsLow = "";

    [ObservableProperty]
    private string _whoIsHigh = "";

    [ObservableProperty]
    private string _discoverSeconds = "3";

    [ObservableProperty]
    private bool _confirmWrites = true;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private TreeNode? _selectedNode;

    /// <summary>Index of the visible tab: 0 properties, 1 COV, 2 schedule, 3 trend, 4 decoder, 5 BACnet/SC, 6 simulator, 7 IP analyzer, 8 MS/TP analyzer, 9 testing, 10 tools, 11 files, 12 alarms.</summary>
    [ObservableProperty]
    private int _selectedTab;

    public void Write(string message)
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
            while (Log.Count > 500)
            {
                Log.RemoveAt(Log.Count - 1);
            }
        }
    }

    /// <summary>Confirm a change to a device when "Confirm writes" is on.</summary>
    public bool ConfirmChange(string what) => !ConfirmWrites || Confirm(what);

    /// <summary>Run <paramref name="action"/> with the busy flag set; errors go to the log and the status line.</summary>
    public async Task RunAsync(string what, Func<Task> action)
    {
        IsBusy = true;
        Status = what + " …";
        try
        {
            await action();
            Status = what + " — done.";
        }
        catch (Exception ex) when (ex is BacnetServiceException or TimeoutException or InvalidOperationException or FormatException or ArgumentException or SocketException or IOException or ScConnectException
            or System.Security.Authentication.AuthenticationException or UnauthorizedAccessException or InvalidDataException or OperationCanceledException)
        {
            if (ex is OperationCanceledException)
            {
                ex = new TimeoutException("no answer in time", ex);
            }

            // The status line holds one line; a longer message (a list of choices, say) is in full in the log.
            var text = ErrorText.Of(ex);
            var lines = text.Split('\n', 2);
            Status = $"{what}: {lines[0].TrimEnd()}{(lines.Length > 1 ? " (see the log)" : "")}";
            Write($"{what} failed: {text}" + (text == ex.Message.Trim() ? "" : $" [{ex.Message.Trim()}]"));
        }
        catch (Exception ex)
        {
            // A bug, not a network or input problem: say so, keep the app running, keep the details in the log.
            Status = $"{what}: unexpected error ({ex.GetType().Name}). See the log.";
            Write($"{what} failed unexpectedly: {ex}");
        }
        finally
        {
            IsBusy = false;
        }
    }

    private bool CanConnect() => !IsConnected;

    [RelayCommand(CanExecute = nameof(CanConnect))]
    private Task ConnectAsync() => RunAsync("Connect", async () =>
    {
        if (IsMstp)
        {
            if (await OpenMstpAsync() is not var (mstp, agent))
            {
                Write("Not connected: the MS/TP join was not confirmed.");
                return;
            }

            Start(mstp, agent);
            Write($"Connected: {mstp.Name}");
            return;
        }

        if (IsSc)
        {
            SelectedTab = 5;
            var sc = await Sc.OpenAsync();
            Start(sc);
            Write($"Connected: {sc.Name}");
            return;
        }

        if (!int.TryParse(Port, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port > 65535)
        {
            throw new FormatException($"'{Port}' is not a UDP port.");
        }

        IPEndPoint? bbmd = null;
        if (!string.IsNullOrWhiteSpace(Bbmd))
        {
            bbmd = BipAddress.Parse(Bbmd.Trim()).ToEndPoint();
        }

        var local = DatalinkFactory.ResolveLocal(SelectedInterface.Address, bbmd is not null, "under Interface (the network the controllers are on)");
        var bip = await DatalinkFactory.OpenBipAsync(new BipPortOptions { LocalAddress = local, Port = port, ReuseAddress = true, ForeignDeviceBbmd = bbmd }, Write);
        Start(bip);
        Write($"Connected: {bip.Name}");
    });

    /// <param name="askAboutMap">False for an API client's connect: no dialog; the map keeps its devices.</param>
    private void Start(IDatalinkPort port, AgentConnection? agent = null, bool askAboutMap = true)
    {
        // Devices found over another kind of link (B/IP, MS/TP, SC) have addresses that mean nothing on this one.
        var title = ThisNetworkTitle(port);
        if (Networks.OfType<NetworkNode>().FirstOrDefault(n => n.Network is null) is { } local && local.Title != title)
        {
            if (askAboutMap && _devices.Count > 0 && Ask($"The network map shows {_devices.Count} device(s) found over {local.Title[(local.Title.IndexOf('(') + 1)..^1]}. "
                + $"You are now connecting over {LinkName(port)}.\n\nClear the map, so the two do not mix? (The watch list and settings stay.)"))
            {
                ApplySite(new BACnetToolbox.Project.Model.SiteSnapshot());
                Write("Network map cleared for the new connection.");
            }
            else
            {
                local.Title = title;
            }
        }

        // MS/TP is slower, and a low-impact node first waits to be polled into the ring.
        Session.Attach(port, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(IsMstp ? 6 : 3), Retries = 2 }, agent);
        MstpNode = port as MstpPort;
        IsConnected = true;
    }

    private bool CanDisconnect() => IsConnected;

    /// <summary>
    /// The line under the connection died (adapter unplugged, agent gone): disconnect, so nothing shows as
    /// connected that is not. Ignored if that port is no longer the connection (Disconnect already ran).
    /// </summary>
    private void ConnectionLost(IDatalinkPort port, string why) => Application.Current?.Dispatcher.BeginInvoke(async () =>
    {
        if (!IsConnected || !ReferenceEquals(Session.Port, port))
        {
            return;
        }

        Write($"Connection lost: {why}. Disconnecting.");
        await DisconnectAsync();
        Status = $"Connection lost: {why}. Connect again when the line is back.";
    });

    [RelayCommand(CanExecute = nameof(CanDisconnect))]
    private async Task DisconnectAsync()
    {
        // The session cancels the COV subscriptions; the Recipient_List is left before the client goes.
        // Whatever fails on the way, the window ends up disconnected, as the session does.
        try
        {
            await Session.DisconnectAsync(async () =>
            {
                Cov.Clear();
                Audit.Disconnected();
                await Alarms.StopAsync();
            });
        }
        finally
        {
            Cov.Clear();
            Sc.Detach();
            MstpNode = null;
            CurrentDevice = null;
            Testing.DeviceChanged(null);
            Files.DeviceChanged(null);
            Alarms.DeviceChanged(null);
            Manage.DeviceChanged(null);
            Audit.DeviceChanged(null);
            IsConnected = false;

            // What the panels show came over this connection: clear them, so nothing from it is written back later.
            // The network map stays (it is the project's site); Discover after reconnecting updates it.
            Properties.Reset();
            Schedule.Reset();
            Trend.Reset();
        }

        Status = "Disconnected.";
        Write("Disconnected.");
    }

    [RelayCommand(CanExecute = nameof(CanDisconnect))]
    private Task DiscoverAsync() => RunAsync("Discover", async () =>
    {
        uint? low = ParseInstance(WhoIsLow);
        uint? high = ParseInstance(WhoIsHigh);
        if (low is null != high is null)
        {
            throw new FormatException("Give both ends of the instance range, or neither.");
        }

        var seconds = double.TryParse(DiscoverSeconds, NumberStyles.Float, CultureInfo.InvariantCulture, out var s) && s > 0 ? s : 3;
        // Devices and routers reach the map through the session's events (also for discoveries by API clients).
        var found = await Session.DiscoverAsync(low, high, TimeSpan.FromSeconds(seconds));
        Write($"Who-Is: {found.Devices.Count} device(s) answered.");
        if (MstpNodeState() is { } state)
        {
            Write(state);
        }
    });

    private static uint? ParseInstance(string text) =>
        string.IsNullOrWhiteSpace(text) ? null
        : uint.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v) && v <= ObjectIdentifier.MaxInstance ? v
        : throw new FormatException($"'{text}' is not a device instance (0–4194303).");

    private void OnIAm(DiscoveredDevice device) => Application.Current?.Dispatcher.BeginInvoke(() => AddDevice(device));

    private void AddDevice(DiscoveredDevice device)
    {
        if (_devices.TryGetValue(device.Instance, out var known))
        {
            known.Update(device, null);
            return;
        }

        var network = NetworkFor(device.Address.Remote?.Network);
        var node = new DeviceNode(device);
        _devices[device.Instance] = node;

        // Keep devices in instance order.
        var index = network.Children.TakeWhile(c => c is not DeviceNode d || d.Device.Instance < device.Instance).Count();
        network.Children.Insert(index, node);
    }

    private void AddRouter(RouterInfo router)
    {
        var local = NetworkFor(null);
        if (local.Children.OfType<RouterNode>().Any(r => r.Router.Mac.AsSpan().SequenceEqual(router.Mac)))
        {
            return;
        }

        local.Children.Insert(0, new RouterNode(router));
        foreach (var n in router.Networks)
        {
            var net = NetworkFor(n);
            net.Detail = $"via router {BacnetAddress.FormatMac(router.Mac)}";
        }
    }

    private static string LinkName(IDatalinkPort? port) => port switch { ScPort => ScLink, BipPort or null => BipLink, _ => MstpLink };

    private static string ThisNetworkTitle(IDatalinkPort? port) => $"This network ({LinkName(port)})";

    private NetworkNode NetworkFor(ushort? network)
    {
        var existing = Networks.OfType<NetworkNode>().FirstOrDefault(n => n.Network == network);
        if (existing is not null)
        {
            return existing;
        }

        var node = new NetworkNode(network, network is { } n ? $"Network {n}" : ThisNetworkTitle(Session.Port));
        var index = network is null ? 0 : Networks.OfType<NetworkNode>().TakeWhile(x => x.Network is null || x.Network < network).Count();
        Networks.Insert(index, node);
        return node;
    }

    partial void OnSelectedTabChanged(int value)
    {
        if (value == 7)
        {
            Analyzer.LoadDevices();
        }
        else if (value == 8 && Mstp.SerialPorts.Count == 0)
        {
            Mstp.RefreshPorts();
        }
    }

    partial void OnSelectedNodeChanged(TreeNode? value)
    {
        if ((value as DeviceNode ?? (value as ObjectNode)?.DeviceNode) is { } current)
        {
            CurrentDevice = current;
            Testing.DeviceChanged(current);
            Files.DeviceChanged(current);
            Alarms.DeviceChanged(current);
            Manage.DeviceChanged(current);
            Audit.DeviceChanged(current);
        }

        switch (value)
        {
            case DeviceNode device:
                _ = OpenDeviceAsync(device);
                break;
            case ObjectNode obj:
                _ = OpenObjectAsync(obj);
                break;
        }
    }

    private Task OpenDeviceAsync(DeviceNode node) => RunAsync($"Read device {node.Device.Instance}", async () =>
    {
        // Picking the device to test (or to take files or alarms from) should not leave the testing, files or alarms tab.
        if (SelectedTab is not (9 or 11 or 12 or 13))
        {
            SelectedTab = 0;
        }

        if (await Properties.LoadAsync(node, node.Id) && Properties.Rows.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectName)?.Value is { Length: > 0 } name)
        {
            // The grid shows character strings in quotes; the device's name is what is inside them.
            node.Update(node.Device, name is ['"', .., '"'] ?name[1..^1] : name);
            if (CurrentDevice == node)
            {
                Testing.DeviceChanged(node);
                Files.DeviceChanged(node);
                Alarms.DeviceChanged(node);
                Manage.DeviceChanged(node);
                Audit.DeviceChanged(node);
            }
        }

        if (!node.ObjectsLoaded)
        {
            await LoadObjectsAsync(node);
        }
    });

    /// <summary>Read the device's Object_List again (after CreateObject or DeleteObject) and redraw its branch of the map.</summary>
    public Task ReloadObjectsAsync(DeviceNode node) => LoadObjectsAsync(node);

    private async Task LoadObjectsAsync(DeviceNode node)
    {
        var explorer = ConnectedExplorer;
        var progress = new Progress<(int Done, int Total)>(p => Status = $"Object_List {p.Done}/{p.Total} …");
        var ids = await explorer.ReadObjectListAsync(node.Address, node.Id, progress);
        var names = await explorer.ReadObjectNamesAsync(node.Address, ids, new Progress<(int Done, int Total)>(p => Status = $"Object names {p.Done}/{p.Total} …"));
        node.Children.Clear();
        foreach (var group in names.Where(e => e.Id.Type != ObjectType.Device).GroupBy(e => e.Id.Type).OrderBy(g => BacnetNames.Of(g.Key), StringComparer.Ordinal))
        {
            var typeNode = new ObjectTypeNode(group.Key, group.Count());
            foreach (var e in group.OrderBy(e => e.Id.Instance))
            {
                typeNode.Children.Add(new ObjectNode(node, e));
            }

            node.Children.Add(typeNode);
        }

        node.ObjectsLoaded = true;
        node.IsExpanded = true;
        Write($"Device {node.Device.Instance}: {ids.Count} objects.");
    }

    private Task OpenObjectAsync(ObjectNode node) => RunAsync($"Read {node.Id}", async () =>
    {
        switch (node.Id.Type)
        {
            case ObjectType.Schedule:
                SelectedTab = 2;
                await Schedule.LoadAsync(node);
                break;
            case ObjectType.TrendLog:
                SelectedTab = 3;
                Trend.Select(node);
                break;
            default:
                if (SelectedTab is not (0 or 1))
                {
                    SelectedTab = 0;
                }

                break;
        }

        await Properties.LoadAsync(node.DeviceNode, node.Id);
    });

    private static IEnumerable<InterfaceChoice> LocalInterfaces()
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback))
        {
            foreach (var a in nic.GetIPProperties().UnicastAddresses.Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork))
            {
                yield return new InterfaceChoice(a.Address, $"{a.Address}/{a.PrefixLength}  {nic.Name}");
            }
        }

        yield return new InterfaceChoice(IPAddress.Loopback, "127.0.0.1  loopback");
    }

    public async ValueTask DisposeAsync()
    {
        await Api.StopServerAsync();
        await Simulator.ShutdownAsync();
        await Analyzer.ShutdownAsync();
        Analyzer.Dispose();
        await Mstp.ShutdownAsync();
        Mstp.Dispose();
        Testing.Shutdown();
        Testing.Dispose();
        Files.Dispose();
        if (IsConnected)
        {
            await DisconnectAsync();
        }

        Alarms.Dispose();
        Manage.Dispose();
        Audit.Dispose();
    }
}
