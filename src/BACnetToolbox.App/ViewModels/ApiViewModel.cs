using System.Collections.ObjectModel;
using System.Globalization;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Threading;
using BACnetToolbox.Api;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A client in the API tab's list.</summary>
/// <summary>A level in the API tab's list.</summary>
public sealed record ApiLevelChoice(ApiLevel Level, string Display)
{
    /// <summary>What screen readers (and UI automation) announce for the item.</summary>
    public override string ToString() => Display;
}

public sealed record ApiClientRow(string Key, string Name, string Address, string FirstSeen, string LastSeen, long Requests, int EventStreams);

/// <summary>A simulated device or emulated site a client started, in the API tab's list.</summary>
public sealed record ApiSimulatorRow(string Key, string What, string Address, string Level, string StartedBy, string Started, long Requests);

/// <summary>
/// The API tab: the integration API inside the window, sharing its connection. Off until the user starts it;
/// loopback unless the user picks a network (then TLS, after asking). Read only unless the user picks a higher
/// level; then each change is confirmed here (unless the user ticks "allow without asking") and written to an audit
/// file next to the project. The token lives in memory only: it is never logged or saved in the project.
/// </summary>
public sealed partial class ApiViewModel : ObservableObject
{
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _timer;
    private ApiServer? _server;
    private string _token = ApiOptions.NewToken();

    public ApiViewModel(MainViewModel main)
    {
        _main = main;
        ListenChoices = [new InterfaceChoice(IPAddress.Loopback, "127.0.0.1  (this PC only)"), .. main.Interfaces.Where(i => !i.Address.Equals(IPAddress.Any) && !IPAddress.IsLoopback(i.Address))];
        _selectedListen = ListenChoices[0];
        _selectedLevel = LevelChoices[0];
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => Refresh();
    }

    public ObservableCollection<InterfaceChoice> ListenChoices { get; }

    public IReadOnlyList<ApiLevelChoice> LevelChoices { get; } =
    [
        new(ApiLevel.Read, "Read only"),
        new(ApiLevel.Write, "Read and write (writes, relinquish, COV, create objects, clock, text)"),
        new(ApiLevel.DeviceControl, "Read, write and device control (DCC, reinitialize, delete objects, You-Are, broadcasts)"),
    ];

    [ObservableProperty]
    private ApiLevelChoice? _selectedLevel;

    /// <summary>Let changes through without the confirm dialog, until the app closes. Never saved.</summary>
    [ObservableProperty]
    private bool _allowWithoutAsking;

    [ObservableProperty]
    private string _auditPath = "";

    /// <summary>The audit file: next to the project when it has been saved, else in the app's settings folder.</summary>
    public static string AuditFileFor(string projectPath) => projectPath.Length > 0
        ? Path.Combine(Path.GetDirectoryName(Path.GetFullPath(projectPath))!, Path.GetFileNameWithoutExtension(projectPath) + ".api-audit.jsonl")
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "BACnetToolbox", "api-audit.jsonl");

    public ObservableCollection<LiveRow<ApiClientRow>> Clients { get; } = [];

    /// <summary>Simulated devices and emulated sites started by clients; they stop with the API.</summary>
    public ObservableCollection<LiveRow<ApiSimulatorRow>> Simulators { get; } = [];

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StopSimulatorCommand))]
    private LiveRow<ApiSimulatorRow>? _selectedSimulator;

    private bool CanStopSimulator() => SelectedSimulator is not null && IsRunning;

    /// <summary>The person at the app stops a simulator or site a client started (written to the log).</summary>
    [RelayCommand(CanExecute = nameof(CanStopSimulator))]
    private Task StopSimulatorAsync() => _main.RunAsync("Stop simulator", async () =>
    {
        if (_server is { } server && SelectedSimulator is { } row)
        {
            await server.Simulators.StopAnyAsync(row.Value.Key);
            _main.Write($"API: stopped {row.Value.Key} ({row.Value.What}), started by {row.Value.StartedBy}.");
            Refresh();
        }
    });

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartCommand))]
    private InterfaceChoice _selectedListen;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartCommand))]
    private string _portText = ApiOptions.DefaultPort.ToString(CultureInfo.InvariantCulture);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsStopped))]
    [NotifyCanExecuteChangedFor(nameof(StartCommand), nameof(StopCommand), nameof(NewTokenCommand), nameof(CopyAddressCommand), nameof(CopyMcpSetupCommand))]
    private bool _isRunning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TokenText))]
    private bool _showToken;

    [ObservableProperty]
    private string _address = "";

    [ObservableProperty]
    private string _fingerprint = "";

    [ObservableProperty]
    private string _statusText = "Off. Start the API to let scripts, CI, dashboards and assistants use this window's connection.";

    /// <summary>For the status bar: empty while off.</summary>
    [ObservableProperty]
    private string _indicator = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(EndStreamsCommand))]
    private LiveRow<ApiClientRow>? _selectedClient;

    public bool IsStopped => !IsRunning;

    /// <summary>The token, or dots until the user asks to see it (screens get shared).</summary>
    public string TokenText => ShowToken ? _token : new string('•', 24) + "  (Show or Copy)";

    private bool CanStart() => !IsRunning;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private Task StartAsync() => _main.RunAsync("Start API", async () =>
    {
        if (!int.TryParse(PortText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port > 65535)
        {
            throw new FormatException($"'{PortText}' is not a TCP port.");
        }

        var listen = SelectedListen.Address;
        if (ApiOptions.NeedsTls(listen) && !_main.Confirm("Open the API to other computers?",
            $"Listen on {listen}:{port}?\n\nAnyone on that network who has the token can read devices through this window's connection, and connect or disconnect it over B/IP. "
            + "Nothing on a device can change through the API.\n\nThe connection is encrypted with a certificate made for this session: give clients its fingerprint so they can check it."))
        {
            return;
        }

        var level = SelectedLevel?.Level ?? ApiLevel.Read;
        if (level > ApiLevel.Read && !_main.Confirm("Let API clients change devices?",
            $"Start the API at \"{SelectedLevel!.Display}\"?\n\nClients with the token can then {(level == ApiLevel.Write ? "write properties, relinquish priorities, subscribe to COV, create objects, and set the clock of or send a text message to one device" : "write properties, subscribe to COV, create and delete objects, assign device instances, broadcast the time or text messages, and send DeviceCommunicationControl and ReinitializeDevice")} through this window's connection. "
            + $"{(AllowWithoutAsking ? "You ticked \"Allow changes without asking\": they will NOT be confirmed here." : "Each change is shown here for you to allow or refuse.")}\n\nEvery change is written to {AuditFileFor(_main.ProjectPath)}."))
        {
            return;
        }

        var audit = level > ApiLevel.Read ? new AuditFile(AuditFileFor(_main.ProjectPath)) : null;
        _server = await ApiServer.StartAsync(_main.Session, new ApiOptions
        {
            Listen = listen,
            Port = port,
            Token = _token,
            Host = _main,
            DisconnectWhenLost = false,
            Level = level,
            Audit = audit,
            KnownAgentsPath = MstpAnalyzerViewModel.KnownAgentsPath,
            Approve = ApproveAsync,
        }, _main.Write);
        AuditPath = audit?.Path ?? "none (read only)";
        IsRunning = true;
        Address = _server.Url.ToString();
        Fingerprint = _server.Fingerprint ?? "none: plain HTTP, this PC only";
        StatusText = $"On: {ApiServer.Describe(_server.Options.Level)}. Clients send 'Authorization: Bearer <token>'; the description is at {Address}openapi.json. Assistants: Copy MCP setup.";
        _timer.Start();
        Refresh();
    });

    /// <summary>A client asks to change a device: the usual confirm dialog, on the UI thread, unless the user allowed changes for this session.</summary>
    private Task<bool> ApproveAsync(ApiChange change, CancellationToken ct) => MainViewModel.OnUiAsync(() => Task.FromResult(AllowWithoutAsking || _main.Confirm(
        change.Level == ApiLevel.DeviceControl ? MainViewModel.DeviceChangeTitle + " (device control)" : MainViewModel.DeviceChangeTitle,
        $"API client \"{change.Client}\" ({change.Address}) asks to:\n\n{change.Action}\n\nAllow it? (Refusing answers the client with 403.)")));

    [RelayCommand(CanExecute = nameof(IsRunning))]
    private Task StopAsync() => _main.RunAsync("Stop API", StopServerAsync);

    /// <summary>Stop listening (also when the window closes). Running jobs are cancelled and event streams end.</summary>
    public async Task StopServerAsync()
    {
        if (_server is not { } server)
        {
            return;
        }

        _timer.Stop();
        _server = null;
        await server.DisposeAsync();
        IsRunning = false;
        Clients.Clear();
        Simulators.Clear();
        Address = "";
        Fingerprint = "";
        AuditPath = "";
        Indicator = "";
        StatusText = "Off. The token stays the same until you make a new one or restart the app.";
        _main.Write("API stopped.");
    }

    [RelayCommand(CanExecute = nameof(IsStopped))]
    private void NewToken()
    {
        _token = ApiOptions.NewToken();
        OnPropertyChanged(nameof(TokenText));
        _main.Write("API: new token made; the old one no longer works.");
    }

    [RelayCommand]
    private void CopyToken()
    {
        Clipboard.SetText(_token);
        _main.Status = "API token copied.";
    }

    [RelayCommand(CanExecute = nameof(IsRunning))]
    private void CopyAddress()
    {
        Clipboard.SetText(Address);
        _main.Status = "API address copied.";
    }

    /// <summary>
    /// An MCP client entry (Claude Desktop, Claude Code, VS Code …) that runs bactb mcp --url against this API, with
    /// the token in its environment. Through stdio and the REST routes, so it works where security software breaks
    /// HTTP to /mcp.
    /// </summary>
    [RelayCommand(CanExecute = nameof(IsRunning))]
    private void CopyMcpSetup()
    {
        Clipboard.SetText(McpSetup(Address, _token, _server?.Fingerprint));
        _main.Status = "MCP setup copied (it holds the token: paste it only into your assistant's settings).";
    }

    public static string McpSetup(string address, string token, string? fingerprint)
    {
        var exe = Path.Combine(AppContext.BaseDirectory, "bactb.exe");
        List<string> args = ["mcp", "--url", address];
        if (fingerprint is not null)
        {
            args.AddRange(["--fingerprint", fingerprint]);
        }

        var entry = new Dictionary<string, object>
        {
            ["command"] = File.Exists(exe) ? exe : "bactb",
            ["args"] = args,
            ["env"] = new Dictionary<string, string> { ["BACTB_API_TOKEN"] = token },
        };
        return System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, object> { ["mcpServers"] = new Dictionary<string, object> { ["bactb"] = entry } },
            Indented);
    }

    private static readonly System.Text.Json.JsonSerializerOptions Indented = new() { WriteIndented = true };

    private bool CanEndStreams() => SelectedClient is not null;

    [RelayCommand(CanExecute = nameof(CanEndStreams))]
    private void EndStreams()
    {
        if (_server is { } server && SelectedClient is { } row && server.Clients.Disconnect(row.Value.Key))
        {
            _main.Write($"API: ended the event streams of {row.Value.Name} ({row.Value.Address}).");
        }
    }

    private void Refresh()
    {
        if (_server is not { } server)
        {
            return;
        }

        var rows = server.Clients.List().Select(c => new ApiClientRow(
            c.Key, c.Name, c.Address, c.FirstSeenUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.CurrentCulture),
            c.LastSeenUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.CurrentCulture), c.Requests, c.OpenStreams)).ToList();
        LiveList.Sync(Clients, rows, r => r.Key);
        static string Time(DateTime utc) => utc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.CurrentCulture);
        var sims = server.Simulators.All().Select(s => new ApiSimulatorRow(s.Id, $"{s.Kind} {s.Instance}", s.Address, ApiServer.LevelName(s.Level), s.StartedBy, Time(s.StartedUtc), s.Device.RequestsReceived))
            .Concat(server.Simulators.Sites().Select(s => new ApiSimulatorRow(s.Id, $"site \"{s.Name}\", {s.Runner.Devices.Count} devices", string.Join(", ", s.Routers), ApiServer.LevelName(s.Level), s.StartedBy, Time(s.StartedUtc), s.Runner.RequestsReceived)))
            .ToList();
        LiveList.Sync(Simulators, sims, r => r.Key);
        var streams = rows.Sum(r => r.EventStreams);
        var level = server.Options.Level switch { ApiLevel.Write => ", writes", ApiLevel.DeviceControl => ", device control", _ => "" };
        Indicator = $"API on{(server.Options.Listen.Equals(IPAddress.Loopback) ? "" : " (network)")}{level}: {rows.Count} client{(rows.Count == 1 ? "" : "s")}{(streams > 0 ? $", {streams} event stream{(streams == 1 ? "" : "s")}" : "")}";
    }
}
