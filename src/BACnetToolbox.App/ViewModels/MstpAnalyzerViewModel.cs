using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows.Data;
using System.Windows.Threading;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One MS/TP frame (or broken frame) in the list.</summary>
public sealed record MstpFrameRow(long Number, string Time, string Gap, string Status, string Type, string Source, string Destination, int Length, string Summary,
    bool IsProblem, bool IsTokenOrPoll, byte[] Raw)
{
    public string Hex => Convert.ToHexString(Raw);
}

/// <summary>One node's statistics, as the CLI report's table.</summary>
public sealed record MstpNodeRow(byte Mac, string Role, int Frames, int Tokens, int Missed, string HoldAvg, string UseMax, string Pfm, int Requests, int Replies,
    string ReplyAvgMax, int Late, int Errors, int Crc, int Drops, bool IsBad);

/// <summary>A bus event: ring changes, lost tokens, drop-outs, late replies, errors.</summary>
public sealed record MstpEventRow(string Time, string Kind, string Node, string Text, bool IsProblem);

/// <summary>Receiver and analyzer for one MS/TP capture, fed from any thread; the window takes rows and a report from it on its timer.</summary>
internal sealed class MstpAnalysisSession
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private readonly Lock _gate = new();
    private readonly MstpCaptureSession _capture;
    private readonly CaptureClock _clock;
    private List<MstpFrameRow> _pending = [];
    private long _number;
    private long _t0 = long.MinValue;
    private long _lastEnd = long.MinValue;

    public MstpAnalysisSession(int baudRate, TimestampSource source, CaptureClock clock, IPacketWriter? writer)
    {
        _clock = clock;
        BaudRate = baudRate;
        Writer = writer;
        _capture = new MstpCaptureSession(baudRate, source);
        _capture.FrameReceived += OnFrame;
    }

    public int BaudRate { get; }

    public IPacketWriter? Writer { get; private set; }

    public long Frames => Interlocked.Read(ref _number);

    public long FirstTimestamp => _t0;

    public void Feed(SerialChunk chunk)
    {
        lock (_gate)
        {
            _capture.Feed(chunk);
        }
    }

    public void Feed(byte[] octets, long timestamp)
    {
        lock (_gate)
        {
            _capture.Feed(octets, timestamp);
        }
    }

    public void Complete()
    {
        lock (_gate)
        {
            _capture.Complete();
        }
    }

    /// <summary>Close the save file under the lock; returns it so the caller can report the count.</summary>
    public IPacketWriter? CloseWriter()
    {
        lock (_gate)
        {
            var w = Writer;
            Writer = null;
            w?.Dispose();
            return w;
        }
    }

    // Called by the receiver inside Feed, so already under the lock.
    private void OnFrame(MstpCapturedFrame f)
    {
        _number++;
        if (_t0 == long.MinValue)
        {
            _t0 = f.Start;
        }

        var gap = _lastEnd == long.MinValue ? "" : CaptureClock.Milliseconds(f.Start - _lastEnd).ToString("0.0", Inv);
        _lastEnd = f.End;
        if (Writer is { } w)
        {
            var marks = PacketMarks.Inbound | f.Status switch
            {
                MstpFrameStatus.BadHeaderCrc or MstpFrameStatus.BadDataCrc => PacketMarks.CrcError,
                MstpFrameStatus.Truncated => PacketMarks.PacketTooShort,
                MstpFrameStatus.TooLong => PacketMarks.PacketTooLong,
                _ => PacketMarks.None,
            };
            w.WritePacket(_clock.ToUtc(f.End), f.Raw, marks, f.IsValid ? null : f.Status + (f.Error is null ? "" : $": {f.Error}"));
        }

        var frame = f.Frame;
        var summary = f.IsValid && MstpFrame.CarriesNpdu(frame!.FrameType) ? MstpFrameText.NpduSummary(frame.Data)
            : f.IsValid ? "" : f.Error ?? "";

        // A bad header CRC leaves no frame; its header octets (unchecked) still say who it probably was.
        var (type, src, dst) = frame is not null ? (MstpFrame.Describe(frame.FrameType), MstpFrame.Address(frame.Source), MstpFrame.Address(frame.Destination))
            : f.Raw.Length >= 5 && f.Raw[0] == MstpFrame.Preamble1 && f.Raw[1] == MstpFrame.Preamble2
                ? (MstpFrame.Describe((MstpFrameType)f.Raw[2]) + " (unchecked)", MstpFrame.Address(f.Raw[4]) + "?", MstpFrame.Address(f.Raw[3]) + "?")
                : ("?", "", "");
        _pending.Add(new MstpFrameRow(
            _number,
            (CaptureClock.Milliseconds(f.End - _t0) / 1000).ToString("0.000000", Inv),
            gap,
            f.IsValid ? "ok" : f.Status.ToString(),
            type,
            src,
            dst,
            frame?.Data.Length ?? 0,
            summary,
            !f.IsValid || summary.Contains("Error", StringComparison.Ordinal) || summary.Contains("Reject", StringComparison.Ordinal) || summary.Contains("Abort", StringComparison.Ordinal),
            frame?.FrameType is MstpFrameType.Token or MstpFrameType.PollForMaster or MstpFrameType.ReplyToPollForMaster,
            f.Raw));
    }

    public List<MstpFrameRow> TakeRows()
    {
        lock (_gate)
        {
            var rows = _pending;
            _pending = [];
            return rows;
        }
    }

    /// <summary>The report so far, with its live statistics turned into rows and text under the lock.</summary>
    public (MstpBusReport Report, List<MstpNodeRow> Nodes, List<MstpEventRow> Events, string TokenLoop) Report(int maxEvents)
    {
        lock (_gate)
        {
            var r = _capture.Analyzer.Report();
            var t0 = _t0 == long.MinValue ? 0 : _t0;
            var nodes = r.Nodes.Select(n => new MstpNodeRow(
                n.Mac,
                n.Role == MstpNodeRole.Unknown ? "?" : n.Role.ToString().ToLowerInvariant(),
                n.FramesSent,
                n.TokensSent,
                n.MissedTokens,
                Ms(n.TokenHold.Count, n.TokenHold.Mean),
                Ms(n.UsageDelay.Count, n.UsageDelay.Max),
                n.TimesPolled == 0 ? "" : $"{n.PollReplies}/{n.TimesPolled}",
                n.RequestsSent,
                n.RepliesSent,
                n.ReplyLatency.Count == 0 ? "" : string.Create(Inv, $"{n.ReplyLatency.Mean:0.0} / {n.ReplyLatency.Max:0.0}"),
                n.LateReplies,
                n.ErrorsOnItsTurn,
                n.DataCrcErrors,
                n.DropOuts,
                n.MissedTokens + n.LateReplies + n.ErrorsOnItsTurn + n.DataCrcErrors + n.DropOuts > 0)).ToList();
            var events = r.Events.Skip(Math.Max(0, r.Events.Count - maxEvents)).Select(e => new MstpEventRow(
                (CaptureClock.Milliseconds(e.Timestamp - t0) / 1000).ToString("0.000", Inv),
                e.Kind,
                e.Node?.ToString(Inv) ?? "",
                e.Text,
                e.Kind != "ring-change")).ToList();
            return (r, nodes, events, r.TokenLoop.ToString());
        }
    }

    private static string Ms(int count, double value) => count == 0 ? "" : value.ToString("0.0", Inv);
}

/// <summary>
/// The MS/TP analyzer tab: a saved capture (.pcapng/.pcap with link type 165, or a .bactbraw serial log), a remote
/// MS/TP agent (agent://host, passive), a local listen-only RS-485 adapter the user picks, or a simulated bus. Then
/// the frame list (hide token/poll traffic, problems only, hex, decode), the bus report (ring, token loop, Max_Master,
/// errors), per-node statistics, events and hints. Capture is passive: nothing is ever sent on the trunk.
/// </summary>
public sealed partial class MstpAnalyzerViewModel : ObservableObject, IDisposable
{
    private const int MaxRows = 100_000;
    private const int MaxEvents = 2000;
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _timer;
    private MstpAnalysisSession? _session;
    private CancellationTokenSource? _stop;
    private Task? _feed;
    private string _sourceName = "";
    private string _timing = "";

    public MstpAnalyzerViewModel(MainViewModel main)
    {
        _main = main;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _timer.Tick += (_, _) => Pull();
        FramesView = CollectionViewSource.GetDefaultView(Frames);
        FramesView.Filter = o => o is MstpFrameRow r && Matches(r);
    }

    /// <summary>Where first-use agent certificates are pinned; shared with <c>bactb</c>.</summary>
    public static string KnownAgentsPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "BACnetToolbox", "known-agents.json");

    public static IReadOnlyList<int> BaudRates { get; } = [9600, 19200, 38400, 57600, 76800, 115200];

    public RollingRows<MstpFrameRow> Frames { get; } = new(MaxRows);

    public ICollectionView FramesView { get; }

    public ObservableCollection<LiveRow<MstpNodeRow>> Nodes { get; } = [];

    public ObservableCollection<MstpEventRow> Events { get; } = [];

    public ObservableCollection<string> Hints { get; } = [];

    public ObservableCollection<string> SerialPorts { get; } = [];

    /// <summary>Asks the window for a capture file to open.</summary>
    public Func<string, string, string?> PickOpenFile { get; set; } = (_, _) => null;

    /// <summary>Asks the window where to save a capture.</summary>
    public Func<string, string?> PickSaveFile { get; set; } = _ => null;

    /// <summary>Asks the window where to save a report (name, filter).</summary>
    public Func<string, string, string?> PickReportFile { get; set; } = (_, _) => null;

    /// <summary>Reads the agent token from the window's PasswordBox (never bound, never stored).</summary>
    public Func<string> GetAgentToken { get; set; } = () => "";

    [ObservableProperty]
    private string _agentAddress = "";

    [ObservableProperty]
    private string _agentFingerprint = "";

    [ObservableProperty]
    private bool _acceptIntercepted;

    [ObservableProperty]
    private string _agentStatus = "Not connected. The token is kept in memory only; a new agent's certificate is pinned on first use.";

    [ObservableProperty]
    private string? _serialPort;

    [ObservableProperty]
    private int _baudRate = 38400;

    [ObservableProperty]
    private string _savePath = "";

    [ObservableProperty]
    private string _rotateMegabytes = "";

    [ObservableProperty]
    private string _keepFiles = "10";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenFileCommand), nameof(ConnectAgentCommand), nameof(StartSerialCommand), nameof(StartSimulationCommand), nameof(StopCommand), nameof(ClearCommand))]
    private bool _isRunning;

    [ObservableProperty]
    private string _summary = "Open a capture, connect to an MS/TP agent, or listen on a listen-only RS-485 adapter. Nothing is ever sent on the trunk.";

    [ObservableProperty]
    private string _busText = "";

    [ObservableProperty]
    private string _filterText = "";

    [ObservableProperty]
    private bool _hideTokens = true;

    [ObservableProperty]
    private bool _problemsOnly;

    [ObservableProperty]
    private MstpFrameRow? _selectedFrame;

    [ObservableProperty]
    private string _eventsHeader = "Events";

    [ObservableProperty]
    private string _hintsHeader = "Hints";

    partial void OnFilterTextChanged(string value) => FramesView.Refresh();

    partial void OnHideTokensChanged(bool value) => FramesView.Refresh();

    partial void OnProblemsOnlyChanged(bool value) => FramesView.Refresh();

    private bool Matches(MstpFrameRow r)
    {
        if (ProblemsOnly && !r.IsProblem)
        {
            return false;
        }

        if (HideTokens && r.IsTokenOrPoll && !r.IsProblem)
        {
            return false;
        }

        var f = FilterText.Trim();
        return f.Length == 0 || r.Type.Contains(f, StringComparison.OrdinalIgnoreCase) || r.Summary.Contains(f, StringComparison.OrdinalIgnoreCase)
            || r.Source.TrimEnd('?') == f || r.Destination.TrimEnd('?') == f || r.Status.Contains(f, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>List the PC's serial ports. None is chosen: the user picks the listen-only adapter.</summary>
    [RelayCommand]
    public void RefreshPorts()
    {
        var keep = SerialPort;
        SerialPorts.Clear();
        foreach (var p in SerialOctetSource.PortNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            SerialPorts.Add(p);
        }

        SerialPort = keep is not null && SerialPorts.Contains(keep) ? keep : null;
    }

    private bool Idle() => !IsRunning;

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task OpenFileAsync()
    {
        if (PickOpenFile("Open an MS/TP capture", "MS/TP captures (*.pcapng;*.pcap;*.bactbraw)|*.pcapng;*.pcap;*.cap;*.bactbraw|All files (*.*)|*.*") is not { } path)
        {
            return Task.CompletedTask;
        }

        return OpenPathAsync(path);
    }

    /// <summary>Analyze a saved capture: a raw serial log replays its octets; a pcap file feeds its frames at the chosen baud rate.</summary>
    public Task OpenPathAsync(string path) => _main.RunAsync($"Analyze {Path.GetFileName(path)}", async () =>
    {
        if (OctetLogSource.IsOctetLog(path))
        {
            await using var source = OctetLogSource.Open(path);
            var session = Begin(source.BaudRate, source.TimestampSource, source.Clock, null, $"{Path.GetFileName(path)} (raw serial log, {source.BaudRate} baud)");
            try
            {
                await Task.Run(async () =>
                {
                    await foreach (var chunk in source.ReadAsync(CancellationToken.None))
                    {
                        session.Feed(chunk);
                    }
                });
            }
            finally
            {
                End();
            }

            return;
        }

        var packets = await Task.Run(() => CaptureReader.Read(path).Where(p => p.LinkType == LinkTypes.BacnetMsTp).ToList());
        if (packets.Count == 0)
        {
            throw new InvalidDataException($"{Path.GetFileName(path)} has no MS/TP frames (link type 165).");
        }

        var clock = new CaptureClock(packets[0].TimestampUtc, 0);
        var s = Begin(BaudRate, TimestampSource.SerialDriver, clock, null, $"{Path.GetFileName(path)} (timing estimated for {BaudRate} baud)",
            $"Timing: from the capture's packet times (frame ends) and {BaudRate} baud; only as good as the tool that wrote the file.");
        try
        {
            await Task.Run(() =>
            {
                foreach (var p in packets)
                {
                    // Packet timestamps mark the end of the frame.
                    s.Feed(p.Data, clock.ToTimestamp(p.TimestampUtc));
                }
            });
        }
        finally
        {
            End();
        }

        _main.Write($"Analyzed {path}: {packets.Count} MS/TP frames.");
    });

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task ConnectAgentAsync() => _main.RunAsync("Connect to MS/TP agent", async () =>
    {
        var address = AgentAddress.Trim();
        if (address.Length == 0)
        {
            throw new ArgumentException("Give the agent's address, e.g. pi-mstp.local or 192.168.1.60:47900.");
        }

        var token = GetAgentToken();
        if (token.Length == 0)
        {
            throw new ArgumentException("Give the agent's token (from 'bactb-agent init' on the agent).");
        }

        AgentStatus = $"Connecting to {address} …";
        AgentConnection agent;
        try
        {
            agent = await AgentConnection.ConnectAsync(address, new AgentClientOptions
            {
                Token = token,
                Mode = AgentMode.Passive,
                Fingerprint = AgentFingerprint.Trim() is { Length: > 0 } fp ? fp : null,
                KnownAgentsPath = KnownAgentsPath,
                AcceptIntercepted = AcceptIntercepted,
            });
        }
        catch (Exception ex)
        {
            AgentStatus = "Not connected: " + ErrorText.Of(ex);
            throw;
        }

        var w = agent.Welcome;
        AgentStatus = $"Connected to \"{w.Agent}\" at {agent.Endpoint}: {w.Line}, {w.BaudRate} baud, timestamps {w.TimestampSource}, passive. Certificate {agent.Fingerprint}"
            + (agent.FirstUse && AgentFingerprint.Trim().Length == 0 ? " (first use: pinned now; check it against 'bactb-agent fingerprint')" : "")
            + (agent.InterceptedBy is { } by ? $". WARNING: TLS is intercepted by \"{by}\", which can read the token and the traffic." : ".");
        agent.Log += m => _main.Write("Agent: " + m);
        agent.Closed += e =>
        {
            if (e is not null)
            {
                _main.Write("Agent connection closed: " + e.Message);
            }
        };
        try
        {
            StartLive(agent.Source, agent.Clock, $"agent {agent.Endpoint} ({w.Line})", () => AgentStatus = $"Disconnected from {agent.Endpoint} after {agent.ChunksReceived} chunks.");
        }
        catch
        {
            await agent.DisposeAsync();
            throw;
        }

        _main.Write($"Listening to MS/TP agent \"{w.Agent}\" at {agent.Endpoint}.");
    });

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task StartSerialAsync() => _main.RunAsync("Listen on serial port", () =>
    {
        if (SerialPort is not { } name)
        {
            throw new InvalidOperationException("Choose the serial port of a listen-only RS-485 adapter.");
        }

        // Read only: the port is opened for receiving and nothing is ever written to it.
        var source = SerialOctetSource.Open(name, BaudRate);
        try
        {
            StartLive(source, new CaptureClock(), $"{name} at {BaudRate} baud (listen-only)", null);
        }
        catch
        {
            _ = source.DisposeAsync().AsTask();
            throw;
        }

        _main.Write($"Listening on {name} at {BaudRate} baud.");
        return Task.CompletedTask;
    });

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task StartSimulationAsync() => _main.RunAsync("Simulated MS/TP bus", () =>
    {
        var source = new SimulatedOctetSource(new MstpTrafficOptions { BaudRate = BaudRate, Duration = Timeout.InfiniteTimeSpan, Seed = Environment.TickCount });
        StartLive(source, new CaptureClock(), source.Name, null);
        return Task.CompletedTask;
    });

    [RelayCommand]
    private void BrowseSave()
    {
        if (PickSaveFile($"mstp-{DateTime.Now:yyyyMMdd-HHmmss}.pcapng") is { } path)
        {
            SavePath = path;
        }
    }

    private void StartLive(IOctetSource source, CaptureClock clock, string name, Action? ended)
    {
        var (rotate, keep) = CaptureLogFields.Parse(RotateMegabytes, KeepFiles);
        CaptureLogFields.KeepEarlierFile(rotate, () => SavePath, v => SavePath = v, _main.Write);
        var writer = SavePath.Trim() is { Length: > 0 } path
            ? PacketLog.Create(path, LinkTypes.BacnetMsTp, name, $"BACnet MS/TP at {source.BaudRate} baud", (ulong)source.BaudRate, rotate, keep)
            : null;
        var session = Begin(source.BaudRate, source.TimestampSource, clock, writer, name);
        var stop = _stop = new CancellationTokenSource();
        var ct = stop.Token;
        _feed = Task.Run(async () =>
        {
            try
            {
                await foreach (var chunk in source.ReadAsync(ct))
                {
                    session.Feed(chunk);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _main.Write($"MS/TP source ended: {ErrorText.Of(ex)}");
            }
            finally
            {
                session.Complete();
                await source.DisposeAsync();
                ended?.Invoke();
                if (!ct.IsCancellationRequested)
                {
                    // Unplugged adapter, closed pipe, dropped agent: stop, so the tab does not show a dead capture as running.
                    System.Windows.Application.Current?.Dispatcher.BeginInvoke(() =>
                    {
                        if (ReferenceEquals(_stop, stop) && StopCommand.CanExecute(null))
                        {
                            _main.Write($"MS/TP source {name} ended; capture stopped.");
                            StopCommand.Execute(null);
                        }
                    });
                }
            }
        }, CancellationToken.None);
    }

    private bool CanStop() => IsRunning;

    [RelayCommand(CanExecute = nameof(CanStop))]
    private async Task StopAsync()
    {
        if (_stop is { } stop)
        {
            await stop.CancelAsync();
            if (_feed is { } feed)
            {
                await feed;
            }

            stop.Dispose();
            _stop = null;
            _feed = null;
        }

        if (_session?.CloseWriter() is { } writer)
        {
            _main.Write($"Saved {writer.Packets} frames to {PacketLog.Describe(writer, SavePath.Trim())}.");
        }

        End();
        _main.Write($"MS/TP capture stopped: {_session?.Frames ?? 0} frames from {_sourceName}.");
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private void Clear()
    {
        _session = null;
        Reset();
        Summary = "Cleared.";
        SaveReportCommand.NotifyCanExecuteChanged();
    }

    private bool HasReport() => _session is not null;

    /// <summary>The bus report of what has been analyzed so far, as PDF or HTML.</summary>
    [RelayCommand(CanExecute = nameof(HasReport))]
    private void SaveReport()
    {
        if (_session is not { } session || PickReportFile($"mstp-report-{DateTime.Now:yyyyMMdd-HHmm}.pdf", "PDF report (*.pdf)|*.pdf|HTML report (*.html)|*.html") is not { } path)
        {
            return;
        }

        var (report, _, _, _) = session.Report(0);
        HealthReports.Mstp(report, _sourceName).Save(path);
        _main.Write($"Report saved to {path}.");
    }

    /// <summary>Open the selected frame in the decoder tab.</summary>
    [RelayCommand]
    private void DecodeSelected()
    {
        if (SelectedFrame is not { } row)
        {
            return;
        }

        _main.Decoder.Hex = string.Join(" ", row.Raw.Select(b => b.ToString("X2", Inv)));
        _main.Decoder.DecodeCommand.Execute(null);
        _main.SelectedTab = 4;
    }

    private void Reset()
    {
        Frames.Clear();
        Nodes.Clear();
        Events.Clear();
        Hints.Clear();
        BusText = "";
        EventsHeader = "Events";
        HintsHeader = "Hints";
    }

    private MstpAnalysisSession Begin(int baud, TimestampSource timestamps, CaptureClock clock, IPacketWriter? writer, string name, string? timing = null)
    {
        Reset();
        _session = new MstpAnalysisSession(baud, timestamps, clock, writer);
        SaveReportCommand.NotifyCanExecuteChanged();
        _sourceName = name;
        _timing = timing ?? (timestamps == TimestampSource.SerialDriver
            ? "Timing: serial-driver timestamps; gaps and delays are smeared by USB latency."
            : "Timing: fine (agent or exact timestamps).");
        IsRunning = true;
        Summary = name + " …";
        _timer.Start();
        return _session;
    }

    private void End()
    {
        _timer.Stop();
        IsRunning = false;
        Pull();
    }

    /// <summary>Move new frames into the list and refresh the report.</summary>
    private void Pull()
    {
        if (_session is not { } session)
        {
            return;
        }

        foreach (var row in session.TakeRows())
        {
            Frames.AddRolling(row);
        }

        var (r, nodes, events, loop) = session.Report(MaxEvents);
        LiveList.Sync(Nodes, [.. nodes], n => n.Mac);
        LiveList.Sync(Events, [.. events]);
        LiveList.Sync(Hints, [.. r.Hints]);
        EventsHeader = r.Events.Count == 0 ? "Events (none)" : $"Events ({r.Events.Count})";
        HintsHeader = r.Hints.Count == 0 ? "Hints (none)" : $"Hints ({r.Hints.Count})";
        var errors = r.HeaderCrcErrors + r.DataCrcErrors + r.TruncatedFrames + r.TooLongFrames + r.LineErrors;
        Summary = string.Create(Inv, $"{_sourceName}: {r.DurationSeconds:0.0} s at {r.BaudRate} baud, {r.ValidFrames} good frames, {errors} errors, utilisation {100 * r.Utilisation:0.#}%")
            + (Frames.Dropped > 0 ? $" · list shows the latest {Frames.Count:N0} frames (the {Frames.Dropped:N0} before them are analyzed and in any saved file)" : "")
            + (IsRunning ? " · running" : "");
        var lines = new List<string>
        {
            "Frames: " + string.Join(", ", r.FramesByType.OrderBy(kv => (byte)kv.Key).Select(kv => $"{MstpFrame.Describe(kv.Key)} {kv.Value}")),
            $"Errors: header CRC {r.HeaderCrcErrors}, data CRC {r.DataCrcErrors}, truncated {r.TruncatedFrames}, too long {r.TooLongFrames}, UART {r.LineErrors}, noise octets {r.NoiseOctets}",
            r.Ring.Count > 0 ? $"Token ring: {string.Join(" → ", r.Ring)} → {r.Ring[0]}" + (r.RingChanges > 0 ? $"   ({r.RingChanges} changes)" : "") : "Token ring: none seen yet",
            "Token loop: " + loop,
            r.HighestMaster is { } hm
                ? string.Create(Inv, $"Max_Master: highest master {hm}, polled up to {r.HighestPolled?.ToString(Inv) ?? "—"}, {100 * r.PollOverhead:0.#}% of the time waiting on unanswered polls") + (r.SuggestedMaxMaster is { } s ? $" → suggest {s}" : "")
                : "Max_Master: no masters seen yet",
            $"Lost tokens: {r.LostTokens}",
            _timing,
        };
        BusText = string.Join(Environment.NewLine, lines);
    }


    public void Dispose()
    {
        _stop?.Dispose();
        _session?.CloseWriter();
    }

    /// <summary>Stop any live source when the window closes.</summary>
    public Task ShutdownAsync() => IsRunning && _stop is not null ? StopAsync() : Task.CompletedTask;
}
