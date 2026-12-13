using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Windows.Data;
using System.Windows.Threading;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Transport.Pcap;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One BACnet/IP packet in the list.</summary>
public sealed record IpPacketRow(long Number, DateTime TimeUtc, string Source, string Destination, string Bvlc, string Kind, string Invoke, string Summary, string? Problem, bool IsBroadcast, byte[] Payload)
{
    public string TimeText => TimeUtc.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);

    public bool IsProblem => Problem is not null || Kind is "Error" or "Reject" or "Abort";

    public string Hex => Convert.ToHexString(Payload);

    public static IpPacketRow From(BipPacket p) => new(p.Number, p.TimestampUtc, p.Source.ToString(), p.Destination.ToString(), BipPacketText.Bvlc(p), BipPacketText.Kind(p),
        p.Apdu is { } a ? BipPacketText.InvokeOf(a) : "", BipPacketText.Summary(p), p.Problem, p.IsBroadcast, p.Payload);
}

/// <summary>A health-check finding.</summary>
public sealed record IpFindingRow(string Severity, string Kind, string Text, string Who, string First, long Count, bool IsProblem, bool IsWarning)
{
    public static IpFindingRow From(IpFinding f) => new(f.Severity.ToString(), f.Kind, f.Text, f.Who ?? "",
        f.First is { } t ? t.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture) : "", f.Count, f.Severity == FindingSeverity.Problem, f.Severity == FindingSeverity.Warning);
}

/// <summary>Traffic of one device.</summary>
public sealed record IpDeviceRow(string Address, string Instance, long RequestsReceived, long RequestsSent, long Replies, long Timeouts, long Retries, long Rejects, long Aborts,
    string Errors, string MedianMs, string MaxMs, long Cov, long Broadcasts)
{
    public static IpDeviceRow From(IpDeviceStats d)
    {
        var inv = CultureInfo.InvariantCulture;
        var sorted = d.LatencyMs.Order().ToList();
        return new IpDeviceRow(d.Address, d.Instance?.ToString(inv) ?? "", d.RequestsReceived, d.RequestsSent, d.Replies, d.Timeouts, d.Retries, d.Rejects, d.Aborts,
            string.Join("; ", d.Errors.Select(e => $"{e.Key} {e.Value}")),
            sorted.Count == 0 ? "" : sorted[sorted.Count / 2].ToString("0.0", inv), sorted.Count == 0 ? "" : sorted[^1].ToString("0.0", inv), d.CovNotifications, d.Broadcasts);
    }
}

/// <summary>A confirmed request and what came back.</summary>
public sealed record IpTransactionRow(string Time, string Client, string Server, byte Invoke, string Service, string Outcome, string LatencyMs, int Segments, int Retries, bool IsBad)
{
    public static IpTransactionRow From(IpTransaction t) => new(t.Time.ToLocalTime().ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture), t.Client, t.Server, t.InvokeId,
        Protocol.BacnetNames.Of(t.Service), t.Outcome, t.LatencyMs?.ToString("0.0", CultureInfo.InvariantCulture) ?? "", t.Segments, t.Retries,
        t.Outcome != "ok");
}

/// <summary>The rolling-log fields of the analyzer tabs: empty Rotate MB means one file.</summary>
internal static class CaptureLogFields
{
    /// <summary>
    /// A single-file capture never replaces the file an earlier one saved: if it is there, Save to moves on to
    /// "name (2).pcapng" and the log says so. A rolling log numbers its own files.
    /// </summary>
    public static void KeepEarlierFile(double? rotateMegabytes, Func<string> get, Action<string> set, Action<string> write)
    {
        var path = get().Trim();
        if (path.Length == 0 || rotateMegabytes is not null)
        {
            return;
        }

        var free = BACnetToolbox.Project.Capture.PacketLog.FreePath(path);
        if (free != path)
        {
            set(free);
            write($"{System.IO.Path.GetFileName(path)} is already there (an earlier capture), so this one is saved as {System.IO.Path.GetFileName(free)}.");
        }
    }

    public static (double? RotateMegabytes, int KeepFiles) Parse(string rotate, string keep)
    {
        double? mb = null;
        if (rotate.Trim().Length > 0)
        {
            mb = double.TryParse(rotate.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) && v >= 0.01
                ? v : throw new FormatException($"Rotate MB: '{rotate}' is not a size in megabytes (at least 0.01), or leave it empty for one file.");
        }

        var files = 10;
        if (keep.Trim().Length > 0 && !(int.TryParse(keep.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out files) && files >= 1))
        {
            throw new FormatException($"Keep: '{keep}' is not a whole number of files, at least 1.");
        }

        return (mb, files);
    }
}

/// <summary>A broadcaster or a service with its count.</summary>
public sealed record IpCountRow(string Name, long Count, string PerMinute);

/// <summary>
/// Reader and analyzer for one capture, fed from any thread (the capture driver, the Pi feed, a file reader); the
/// window takes new packet rows and a report from it on its timer.
/// </summary>
internal sealed class AnalysisSession
{
    private readonly Lock _gate = new();
    private readonly BipPacketReader _reader = new();
    private readonly BipAnalyzer _analyzer = new();
    private List<IpPacketRow> _pending = [];

    public long Frames { get; private set; }

    public void Feed(DateTime timeUtc, ushort linkType, byte[] data)
    {
        lock (_gate)
        {
            Frames++;
            if (_reader.Read(timeUtc, linkType, data) is not { } packet)
            {
                _analyzer.CountOther();
                return;
            }

            _analyzer.Add(packet);
            _pending.Add(IpPacketRow.From(packet));
        }
    }

    public List<IpPacketRow> TakeRows()
    {
        lock (_gate)
        {
            var rows = _pending;
            _pending = [];
            return rows;
        }
    }

    /// <summary>The report so far, mapped to rows under the lock. <paramref name="final"/>: open requests are timeouts.</summary>
    public (IpAnalysisReport Report, List<IpDeviceRow> Devices) Report(bool final)
    {
        lock (_gate)
        {
            var report = _analyzer.Report(final);
            return (report, [.. report.Devices.Select(IpDeviceRow.From)]);
        }
    }
}

/// <summary>
/// The IP analyzer tab: open a saved capture, capture live through Npcap, or take the Raspberry Pi sniffer's stored
/// packets or live feed; then the packet list (filter, hex, decode), the health-check findings, per-device traffic,
/// transactions, and broadcasters and services. Capture is passive: nothing is sent to the network.
/// </summary>
public sealed partial class AnalyzerViewModel : ObservableObject, IDisposable
{
    public const string DefaultFilter = "udp portrange 47808-47823";
    private const int MaxRows = 100_000;
    private const int MaxTransactions = 5000;
    private readonly MainViewModel _main;
    private readonly DispatcherTimer _timer;
    private AnalysisSession? _session;
    private PcapCapture? _capture;
    private IPacketWriter? _writer;
    private string _reportSource = "";
    private CancellationTokenSource? _stop;
    private Task? _feed;
    private bool _devicesLoaded;

    public AnalyzerViewModel(MainViewModel main)
    {
        _main = main;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(500) };
        _timer.Tick += (_, _) => Pull(final: false);
        PacketsView = CollectionViewSource.GetDefaultView(Packets);
        PacketsView.Filter = o => o is IpPacketRow r && Matches(r);
    }

    public RollingRows<IpPacketRow> Packets { get; } = new(MaxRows);

    public ICollectionView PacketsView { get; }

    public ObservableCollection<IpFindingRow> Findings { get; } = [];

    public ObservableCollection<LiveRow<IpDeviceRow>> Devices { get; } = [];

    public ObservableCollection<IpTransactionRow> Transactions { get; } = [];

    public ObservableCollection<LiveRow<IpCountRow>> Broadcasters { get; } = [];

    public ObservableCollection<LiveRow<IpCountRow>> Services { get; } = [];

    public ObservableCollection<PcapDevice> CaptureDevices { get; } = [];

    /// <summary>Asks the window for a capture file to open.</summary>
    public Func<string, string, string?> PickOpenFile { get; set; } = (_, _) => null;

    /// <summary>Asks the window where to save a capture.</summary>
    public Func<string, string?> PickSaveFile { get; set; } = _ => null;

    /// <summary>Asks the window where to save a report (name, filter).</summary>
    public Func<string, string, string?> PickReportFile { get; set; } = (_, _) => null;

    /// <summary>Reads the Pi sniffer's API key from the window's PasswordBox (never bound, never stored).</summary>
    public Func<string> GetApiKey { get; set; } = () => "";

    [ObservableProperty]
    private PcapDevice? _captureDevice;

    [ObservableProperty]
    private string _captureFilter = DefaultFilter;

    [ObservableProperty]
    private string _savePath = "";

    [ObservableProperty]
    private string _rotateMegabytes = "";

    [ObservableProperty]
    private string _keepFiles = "10";

    [ObservableProperty]
    private string _snifferUrl = "";

    [ObservableProperty]
    private bool _snifferLive = true;

    [ObservableProperty]
    private string _npcapStatus = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(OpenFileCommand), nameof(StartCaptureCommand), nameof(StartSnifferCommand), nameof(StopCommand), nameof(ClearCommand), nameof(RefreshDevicesCommand))]
    private bool _isRunning;

    [ObservableProperty]
    private string _summary = "Open a capture, or start a live capture. Nothing is sent: the analyzer only listens.";

    [ObservableProperty]
    private string _filterText = "";

    [ObservableProperty]
    private bool _problemsOnly;

    [ObservableProperty]
    private bool _hideBroadcasts;

    [ObservableProperty]
    private IpPacketRow? _selectedPacket;

    [ObservableProperty]
    private string _findingsHeader = "Findings";

    partial void OnFilterTextChanged(string value) => PacketsView.Refresh();

    partial void OnProblemsOnlyChanged(bool value) => PacketsView.Refresh();

    partial void OnHideBroadcastsChanged(bool value) => PacketsView.Refresh();

    private bool Matches(IpPacketRow r)
    {
        if (ProblemsOnly && !r.IsProblem)
        {
            return false;
        }

        if (HideBroadcasts && r.IsBroadcast)
        {
            return false;
        }

        var f = FilterText.Trim();
        return f.Length == 0 || r.Source.Contains(f, StringComparison.OrdinalIgnoreCase) || r.Destination.Contains(f, StringComparison.OrdinalIgnoreCase)
            || r.Summary.Contains(f, StringComparison.OrdinalIgnoreCase) || r.Bvlc.Contains(f, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Fill the capture device list when the tab is first shown; until Npcap is found, each time it is shown.</summary>
    public void LoadDevices()
    {
        if (_devicesLoaded)
        {
            return;
        }

        if (PcapCapture.Version(out var why) is not { } version)
        {
            NpcapStatus = why ?? "Npcap is not installed. Live capture needs it: install it from npcap.com, then press ↻. Saved captures and the Pi sniffer work without it.";
            return;
        }

        _devicesLoaded = true;

        try
        {
            foreach (var d in PcapCapture.Devices().Where(d => d.Up))
            {
                CaptureDevices.Add(d);
            }

            var preferred = PcapCapture.Find(null);
            CaptureDevice = CaptureDevices.FirstOrDefault(d => d.Name == preferred.Name) ?? CaptureDevices.FirstOrDefault();
            NpcapStatus = version;
        }
        catch (InvalidOperationException ex)
        {
            CaptureDevice = CaptureDevices.FirstOrDefault();
            NpcapStatus = $"{version} — {ex.Message}";
        }
    }

    private bool Idle() => !IsRunning;

    /// <summary>Look for Npcap and the capture devices again, keeping the chosen device if it is still there.</summary>
    [RelayCommand(CanExecute = nameof(Idle))]
    private void RefreshDevices()
    {
        var chosen = CaptureDevice?.Name;
        _devicesLoaded = false;
        CaptureDevices.Clear();
        CaptureDevice = null;
        LoadDevices();
        if (chosen is not null && CaptureDevices.FirstOrDefault(d => d.Name == chosen) is { } again)
        {
            CaptureDevice = again;
        }
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task OpenFileAsync()
    {
        if (PickOpenFile("Open a capture", "Captures (*.pcapng;*.pcap;*.cap)|*.pcapng;*.pcap;*.cap|All files (*.*)|*.*") is not { } path)
        {
            return Task.CompletedTask;
        }

        return _main.RunAsync($"Analyze {Path.GetFileName(path)}", async () =>
        {
            var session = Begin($"Reading {Path.GetFileName(path)} …", Path.GetFileName(path));
            try
            {
                await Task.Run(() =>
                {
                    foreach (var f in CaptureReader.Read(path))
                    {
                        session.Feed(f.TimestampUtc, f.LinkType, f.Data);
                    }
                });
            }
            finally
            {
                End(final: true);
            }

            Summary = $"{Path.GetFileName(path)}: " + Summary;
            _main.Write($"Analyzed {path}: {Findings.Count} findings.");
        });
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task StartCaptureAsync() => _main.RunAsync("Start capture", async () =>
    {
        if (CaptureDevice is not { } device)
        {
            throw new InvalidOperationException(NpcapStatus.Length > 0 ? NpcapStatus : "Choose a capture device.");
        }

        var filter = string.IsNullOrWhiteSpace(CaptureFilter) ? DefaultFilter : CaptureFilter.Trim();
        var (rotate, keep) = CaptureLogFields.Parse(RotateMegabytes, KeepFiles);
        CaptureLogFields.KeepEarlierFile(rotate, () => SavePath, v => SavePath = v, _main.Write);
        var capture = PcapCapture.Start(device, filter);
        try
        {
            _writer = SavePath.Trim() is { Length: > 0 } path ? PacketLog.Create(path, capture.LinkType, device.Name, device.Description, null, rotate, keep) : null;
        }
        catch
        {
            await capture.DisposeAsync();
            throw;
        }

        var session = Begin($"Capturing on {device.Description ?? device.Name} ({string.Join(", ", device.Addresses)}), filter \"{capture.Filter}\" …", $"capture on {device.Description ?? device.Name}");
        var writer = _writer;
        capture.FrameReceived += f =>
        {
            lock (session)
            {
                writer?.WritePacket(f.TimestampUtc, f.Data);
            }

            session.Feed(f.TimestampUtc, f.LinkType, f.Data);
        };
        capture.Failed += e =>
        {
            _main.Write("Capture: " + e);

            // The adapter went away (or Npcap failed): stop, so the tab does not show a dead capture as running.
            System.Windows.Application.Current?.Dispatcher.BeginInvoke(() =>
            {
                if (ReferenceEquals(_capture, capture) && StopCommand.CanExecute(null))
                {
                    StopCommand.Execute(null);
                }
            });
        };
        _capture = capture;
        _main.Write($"Capture started on {device.Description ?? device.Name}" + (writer is null ? "." : $", saving to {PacketLog.Describe(writer, SavePath.Trim())}."));
    });

    [RelayCommand]
    private void BrowseSave()
    {
        if (PickSaveFile($"bacnet-{DateTime.Now:yyyyMMdd-HHmmss}.pcapng") is { } path)
        {
            SavePath = path;
        }
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task StartSnifferAsync() => _main.RunAsync("Pi sniffer", async () =>
    {
        var text = SnifferUrl.Trim();
        if (text.Length == 0)
        {
            throw new ArgumentException("Give the sniffer's address, e.g. 192.168.1.50 or http://192.168.1.50:8000.");
        }

        if (!text.Contains("://", StringComparison.Ordinal))
        {
            text = "http://" + text + (text.Contains(':', StringComparison.Ordinal) ? "" : ":8000");
        }

        var uri = new Uri(text);
        var key = GetApiKey();
        var source = new PiSnifferSource(uri, key.Length == 0 ? null : key);
        source.Log += m => _main.Write("Pi sniffer: " + m);
        if (!SnifferLive)
        {
            var session = Begin($"Downloading stored packets from {uri} …", $"Pi sniffer {uri} (stored packets)");
            try
            {
                foreach (var f in await source.ReadStoredAsync())
                {
                    session.Feed(f.TimestampUtc, f.LinkType, f.Data);
                }
            }
            catch (HttpRequestException ex)
            {
                throw new IOException($"Cannot reach the sniffer at {uri}: {ex.Message}", ex);
            }
            finally
            {
                source.Dispose();
                End(final: true);
            }

            Summary = $"{uri} (stored): " + Summary;
            return;
        }

        var live = Begin($"Following {uri} …", $"Pi sniffer {uri} (live)");
        var stop = _stop = new CancellationTokenSource();
        var ct = stop.Token;
        _feed = Task.Run(async () =>
        {
            try
            {
                await foreach (var f in source.LiveAsync(ct))
                {
                    live.Feed(f.TimestampUtc, f.LinkType, f.Data);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or System.Net.WebSockets.WebSocketException)
            {
                _main.Write($"Pi sniffer feed ended: {ErrorText.Of(ex)}");
            }
            finally
            {
                _main.Write($"Pi sniffer: {source.Received} live packets, {source.Undecodable} without raw octets.");
                source.Dispose();
                if (!ct.IsCancellationRequested)
                {
                    System.Windows.Application.Current?.Dispatcher.BeginInvoke(() =>
                    {
                        if (ReferenceEquals(_stop, stop) && StopCommand.CanExecute(null))
                        {
                            StopCommand.Execute(null);
                        }
                    });
                }
            }
        }, CancellationToken.None);
    });

    private bool CanStop() => IsRunning;

    [RelayCommand(CanExecute = nameof(CanStop))]
    private async Task StopAsync()
    {
        if (_capture is { } capture)
        {
            _capture = null;
            var (received, dropped) = capture.Statistics();
            await capture.DisposeAsync();
            _main.Write($"Capture stopped: {capture.Frames} frames ({received} seen by the driver, {dropped} dropped).");
        }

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

        if (_writer is { } writer)
        {
            _writer = null;
            lock (_session!)
            {
                writer.Dispose();
            }

            _main.Write($"Saved {writer.Packets} frames to {PacketLog.Describe(writer, SavePath.Trim())}.");
        }

        End(final: true);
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

    /// <summary>The health report of what has been analyzed so far, as PDF or HTML.</summary>
    [RelayCommand(CanExecute = nameof(HasReport))]
    private void SaveReport()
    {
        if (_session is not { } session || PickReportFile($"bacnet-ip-report-{DateTime.Now:yyyyMMdd-HHmm}.pdf", "PDF report (*.pdf)|*.pdf|HTML report (*.html)|*.html") is not { } path)
        {
            return;
        }

        var (report, _) = session.Report(final: !IsRunning);
        HealthReports.Ip(report, _reportSource).Save(path);
        _main.Write($"Report saved to {path}: {report.Findings.Count} findings.");
    }

    /// <summary>Open the selected packet in the decoder tab.</summary>
    [RelayCommand]
    private void DecodeSelected()
    {
        if (SelectedPacket is not { } row)
        {
            return;
        }

        _main.Decoder.Hex = string.Join(" ", row.Payload.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
        _main.Decoder.DecodeCommand.Execute(null);
        _main.SelectedTab = 4;
    }

    private void Reset()
    {
        Packets.Clear();
        Findings.Clear();
        Devices.Clear();
        Transactions.Clear();
        Broadcasters.Clear();
        Services.Clear();
        FindingsHeader = "Findings";
    }

    private AnalysisSession Begin(string status, string source)
    {
        Reset();
        _session = new AnalysisSession();
        _reportSource = source;
        SaveReportCommand.NotifyCanExecuteChanged();
        IsRunning = true;
        Summary = status;
        _timer.Start();
        return _session;
    }

    private void End(bool final)
    {
        _timer.Stop();
        Pull(final);
        IsRunning = false;
    }

    /// <summary>Move new packets into the list and refresh the report.</summary>
    private void Pull(bool final)
    {
        if (_session is not { } session)
        {
            return;
        }

        foreach (var row in session.TakeRows())
        {
            Packets.AddRolling(row);
        }

        var (r, devices) = session.Report(final);
        LiveList.Sync(Findings, [.. r.Findings.Select(IpFindingRow.From)]);
        LiveList.Sync(Devices, [.. devices], d => d.Address);
        LiveList.Sync(Transactions, [.. r.Transactions.Skip(Math.Max(0, r.Transactions.Count - MaxTransactions)).Select(IpTransactionRow.From)]);
        LiveList.Sync(Broadcasters, [.. r.Broadcasters.Select(b => new IpCountRow(b.Source, b.Count, b.PerMinute.ToString("0.0", CultureInfo.InvariantCulture)))], b => b.Name);
        LiveList.Sync(Services, [.. r.Services.Select(s => new IpCountRow(s.Key, s.Value, ""))], s => s.Name);
        var problems = r.Findings.Count(f => f.Severity == FindingSeverity.Problem);
        FindingsHeader = r.Findings.Count == 0 ? "Findings (none)" : $"Findings ({r.Findings.Count}{(problems > 0 ? $", {problems} problems" : "")})";
        Summary = $"{session.Frames} frames, {r.Bacnet} BACnet/IP, {r.Malformed} malformed"
            + (r.First is { } first ? $", from {first.ToLocalTime():yyyy-MM-dd HH:mm:ss} for {r.Duration.TotalSeconds:0.0} s" : "")
            + $" · {r.Devices.Count} addresses · {r.Transactions.Count} transactions"
            + (Packets.Dropped > 0 ? $" · list shows the latest {Packets.Count:N0} packets (the {Packets.Dropped:N0} before them are analyzed and in any saved file)" : "")
            + (IsRunning && !final ? " · running" : "");
    }


    public void Dispose()
    {
        _stop?.Dispose();
        _writer?.Dispose();
    }

    /// <summary>Stop any capture when the window closes.</summary>
    public Task ShutdownAsync() => IsRunning && (_capture is not null || _stop is not null) ? StopAsync() : Task.CompletedTask;
}
