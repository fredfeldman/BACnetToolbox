using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Text.Json.Nodes;
using System.Windows.Data;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Mstp;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One check or sequence step.</summary>
public sealed record CheckRow(string Status, string Group, string Id, string Title, string Detail, string Reference, string Ms)
{
    public bool IsFail => Status == "FAIL";

    public bool IsWarn => Status == "WARN";

    public bool IsSkip => Status == "SKIP";

    public static CheckRow From(CheckResult r) => new(
        r.Status switch { CheckStatus.Pass => "PASS", CheckStatus.Fail => "FAIL", CheckStatus.Warn => "WARN", _ => "SKIP" },
        r.Group, r.Id, r.Title, r.Detail, r.Reference, r.Duration.TotalMilliseconds.ToString("0", CultureInfo.InvariantCulture));
}

/// <summary>
/// The testing tab: the compliance check (with PICS/EDE comparison and opt-in write and DCC tests), test sequences
/// (YAML or JSON), and the soak test, each against the device selected in the network map; JUnit, HTML and CSV
/// reports. Write and DCC tests, and sequences that write, are confirmed before they run.
/// </summary>
public sealed partial class TestingViewModel : ObservableObject, IDisposable
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private readonly MainViewModel _main;
    private CancellationTokenSource? _stop;
    private List<ComplianceReport> _complianceReports = [];
    private List<ComplianceReport> _sequenceReports = [];
    private SoakResult? _soakResult;
    private (string Device, string Address, List<string> Points, double MinSuccess, DateTime Started, bool Stopped) _soakRun;

    public TestingViewModel(MainViewModel main)
    {
        _main = main;
        ComplianceView = CollectionViewSource.GetDefaultView(ComplianceRows);
        ComplianceView.Filter = o => o is CheckRow r && (!ProblemsOnly || r.IsFail || r.IsWarn);
    }

    public ObservableCollection<CheckRow> ComplianceRows { get; } = [];

    public ICollectionView ComplianceView { get; }

    public ObservableCollection<CheckRow> SequenceRows { get; } = [];

    public ObservableCollection<SoakMinute> SoakMinutes { get; } = [];

    public ObservableCollection<string> SoakErrors { get; } = [];

    /// <summary>Asks the window for a file to open.</summary>
    public Func<string, string, string?> PickOpenFile { get; set; } = (_, _) => null;

    /// <summary>Asks the window where to save: suggested name, filter.</summary>
    public Func<string, string, string?> PickSaveFile { get; set; } = (_, _) => null;

    /// <summary>Reads the DCC password from the window's PasswordBox (never bound, never stored).</summary>
    public Func<string> GetPassword { get; set; } = () => "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RunComplianceCommand), nameof(RunSequenceCommand), nameof(StartSoakCommand), nameof(StopCommand))]
    private bool _isRunning;

    [ObservableProperty]
    private string _deviceText = "Select a device in the network map (Connect, Discover, then click a device).";

    // ---- compliance ----

    [ObservableProperty]
    private bool _writeTests;

    [ObservableProperty]
    private bool _dccTest;

    [ObservableProperty]
    private string _testObject = "";

    [ObservableProperty]
    private string _maxObjects = "500";

    [ObservableProperty]
    private string _waitSeconds = "4";

    [ObservableProperty]
    private string _picsPath = "";

    [ObservableProperty]
    private string _edePath = "";

    [ObservableProperty]
    private bool _problemsOnly;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveComplianceJUnitCommand), nameof(SaveComplianceHtmlCommand), nameof(SaveCompliancePdfCommand))]
    private string _complianceSummary = "Read-only unless you tick the write or DCC tests.";

    [ObservableProperty]
    private CheckRow? _selectedCheck;

    // ---- sequences ----

    [ObservableProperty]
    private string _sequenceText = """
        name: example
        variables:
          setpoint: 21.5
        steps:
          - name: device name
            read: device:${device} object-name
          - name: unknown object gives an error
            read: av:99999 present-value
            expect: { error: object:unknown-object }
          - wait: 200ms
          - repeat: 3
            steps:
              - name: read-${i}
                read: device:${device} system-status
                within: 2s
        """;

    [ObservableProperty]
    private string _sequencePath = "";

    [ObservableProperty]
    private string _sequenceVariables = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveSequenceJUnitCommand), nameof(SaveSequenceHtmlCommand), nameof(SaveSequencePdfCommand))]
    private string _sequenceSummary = "Write or open a sequence (YAML or JSON), then Run. ${device} is the selected device's instance.";

    // ---- soak ----

    [ObservableProperty]
    private string _soakDuration = "10m";

    [ObservableProperty]
    private string _soakInterval = "1s";

    [ObservableProperty]
    private string _soakPoints = "";

    [ObservableProperty]
    private string _soakCov = "";

    [ObservableProperty]
    private string _soakMinSuccess = "99";

    [ObservableProperty]
    private double _soakProgress;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveSoakCsvCommand), nameof(SaveSoakReportCommand))]
    private string _soakSummary = "Read-only: rounds of reads (default: Present_Value of up to 10 objects), optional COV subscriptions held and renewed.";

    partial void OnProblemsOnlyChanged(bool value) => ComplianceView.Refresh();

    /// <summary>The network map's selection changed.</summary>
    public void DeviceChanged(DeviceNode? node) =>
        DeviceText = node is null
            ? "Select a device in the network map (Connect, Discover, then click a device)."
            : $"Device {node.Device.Instance}{(node.Name is { } n ? " " + n : "")} at {node.Device.Address}";

    private bool Idle() => !IsRunning;

    /// <summary>The test running now ("Soak test", "Compliance" …), for the window to name when asked to close.</summary>
    public string RunningWhat { get; private set; } = "";

    private (BacnetClient Client, DiscoveredDevice Device) Target()
    {
        var client = _main.Client ?? throw new InvalidOperationException("Connect first.");
        var node = _main.CurrentDevice ?? throw new InvalidOperationException("Select a device in the network map first.");
        return (client, node.Device);
    }

    /// <summary>Run a test with the Stop button armed; Stop ends it quietly.</summary>
    private async Task RunAsync(string what, Func<CancellationToken, Task> action)
    {
        var stopped = false;
        await RunArmedAsync(what, action, () => stopped = true);
        if (stopped)
        {
            // The run ends quietly, but the status line must not read "done".
            _main.Status = $"{what}: stopped.";
        }
    }

    private Task RunArmedAsync(string what, Func<CancellationToken, Task> action, Action onStopped) => _main.RunAsync(what, async () =>
    {
        _stop = new CancellationTokenSource();
        RunningWhat = what;
        IsRunning = true;
        try
        {
            await action(_stop.Token);
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
            onStopped();
            _main.Write($"{what}: stopped.");
        }
        finally
        {
            IsRunning = false;
            _stop.Dispose();
            _stop = null;
        }
    });

    private bool CanStop() => IsRunning;

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void Stop() => _stop?.Cancel();

    // ---- compliance ----

    [RelayCommand]
    private void BrowsePics()
    {
        if (PickOpenFile("EPICS file", "EPICS (*.tpi;*.txt;*.epics)|*.tpi;*.txt;*.epics|All files (*.*)|*.*") is { } path)
        {
            PicsPath = path;
        }
    }

    [RelayCommand]
    private void BrowseEde()
    {
        if (PickOpenFile("EDE point list", "EDE files (*.csv)|*.csv|All files (*.*)|*.*") is { } path)
        {
            EdePath = path;
        }
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task RunComplianceAsync() => RunAsync("Compliance check", async ct =>
    {
        var (client, device) = Target();
        var claims = new List<DeviceClaims>();
        if (PicsPath.Trim() is { Length: > 0 } pics)
        {
            claims.Add(EpicsReader.Read(pics));
        }

        if (EdePath.Trim() is { Length: > 0 } ede)
        {
            var rows = EdeFile.Read(ede);
            var forDevice = EdeFile.ToClaims(rows, device.Instance, ede);
            if (forDevice.Objects.Count == 0)
            {
                throw new FormatException($"{Path.GetFileName(ede)} has no rows for device {device.Instance} ({rows.Count} rows in all).");
            }

            claims.Add(forDevice);
        }

        var password = GetPassword();
        var options = new ComplianceOptions
        {
            WriteTests = WriteTests,
            DccTest = DccTest,
            Password = password.Length == 0 ? null : password,
            TestObject = TestObject.Trim() is { Length: > 0 } t ? BacnetParse.ParseObject(t) : null,
            MaxObjects = ParseInt(MaxObjects, "Objects", 1),
            Wait = TimeSpan.FromSeconds(ParseDouble(WaitSeconds, "Wait")),
            Claims = claims,
        };

        if ((WriteTests || DccTest) && !_main.Confirm(
            $"Run the active checks on device {device.Instance} at {device.Address}?\n\n"
            + (WriteTests ? $"• Write tests: command {(options.TestObject is { } o ? o.ToString() : "a value object (the first with a free priority; never an output)")} at its lowest free priority and relinquish it, try read-only and wrong-datatype writes, change a value for COV.\n" : "")
            + (DccTest ? "• DCC test: the device stops answering for a moment (it re-enables itself after 1 minute if we fail to).\n" : "")
            + "\nOnly do this on a live building if you know what that object and the device control."))
        {
            _main.Write("Compliance check cancelled: the active checks were not confirmed.");
            return;
        }

        ComplianceRows.Clear();
        _complianceReports = [];
        ComplianceSummary = $"Checking device {device.Instance} …";
        var checker = new ComplianceChecker(client, options);
        var dispatcher = System.Windows.Application.Current.Dispatcher;
        var done = new List<CheckResult>();
        var started = DateTime.UtcNow;
        checker.Progress += r =>
        {
            lock (done)
            {
                done.Add(r);
            }

            dispatcher.BeginInvoke(() => ComplianceRows.Add(CheckRow.From(r)));
        };
        ComplianceReport report;
        try
        {
            report = await checker.RunAsync(device, ct);
        }
        catch (Exception ex)
        {
            await dispatcher.InvokeAsync(() => { });
            (_complianceReports, ComplianceSummary) = Partial($"device:{device.Instance}", device.Address.ToString(), started, done, ex, ct);
            throw;
        }

        await dispatcher.InvokeAsync(() => { });
        _complianceReports = [report];
        ComplianceSummary = Summary(report);
        _main.Write($"Compliance check of device {device.Instance}: {ComplianceSummary}");
    });

    private bool HasCompliance() => _complianceReports.Count > 0;

    [RelayCommand(CanExecute = nameof(HasCompliance))]
    private void SaveComplianceJUnit() => SaveJUnit(_complianceReports, "compliance");

    [RelayCommand(CanExecute = nameof(HasCompliance))]
    private void SaveComplianceHtml() => SaveHtml(_complianceReports, "compliance");

    [RelayCommand(CanExecute = nameof(HasCompliance))]
    private void SaveCompliancePdf() => SavePdf(_complianceReports, "compliance");

    // ---- sequences ----

    [RelayCommand]
    private void OpenSequence()
    {
        if (PickOpenFile("Test sequence", "Sequences (*.yaml;*.yml;*.json)|*.yaml;*.yml;*.json|All files (*.*)|*.*") is { } path)
        {
            SequenceText = File.ReadAllText(path);
            SequencePath = path;
        }
    }

    [RelayCommand]
    private void SaveSequence()
    {
        if (PickSaveFile(SequencePath.Length > 0 ? Path.GetFileName(SequencePath) : "sequence.yaml", "YAML (*.yaml)|*.yaml|JSON (*.json)|*.json|All files (*.*)|*.*") is { } path)
        {
            File.WriteAllText(path, SequenceText);
            SequencePath = path;
            _main.Write($"Saved the sequence to {path}.");
        }
    }

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task RunSequenceAsync() => RunAsync("Test sequence", async ct =>
    {
        var (client, device) = Target();
        var text = SequenceText.TrimStart();
        var sequence = SequenceRunner.Parse(SequenceText, yaml: !text.StartsWith('{'));
        var vars = sequence["variables"] as JsonObject ?? [];
        sequence["variables"] = vars;
        if (!vars.ContainsKey("device"))
        {
            vars["device"] = device.Instance.ToString(Inv);
        }

        foreach (var line in SequenceVariables.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = line.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                throw new FormatException($"Variable '{line}' should be name=value.");
            }

            vars[line[..eq].Trim()] = line[(eq + 1)..].Trim();
        }

        if (Writes(sequence["steps"]) is var writes and > 0 && !_main.ConfirmChange(
            $"This sequence writes to device {device.Instance} at {device.Address} ({writes} write step{(writes == 1 ? "" : "s")}, more if they repeat). Run it?"))
        {
            _main.Write("Sequence not run: its writes were not confirmed.");
            return;
        }

        SequenceRows.Clear();
        _sequenceReports = [];
        SequenceSummary = $"Running against device {device.Instance} …";
        var runner = new SequenceRunner(client, device.Address, new ObjectIdentifier(ObjectType.Device, device.Instance));
        var dispatcher = System.Windows.Application.Current.Dispatcher;
        var done = new List<CheckResult>();
        var started = DateTime.UtcNow;
        runner.Progress += r =>
        {
            lock (done)
            {
                done.Add(r);
            }

            dispatcher.BeginInvoke(() => SequenceRows.Add(CheckRow.From(r)));
        };
        ComplianceReport report;
        try
        {
            report = await runner.RunAsync(sequence, ct);
        }
        catch (Exception ex)
        {
            await dispatcher.InvokeAsync(() => { });
            (_sequenceReports, SequenceSummary) = Partial("sequence", $"device:{device.Instance} at {device.Address}", started, done, ex, ct);
            throw;
        }

        await dispatcher.InvokeAsync(() => { });
        _sequenceReports = [report];
        SequenceSummary = Summary(report) + (runner.Variables.Count > 0 ? "  Variables: " + string.Join(", ", runner.Variables.Select(kv => $"{kv.Key}={kv.Value}")) : "");
        _main.Write($"Sequence \"{report.Device}\" on device {device.Instance}: {Summary(report)}");
    });

    /// <summary>Write steps in a step list, nested repeats included.</summary>
    private static int Writes(JsonNode? steps) => steps is JsonArray list
        ? list.OfType<JsonObject>().Sum(s => (s.ContainsKey("write") ? 1 : 0) + Writes(s["steps"]))
        : 0;

    private bool HasSequence() => _sequenceReports.Count > 0;

    [RelayCommand(CanExecute = nameof(HasSequence))]
    private void SaveSequenceJUnit() => SaveJUnit(_sequenceReports, "sequence");

    [RelayCommand(CanExecute = nameof(HasSequence))]
    private void SaveSequenceHtml() => SaveHtml(_sequenceReports, "sequence");

    [RelayCommand(CanExecute = nameof(HasSequence))]
    private void SaveSequencePdf() => SavePdf(_sequenceReports, "sequence");

    // ---- soak ----

    [RelayCommand(CanExecute = nameof(Idle))]
    private Task StartSoakAsync() => RunAsync("Soak test", async ct =>
    {
        var (client, device) = Target();
        var deviceId = new ObjectIdentifier(ObjectType.Device, device.Instance);
        var points = new List<(ObjectIdentifier, PropertyIdentifier)>();
        foreach (var line in SoakPoints.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = line.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            points.Add((BacnetParse.ParseObject(parts[0]), parts.Length > 1 ? BacnetParse.ParseProperty(parts[1]) : PropertyIdentifier.PresentValue));
        }

        if (points.Count == 0)
        {
            var objects = await new DeviceExplorer(client).ReadObjectListAsync(device.Address, deviceId, null, ct);
            points.AddRange(objects.Where(o => ObjectRequirements.PresentValueKind(o.Type) != ValueKind.Any).Take(10).Select(o => (o, PropertyIdentifier.PresentValue)));
            if (points.Count == 0)
            {
                points.Add((deviceId, PropertyIdentifier.SystemStatus));
            }
        }

        var options = new SoakOptions
        {
            Duration = SequenceRunner.Duration(SoakDuration.Trim()),
            Interval = SequenceRunner.Duration(SoakInterval.Trim()),
            Points = points,
            Cov = [.. SoakCov.Split([',', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(BacnetParse.ParseObject)],
            TokensReceived = client.Network.Port is MstpPort mstp ? () => mstp.TokensReceived : null,
        };
        var minSuccess = ParseDouble(SoakMinSuccess, "Minimum success %") / 100;

        SoakMinutes.Clear();
        SoakErrors.Clear();
        _soakResult = null;
        SoakProgress = 0;
        var head = $"Device {device.Instance}: {points.Count} points every {options.Interval.TotalSeconds:0.###} s for {options.Duration}";
        SoakSummary = head + " …";
        _main.Write($"Soak test of device {device.Instance} started: {string.Join(", ", points.Select(p => $"{p.Item1} {BacnetNames.Of(p.Item2)}"))}.");
        var soak = new SoakTest(client, device.Address, deviceId, options);
        var started = DateTime.UtcNow;
        var dispatcher = System.Windows.Application.Current.Dispatcher;
        soak.MinuteDone += m => dispatcher.BeginInvoke(() => SoakMinutes.Add(m));
        soak.RoundDone += p => dispatcher.BeginInvoke(() =>
        {
            SoakProgress = Math.Min(100, 100 * p.Elapsed / options.Duration);
            SoakSummary = string.Create(Inv, $"{head} · {p.Elapsed:hh\\:mm\\:ss}: {p.Requests} requests, {p.Ok} answered ({(p.Requests == 0 ? 0 : (double)p.Ok / p.Requests):P2}), {p.Refused} refused, {p.Timeouts} no answer")
                + (options.Cov.Count > 0 ? $", {p.CovNotifications} COV" : "");
        });

        // Stop ends the run but keeps the numbers: the soak reports what it has.
        var result = await soak.RunAsync(ct);
        await dispatcher.InvokeAsync(() => { });
        _soakResult = result;
        _soakRun = ($"device {device.Instance}", device.Address.ToString(), [.. points.Select(x => $"{Engine.Emulation.ProfileValue.FormatObject(x.Item1)} {BacnetNames.Of(x.Item2)}")], minSuccess, started, ct.IsCancellationRequested);
        SoakProgress = 100 * Math.Min(1, result.Elapsed / options.Duration);
        foreach (var (k, v) in result.ErrorCounts.OrderByDescending(kv => kv.Value))
        {
            SoakErrors.Add($"{v} × {k}");
        }

        if (SoakErrors.Count == 0)
        {
            SoakErrors.Add("(none)");
        }

        var loops = result.Minutes.Select(m => m.TokenLoopMs).OfType<double>().ToList();
        var verdict = (result.SuccessRate >= minSuccess ? "PASS" : "FAIL") + (ct.IsCancellationRequested ? " (stopped early)" : "");
        SoakSummary = string.Create(Inv,
            $"{verdict}: {result.Requests} requests in {result.Elapsed:hh\\:mm\\:ss}, {result.SuccessRate:P3} answered (minimum {minSuccess:P1}). Latency p50 {result.P50Ms:0.0} ms, p90 {result.P90Ms:0.0}, p95 {result.P95Ms:0.0}, p99 {result.P99Ms:0.0}, max {result.MaxMs:0.0}. "
            + $"Errors {result.Errors}, rejects {result.Rejects}, aborts {result.Aborts}, no answer {result.Timeouts}.")
            + (options.Cov.Count > 0 ? $" COV notifications {result.CovNotifications}, failed (re)subscriptions {result.CovResubscribeFailures}." : "")
            + (loops.Count > 0 ? string.Create(Inv, $" Token rotation: first minute {loops[0]:0.0} ms, last {loops[^1]:0.0}, worst {loops.Max():0.0}.") : "");
        _main.Write($"Soak test of device {device.Instance}: {SoakSummary}");
    });

    private bool HasSoak() => _soakResult is not null;

    [RelayCommand(CanExecute = nameof(HasSoak))]
    private void SaveSoakReport()
    {
        if (_soakResult is { } r && PickSaveFile($"soak-{DateTime.Now:yyyyMMdd-HHmm}.pdf", "PDF report (*.pdf)|*.pdf|HTML report (*.html)|*.html") is { } path)
        {
            var (device, address, points, minSuccess, started, stopped) = _soakRun;
            Project.Reports.HealthReports.Soak(r, device, address, points, minSuccess, started, stopped).Save(path);
            _main.Write($"Soak report: {path}");
        }
    }

    [RelayCommand(CanExecute = nameof(HasSoak))]
    private void SaveSoakCsv()
    {
        if (_soakResult is { } r && PickSaveFile($"soak-{DateTime.Now:yyyyMMdd-HHmm}.csv", "CSV files (*.csv)|*.csv|All files (*.*)|*.*") is { } path)
        {
            using var w = new StreamWriter(path);
            SoakTest.WriteMinutesCsv(w, r.Minutes);
            _main.Write($"Saved {r.Minutes.Count} minutes to {path}.");
        }
    }

    // ---- shared ----

    /// <summary>
    /// A run that ended early (Stop, an error, a lost connection): what it checked so far, as a report that can still
    /// be saved, and a summary that says it did not finish.
    /// </summary>
    private static (List<ComplianceReport> Reports, string Summary) Partial(string name, string address, DateTime startedUtc, List<CheckResult> done, Exception ex, CancellationToken ct)
    {
        List<CheckResult> results;
        lock (done)
        {
            results = [.. done];
        }

        var why = ct.IsCancellationRequested ? "Stopped" : $"Ended early ({ex.Message})";
        if (results.Count == 0)
        {
            return ([], $"{why} before any check finished.");
        }

        var report = new ComplianceReport($"{name} (incomplete: {why.ToLowerInvariant()})", address, startedUtc, DateTime.UtcNow - startedUtc, results);
        return ([report], $"{why} after {results.Count} check(s): {Summary(report)} The partial report can be saved.");
    }

    private static string Summary(ComplianceReport r) =>
        string.Create(Inv, $"{r.Count(CheckStatus.Pass)} passed, {r.Count(CheckStatus.Fail)} failed, {r.Count(CheckStatus.Warn)} warnings, {r.Count(CheckStatus.Skip)} skipped in {r.Duration.TotalSeconds:0.0} s.");

    private void SaveJUnit(List<ComplianceReport> reports, string kind)
    {
        if (PickSaveFile($"{kind}-{DateTime.Now:yyyyMMdd-HHmm}.xml", "JUnit XML (*.xml)|*.xml|All files (*.*)|*.*") is { } path)
        {
            using var f = File.Create(path);
            ReportWriter.WriteJUnit(f, Title(reports, kind), reports);
            _main.Write($"JUnit report: {path}");
        }
    }

    private void SaveHtml(List<ComplianceReport> reports, string kind)
    {
        if (PickSaveFile($"{kind}-{DateTime.Now:yyyyMMdd-HHmm}.html", "HTML (*.html)|*.html|All files (*.*)|*.*") is { } path)
        {
            using var w = new StreamWriter(path, false, new System.Text.UTF8Encoding(false));
            ReportWriter.WriteHtml(w, Title(reports, kind), reports);
            _main.Write($"HTML report: {path}");
        }
    }

    private void SavePdf(List<ComplianceReport> reports, string kind)
    {
        if (PickSaveFile($"{kind}-{DateTime.Now:yyyyMMdd-HHmm}.pdf", "PDF (*.pdf)|*.pdf|All files (*.*)|*.*") is { } picked)
        {
            var path = picked.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase) ? picked : picked + ".pdf";
            Project.Reports.HealthReports.Compliance(Title(reports, kind), reports).Save(path);
            _main.Write($"PDF report: {path}");
        }
    }

    private static string Title(List<ComplianceReport> reports, string kind) =>
        kind == "compliance" ? $"BACnet compliance: {reports[0].Device}" : $"BACnet test sequence: {reports[0].Device} ({reports[0].Address})";

    private static int ParseInt(string text, string what, int min) =>
        int.TryParse(text.Trim(), NumberStyles.None, Inv, out var v) && v >= min ? v : throw new FormatException($"{what}: '{text}' is not a whole number of at least {min}.");

    private static double ParseDouble(string text, string what) =>
        double.TryParse(text.Trim(), NumberStyles.Float, Inv, out var v) && v >= 0 ? v : throw new FormatException($"{what}: '{text}' is not a number.");

    public void Dispose() => _stop?.Dispose();

    /// <summary>Stop a running test when the window closes.</summary>
    public void Shutdown() => _stop?.Cancel();
}
