using System.CommandLine;
using System.Globalization;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Cli;

/// <summary>M8: compliance check, test sequences, soak test and EDE export.</summary>
internal static class TestCommands
{
    private static readonly Argument<uint> DeviceArg = new("device") { Description = "Device instance number." };
    private static readonly Option<string?> JUnit = new("--junit") { Description = "Write a JUnit XML report to this file." };
    private static readonly Option<string?> Html = new("--html") { Description = "Write an HTML report to this file." };
    private static readonly Option<string?> Pdf = new("--pdf") { Description = "Write a PDF report to this file." };

    public static IEnumerable<Command> Build()
    {
        foreach (var cmd in new[] { Compliance(), Test(), Soak(), Ede() })
        {
            yield return cmd;
        }
    }

    private static void AddConnection(Command cmd)
    {
        foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
        {
            cmd.Add(o);
        }
    }

    // ---- compliance ----------------------------------------------------------------------------

    private static Command Compliance()
    {
        var writeTests = new Option<bool>("--write-tests") { Description = "Run checks that write: command a value object at a free priority (then relinquish), wrong-datatype and read-only writes, COV changes. Never picks an output; see --test-object." };
        var dccTest = new Option<bool>("--dcc-test") { Description = "Run DeviceCommunicationControl disable/enable (the device goes quiet for a moment; it re-enables itself after 1 minute if we fail to)." };
        var password = new Option<string?>("--password") { Description = "The device's DCC/Reinitialize password, if it has one. Used for this run only, never stored." };
        var testObject = new Option<string?>("--test-object") { Description = "Object the write and COV checks may change, e.g. av:5 (default: the first value object with a free priority)." };
        var maxObjects = new Option<int>("--max-objects") { Description = "Objects checked one by one.", DefaultValueFactory = _ => 500 };
        var pics = new Option<string?>("--pics") { Description = "EPICS file to compare with the device (PICS vs reality)." };
        var ede = new Option<string?>("--ede") { Description = "EDE point list (.csv) to compare with the device." };
        var maxApdu = new Option<int>("--max-apdu") { Description = "Max APDU we tell the device we accept (e.g. 206 or 480); checks it is honoured. 0 = the datalink's largest.", DefaultValueFactory = _ => 0 };
        var wait = new Option<double>("--wait") { Description = "Seconds to wait for COV notifications and I-Am/I-Have.", DefaultValueFactory = _ => 4 };
        var quiet = new Option<bool>("--quiet", "-q") { Description = "Print only failures, warnings and the summary." };
        var cmd = new Command("compliance", "Check a device against the standard and its own PICS/EDE: device object, required properties and datatypes, error codes, claimed services, Who-Is ranges, and with consent commanding, COV and DCC. Exit code 1 when a check fails.")
        {
            DeviceArg, writeTests, dccTest, password, testObject, maxObjects, pics, ede, maxApdu, wait, JUnit, Html, Pdf, quiet,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var instance = p.GetValue(DeviceArg);
            var claims = new List<DeviceClaims>();
            if (p.GetValue(pics) is { } picsPath)
            {
                claims.Add(EpicsReader.Read(picsPath));
            }

            if (p.GetValue(ede) is { } edePath)
            {
                var rows = EdeFile.Read(edePath);
                var forDevice = EdeFile.ToClaims(rows, instance, edePath);
                if (forDevice.Objects.Count == 0)
                {
                    throw new FormatException($"{Path.GetFileName(edePath)} has no rows for device {instance} ({rows.Count} rows in all).");
                }

                claims.Add(forDevice);
            }

            var options = new ComplianceOptions
            {
                WriteTests = p.GetValue(writeTests),
                DccTest = p.GetValue(dccTest),
                Password = p.GetValue(password),
                TestObject = p.GetValue(testObject) is { } t ? BacnetParse.ParseObject(t) : null,
                MaxObjects = p.GetValue(maxObjects),
                Wait = TimeSpan.FromSeconds(p.GetValue(wait)),
                Claims = claims,
            };

            await using var client = await Connection.OpenAsync(p, ct, p.GetValue(maxApdu));
            var device = await Connection.DiscoverAsync(client, p, instance, ct);
            var checker = new ComplianceChecker(client, options);
            var q = p.GetValue(quiet);
            checker.Progress += r =>
            {
                if (!q || r.Status is CheckStatus.Fail or CheckStatus.Warn)
                {
                    PrintResult(r);
                }
            };

            Console.WriteLine($"Compliance check of device {instance} at {device.Address}{(options.WriteTests ? " (with write tests)" : "")}{(options.DccTest ? " (with DCC test)" : "")}");
            var report = await checker.RunAsync(device, ct);
            WriteReports(p, $"BACnet compliance: device {instance}", [report]);
            PrintSummary(report);
            return report.Passed ? Commands.Ok : Commands.DeviceError;
        }));
        return cmd;
    }

    // ---- test sequences ------------------------------------------------------------------------

    private static Command Test()
    {
        var files = new Argument<string[]>("sequence") { Description = "Test sequence files (.json, .yaml or .yml).", Arity = ArgumentArity.OneOrMore };
        var vars = new Option<string[]>("--var") { Description = "Set a variable, name=value (overrides the file's variables).", AllowMultipleArgumentsPerToken = false };
        var cmd = new Command("test", "Run test sequences against a device: reads and writes with expected values, errors, rejects, aborts or time limits; waits, loops, variables and COV waits. Exit code 1 when a step fails.")
        {
            DeviceArg, files, vars, JUnit, Html, Pdf,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var instance = p.GetValue(DeviceArg);
            var sequences = p.GetValue(files)!.Select(f => (File: f, Seq: SequenceRunner.Load(f))).ToList();
            foreach (var v in p.GetValue(vars) ?? [])
            {
                var eq = v.IndexOf('=', StringComparison.Ordinal);
                if (eq <= 0)
                {
                    throw new FormatException($"--var '{v}' should be name=value.");
                }

                foreach (var (_, seq) in sequences)
                {
                    seq["variables"] ??= new System.Text.Json.Nodes.JsonObject();
                    seq["variables"]![v[..eq]] = v[(eq + 1)..];
                }
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            var reports = new List<ComplianceReport>();
            foreach (var (file, seq) in sequences)
            {
                Console.WriteLine($"== {Path.GetFileName(file)}");
                var runner = new SequenceRunner(client, address, new ObjectIdentifier(ObjectType.Device, instance));
                runner.Progress += PrintResult;
                var report = await runner.RunAsync(seq, ct);
                reports.Add(report);
                PrintSummary(report);
            }

            WriteReports(p, $"BACnet test sequences: device {instance}", reports);
            return reports.All(r => r.Passed) ? Commands.Ok : Commands.DeviceError;
        }));
        return cmd;
    }

    // ---- soak ----------------------------------------------------------------------------------

    private static Command Soak()
    {
        var duration = new Option<string>("--duration", "-d", "--seconds", "-s") { Description = "How long: 30m, 2h, 8h …", DefaultValueFactory = _ => "1h" };
        var interval = new Option<string>("--interval") { Description = "Pause between rounds (one round reads every point once).", DefaultValueFactory = _ => "1s" };
        var points = new Option<string[]>("--point") { Description = "Point to read, e.g. av:1 or \"av:1 status-flags\" (repeatable). Default: Present_Value of up to 10 objects from Object_List." };
        var cov = new Option<string[]>("--cov") { Description = "Object to hold a COV subscription on during the run (repeatable)." };
        var csv = new Option<string?>("--csv") { Description = "Write the per-minute table to this CSV file." };
        var minSuccess = new Option<double>("--min-success") { Description = "Success rate below which the exit code is 1 (0–1).", DefaultValueFactory = _ => 0.99 };
        var cmd = new Command("soak", "Read a device for hours: success rate, latency percentiles, error counts, per-minute table and (on MS/TP) our node's token-rotation trend. Read-only.")
        {
            DeviceArg, duration, interval, points, cov, csv, minSuccess, JUnit, MstpCommands.ReportOpt,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var instance = p.GetValue(DeviceArg);
            var device = new ObjectIdentifier(ObjectType.Device, instance);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, instance, ct);

            var list = new List<(ObjectIdentifier, PropertyIdentifier)>();
            foreach (var text in p.GetValue(points) ?? [])
            {
                var parts = text.Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                list.Add((BacnetParse.ParseObject(parts[0]), parts.Length > 1 ? BacnetParse.ParseProperty(parts[1]) : PropertyIdentifier.PresentValue));
            }

            if (list.Count == 0)
            {
                var objects = await new DeviceExplorer(client).ReadObjectListAsync(address, device, null, ct);
                list.AddRange(objects.Where(o => ObjectRequirements.PresentValueKind(o.Type) != ValueKind.Any).Take(10).Select(o => (o, PropertyIdentifier.PresentValue)));
                if (list.Count == 0)
                {
                    list.Add((device, PropertyIdentifier.SystemStatus));
                }
            }

            var options = new SoakOptions
            {
                Duration = SequenceRunner.Duration(p.GetValue(duration)!),
                Interval = SequenceRunner.Duration(p.GetValue(interval)!),
                Points = list,
                Cov = [.. (p.GetValue(cov) ?? []).Select(BacnetParse.ParseObject)],
                TokensReceived = client.Network.Port is MstpPort mstp ? () => mstp.TokensReceived : null,
            };

            Console.WriteLine($"Soak test of device {instance} at {address}: {list.Count} points every {options.Interval.TotalSeconds:0.###} s for {options.Duration}. Ctrl+C stops early and still reports.");
            Console.WriteLine("minute  requests  ok      fail  p50 ms  p95 ms  p99 ms  max ms  cov  token ms");
            var soak = new SoakTest(client, address, device, options);
            var started = DateTime.UtcNow;
            soak.MinuteDone += m => Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{m.Minute,6}  {m.Requests,8}  {m.Ok,6}  {m.Requests - m.Ok,4}  {m.P50Ms,6:0.0}  {m.P95Ms,6:0.0}  {m.P99Ms,6:0.0}  {m.MaxMs,6:0.0}  {m.CovNotifications,3}  {(m.TokenLoopMs is { } t ? t.ToString("0.0", CultureInfo.InvariantCulture) : "-"),8}"));

            // Ctrl+C ends the run but keeps the numbers: the soak gets its own token.
            using var stop = new CancellationTokenSource();
            using var reg = ct.Register(stop.Cancel);
            var result = await soak.RunAsync(stop.Token);

            Console.WriteLine();
            Console.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"{result.Requests} requests in {result.Elapsed:hh\\:mm\\:ss}: {result.SuccessRate:P3} answered. Latency p50 {result.P50Ms:0.0} ms, p90 {result.P90Ms:0.0}, p95 {result.P95Ms:0.0}, p99 {result.P99Ms:0.0}, max {result.MaxMs:0.0}."));
            Console.WriteLine($"Errors {result.Errors}, rejects {result.Rejects}, aborts {result.Aborts}, no answer {result.Timeouts}." +
                (options.Cov.Count > 0 ? $" COV notifications {result.CovNotifications}, failed (re)subscriptions {result.CovResubscribeFailures}." : ""));
            foreach (var (k, v) in result.ErrorCounts.OrderByDescending(kv => kv.Value))
            {
                Console.WriteLine($"  {v,6} × {k}");
            }

            if (result.Minutes.Select(m => m.TokenLoopMs).OfType<double>().ToList() is { Count: > 0 } loops)
            {
                Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"Token rotation at our node: first minute {loops[0]:0.0} ms, last {loops[^1]:0.0} ms, worst {loops.Max():0.0} ms."));
            }

            if (p.GetValue(csv) is { } csvPath)
            {
                await using var w = new StreamWriter(csvPath);
                SoakTest.WriteMinutesCsv(w, result.Minutes);
            }

            var passed = result.SuccessRate >= p.GetValue(minSuccess);
            if (p.GetValue(MstpCommands.ReportOpt) is { } reportPath)
            {
                Project.Reports.HealthReports.Soak(result, $"device {instance}", address.ToString(), [.. list.Select(x => $"{Engine.Emulation.ProfileValue.FormatObject(x.Item1)} {BacnetNames.Of(x.Item2)}")],
                    p.GetValue(minSuccess), started, ct.IsCancellationRequested).Save(reportPath);
                Console.WriteLine($"Report: {reportPath}");
            }

            if (p.GetValue(JUnit) is { } junit)
            {
                var detail = string.Create(CultureInfo.InvariantCulture, $"{result.SuccessRate:P3} of {result.Requests} answered; p99 {result.P99Ms:0.0} ms");
                var r = new CheckResult("soak.success-rate", "Soak", $"At least {p.GetValue(minSuccess):P1} of requests answered", "soak", passed ? CheckStatus.Pass : CheckStatus.Fail, detail, result.Elapsed);
                await using var f = File.Create(junit);
                ReportWriter.WriteJUnit(f, $"BACnet soak: device {instance}", [new ComplianceReport($"device {instance}", address.ToString(), DateTime.UtcNow - result.Elapsed, result.Elapsed, [r])]);
            }

            return passed ? Commands.Ok : Commands.DeviceError;
        }));
        return cmd;
    }

    // ---- EDE -----------------------------------------------------------------------------------

    private static Command Ede()
    {
        var output = new Option<string>("--output", "-o") { Description = "EDE file to write (.csv).", Required = true };
        var project = new Option<string?>("--project") { Description = "PROJECT_NAME in the header (default: the device name)." };
        var export = new Command("export", "Write a device's point list as an EDE 2.3 file (semicolon CSV). Read-only.") { DeviceArg, output, project };
        AddConnection(export);
        export.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var instance = p.GetValue(DeviceArg);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            var device = new ObjectIdentifier(ObjectType.Device, instance);
            var explorer = new DeviceExplorer(client);
            var top = await explorer.ReadPropertiesAsync(address, device, [PropertyIdentifier.ObjectName, PropertyIdentifier.ProtocolServicesSupported], ct);
            var name = top.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectName)?.Value is [BacnetValue.CharacterStringValue s] ? s.Value.Value : $"Device {instance}";
            var cov = top.FirstOrDefault(r => r.Property == PropertyIdentifier.ProtocolServicesSupported)?.Value is [BacnetValue.BitStringValue bits] && bits.Value.Count > 5 && bits.Value[5];
            var rows = await EdeFile.FromDeviceAsync(explorer, address, device, cov, new Progress<(int Done, int Total)>(x => Console.Error.Write($"\rreading {x.Done}/{x.Total}")), ct);
            Console.Error.WriteLine();
            await using (var w = new StreamWriter(p.GetValue(output)!, false, new System.Text.UTF8Encoding(false)))
            {
                EdeFile.Write(w, p.GetValue(project) ?? name, rows);
            }

            Console.WriteLine($"Wrote {rows.Count} points to {p.GetValue(output)}.");
            return Commands.Ok;
        }));
        return new Command("ede", "EDE point lists (Engineering Data Exchange).") { export };
    }

    // ---- output --------------------------------------------------------------------------------

    private static void PrintResult(CheckResult r)
    {
        var tag = r.Status switch
        {
            CheckStatus.Pass => "PASS",
            CheckStatus.Fail => "FAIL",
            CheckStatus.Warn => "WARN",
            _ => "SKIP",
        };
        var old = Console.ForegroundColor;
        if (!Console.IsOutputRedirected)
        {
            Console.ForegroundColor = r.Status switch
            {
                CheckStatus.Pass => ConsoleColor.Green,
                CheckStatus.Fail => ConsoleColor.Red,
                CheckStatus.Warn => ConsoleColor.Yellow,
                _ => ConsoleColor.DarkGray,
            };
        }

        Console.Write(tag);
        Console.ForegroundColor = old;
        Console.WriteLine($"  {r.Id,-34} {r.Title}{(r.Detail.Length > 0 ? $": {r.Detail}" : "")}");
    }

    private static void PrintSummary(ComplianceReport r) =>
        Console.WriteLine($"{r.Count(CheckStatus.Pass)} passed, {r.Count(CheckStatus.Fail)} failed, {r.Count(CheckStatus.Warn)} warnings, {r.Count(CheckStatus.Skip)} skipped in {r.Duration.TotalSeconds:0.0} s.");

    private static void WriteReports(ParseResult p, string title, IReadOnlyList<ComplianceReport> reports)
    {
        if (p.GetValue(JUnit) is { } junit)
        {
            using var f = File.Create(junit);
            ReportWriter.WriteJUnit(f, title, reports);
            Console.WriteLine($"JUnit report: {junit}");
        }

        if (p.GetValue(Html) is { } html)
        {
            using var w = new StreamWriter(html, false, new System.Text.UTF8Encoding(false));
            ReportWriter.WriteHtml(w, title, reports);
            Console.WriteLine($"HTML report: {html}");
        }

        if (p.GetValue(Pdf) is { } pdf)
        {
            pdf = pdf.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase) ? pdf : pdf + ".pdf";
            Project.Reports.HealthReports.Compliance(title, reports).Save(pdf);
            Console.WriteLine($"PDF report: {pdf}");
        }
    }
}
