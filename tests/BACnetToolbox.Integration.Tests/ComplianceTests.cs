using System.Text;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using Xunit.Abstractions;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// M8: the compliance check finds nothing wrong with the simulator, and catches every fault seeded into it.
/// Test sequences, soak, EPICS/EDE and the reports on the same rig.
/// </summary>
public sealed class ComplianceTests(ITestOutputHelper output)
{
    private const uint Instance = 4001;
    private static readonly ObjectIdentifier Device = new(ObjectType.Device, Instance);

    private static readonly string[] ActiveChecks = ["commandable.priority-array", "cov.initial", "cov.change", "cov.lifetime", "dcc.disable-enable", "dcc.wrong-password", "errors.invalid-data-type"];

    private static readonly ComplianceOptions Everything = new()
    {
        WriteTests = true,
        DccTest = true,
        Password = "stand-in",
        Wait = TimeSpan.FromSeconds(2),
    };

    private static Task<SimulatorTests.Rig> StartAsync(Action<SimProfile>? tweak = null, ClientOptions? client = null) =>
        SimulatorTests.Rig.StartAsync(
            device: new SimDeviceOptions { Instance = Instance, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1, Password = "stand-in" },
            client: client ?? new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(700), Retries = 1 },
            tweak: tweak);

    private async Task<ComplianceReport> CheckAsync(SimulatorTests.Rig rig, ComplianceOptions? options = null)
    {
        var device = await rig.Client.ResolveAsync(Instance, TimeSpan.FromSeconds(2), rig.Address);
        var report = await new ComplianceChecker(rig.Client, options ?? Everything).RunAsync(device);
        foreach (var r in report.Results)
        {
            output.WriteLine($"{r.Status,-4} {r.Id,-34} {r.Detail}");
        }

        return report;
    }

    private static CheckResult Result(ComplianceReport report, string id) =>
        report.Results.SingleOrDefault(r => r.Id == id) ?? throw new Xunit.Sdk.XunitException($"no result {id}; have {string.Join(", ", report.Results.Select(r => r.Id))}");

    private static void Failed(ComplianceReport report, string id, string? detail = null)
    {
        var r = Result(report, id);
        Assert.True(r.Status == CheckStatus.Fail, $"{id} should fail but is {r.Status}: {r.Detail}");
        if (detail is not null)
        {
            Assert.Contains(detail, r.Detail, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task The_simulator_passes_every_check()
    {
        await using var rig = await StartAsync();
        var report = await CheckAsync(rig);
        var fails = report.Results.Where(r => r.Status == CheckStatus.Fail).Select(r => $"{r.Id}: {r.Detail}").ToList();
        Assert.True(fails.Count == 0, string.Join("\n", fails));

        // With consent everything runs: only the MS/TP timing and Reinitialize checks are skipped on B/IP.
        Assert.All(ActiveChecks, id => Assert.Equal(CheckStatus.Pass, Result(report, id).Status));
        Assert.True(report.Results.Count >= 30, $"{report.Results.Count} checks");

        // Write tests leave nothing behind.
        foreach (var o in rig.Sim.Objects.Where(o => o.IsCommandable && o.Type is ObjectType.AnalogValue or ObjectType.BinaryValue or ObjectType.MultiStateValue))
        {
            Assert.True(o.PriorityArray!.Skip(8).All(v => v is null), $"{o} still commanded");
        }

        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
        Assert.Equal(EnableDisable.Enable, rig.Sim.Communication);
    }

    [Fact]
    public async Task Without_consent_nothing_is_written()
    {
        await using var rig = await StartAsync();
        var writes = 0;
        rig.Sim.Intercept = req =>
        {
            // Probes aimed at objects that do not exist are allowed: they cannot change anything.
            var real = req.Service switch
            {
                ConfirmedService.WriteProperty => rig.Sim.Find(ServiceCodec.Decode<WritePropertyRequest>(req.ServiceData).ValueOrThrow().ObjectId) is not null,
                ConfirmedService.WritePropertyMultiple => ServiceCodec.Decode<WritePropertyMultipleRequest>(req.ServiceData).ValueOrThrow().Specifications.Any(w => rig.Sim.Find(w.ObjectId) is not null),
                ConfirmedService.DeviceCommunicationControl or ConfirmedService.ReinitializeDevice => true,
                _ => false,
            };
            if (real)
            {
                Interlocked.Increment(ref writes);
            }

            return null;
        };
        var report = await CheckAsync(rig, new ComplianceOptions { Wait = TimeSpan.FromSeconds(1) });
        Assert.True(report.Passed);
        Assert.Equal(0, writes);
        Assert.Equal(CheckStatus.Skip, Result(report, "commandable.priority-array").Status);
        Assert.Equal(CheckStatus.Skip, Result(report, "dcc.disable-enable").Status);

        // SubscribeCOV for the initial notification is allowed without consent, and cancelled afterwards.
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
    }

    [Fact]
    public async Task A_wrong_error_code_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-property object=av:4194302 error=property:unknown-property"));
        var report = await CheckAsync(rig, new ComplianceOptions());
        Failed(report, "errors.unknown-object", "unknown-property");
    }

    [Fact]
    public async Task An_oversize_reply_is_caught()
    {
        await using var rig = await StartAsync(client: new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(700), Retries = 1, MaxApduAccepted = 128 });
        rig.Sim.Faults.Add(FaultRule.Parse("oversize"));
        var report = await CheckAsync(rig, new ComplianceOptions());
        Failed(report, "services.max-apdu-honoured");
    }

    [Fact]
    public async Task A_missing_required_property_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Find(new ObjectIdentifier(ObjectType.AnalogInput, 1))!.SetError(PropertyIdentifier.Units, new BacnetError(ErrorClass.Property, ErrorCode.UnknownProperty));
        var report = await CheckAsync(rig, new ComplianceOptions());
        Failed(report, "objects.required-properties", "units");
    }

    [Fact]
    public async Task A_duplicate_name_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Find(new ObjectIdentifier(ObjectType.AnalogInput, 2))!.Set(PropertyIdentifier.ObjectName, BacnetValue.String(rig.Sim.Find(new ObjectIdentifier(ObjectType.AnalogInput, 1))!.Name));
        var report = await CheckAsync(rig, new ComplianceOptions());
        Failed(report, "objects.unique-names");
    }

    [Fact]
    public async Task A_claimed_service_that_rejects_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-range reject=unrecognized-service"));
        var report = await CheckAsync(rig, new ComplianceOptions());
        Failed(report, "services.claimed", "ReadRange");
    }

    [Fact]
    public async Task Cov_that_does_not_work_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Faults.Add(FaultRule.Parse("service=subscribe-cov error=services:service-request-denied"));
        var report = await CheckAsync(rig, Everything);
        Failed(report, "cov.initial");
    }

    [Fact]
    public async Task Accepting_the_wrong_datatype_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Intercept = req =>
            req.Service == ConfirmedService.WriteProperty
            && ServiceCodec.Decode<WritePropertyRequest>(req.ServiceData).Value is { Value: [BacnetValue.CharacterStringValue], Property: PropertyIdentifier.PresentValue }
                ? new ServerReply.Simple()
                : null;
        var report = await CheckAsync(rig, Everything with { DccTest = false });
        Failed(report, "errors.invalid-data-type", "success");
    }

    [Fact]
    public async Task A_lying_i_am_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.DeviceFaults = new DeviceFaults { IAmMaxApdu = 480 };
        var report = await CheckAsync(rig, new ComplianceOptions());
        Failed(report, "device.identity", "max_apdu");
    }

    [Fact]
    public async Task A_wrong_dcc_password_that_works_is_caught()
    {
        await using var rig = await StartAsync();
        rig.Sim.Intercept = req => req.Service == ConfirmedService.DeviceCommunicationControl ? new ServerReply.Simple() : null;
        var report = await CheckAsync(rig, Everything with { WriteTests = false });
        Failed(report, "dcc.wrong-password");
        Failed(report, "dcc.disable-enable");
    }

    // ---- PICS / EDE ------------------------------------------------------------------------------

    private const string Epics = """
        PROTOCOL-IMPLEMENTATION-CONFORMANCE-STATEMENT
        -- a comment with "quotes"
        Vendor Name: "BACnet Tool Box"
        BACnet Standard Application Services Supported:
        {
          ReadProperty                 Initiate Execute
          ReadPropertyMultiple                  Execute
          WriteProperty                         Execute
          AddListElement                        Execute   -- the simulator does not add list elements
          Who-Is                       Initiate Execute
          I-Am                         Initiate
        }
        Standard Object Types Supported:
        {
          Analog Input
          Analog Value      Createable
          Device
        }
        Segmentation Capability:
        {
          Able to transmit segmented messages   Window Size: 16
          Able to receive segmented messages    Window Size: 16
        }
        List of objects in test device:
        {
          {
            object-identifier: (device, 4001)
            object-name: "Simulated device"
            vendor-identifier: 999
            max-apdu-length-accepted: 1476
            segmentation-supported: segmented-both
            protocol-version: 1
          }
          {
            object-identifier: (analog-input, 1)
            object-name: "Wrong name"
            out-of-service: FALSE
            units: degrees-celsius
            present-value: ?
            status-flags: {false, false, false, false}
          }
          {
            object-identifier: (analog-value, 77)
            object-name: "Not there"
          }
        }
        """;

    [Fact]
    public void Epics_parses()
    {
        var c = EpicsReader.Parse(Epics, "test.tpi");
        Assert.Equal("PICS", c.Source);
        Assert.Equal(new HashSet<int> { 12, 14, 15, 8, 34, 26 }, c.ServicesExecuted!.ToHashSet());
        Assert.Equal(new HashSet<ObjectType> { ObjectType.AnalogInput, ObjectType.AnalogValue, ObjectType.Device }, c.ObjectTypes!.ToHashSet());
        Assert.Equal(999u, c.VendorId);
        Assert.Equal(1476u, c.MaxApdu);
        Assert.True(c.SegmentedTransmit);
        Assert.True(c.SegmentedReceive);
        Assert.Equal(3, c.Objects.Count);
        Assert.Equal("Wrong name", c.Objects[1].Name);
        Assert.Equal("degrees-celsius", c.Objects[1].Values[PropertyIdentifier.Units]);
        Assert.Equal("{false, false, false, false}", c.Objects[1].Values[PropertyIdentifier.StatusFlags]);
    }

    [Fact]
    public async Task Pics_vs_reality_catches_every_mismatch()
    {
        await using var rig = await StartAsync();
        var report = await CheckAsync(rig, new ComplianceOptions { Claims = [EpicsReader.Parse(Epics, "test.tpi")] });
        Failed(report, "pics.services", "add-list-element");
        Failed(report, "pics.objects", "analog-value:77");
        Failed(report, "pics.names", "Wrong name");
        Assert.Equal(CheckStatus.Pass, Result(report, "pics.device").Status);

        // The simulator's AI:1 is not in degrees Celsius unless it says so: compare with what it reports.
        var units = (await rig.ReadAsync(new ObjectIdentifier(ObjectType.AnalogInput, 1), PropertyIdentifier.Units)) is [BacnetValue.EnumeratedValue e] ? e.Value : 0;
        Assert.Equal(units == (uint)EngineeringUnits.DegreesCelsius ? CheckStatus.Pass : CheckStatus.Fail, Result(report, "pics.values").Status);
    }

    [Fact]
    public async Task Ede_round_trips_and_matches_the_device()
    {
        await using var rig = await StartAsync();
        var explorer = new Engine.Explorer.DeviceExplorer(rig.Client);
        var rows = await EdeFile.FromDeviceAsync(explorer, rig.Address, Device, covSupported: true);
        Assert.Equal(rig.Sim.Objects.Count, rows.Count);

        var sb = new StringBuilder();
        using (var w = new StringWriter(sb))
        {
            EdeFile.Write(w, "Test; project", rows, stamp: new DateTime(2026, 12, 5, 12, 0, 0));
        }

        var text = sb.ToString();
        Assert.StartsWith("#Engineering-Data-Exchange - B.I.G.-EU", text, StringComparison.Ordinal);
        Assert.Contains("PROJECT_NAME;Test, project", text, StringComparison.Ordinal);
        Assert.Contains("VERSION_OF_LAYOUT;2.3", text, StringComparison.Ordinal);
        var back = EdeFile.Read(new StringReader(text));
        Assert.Equal(rows, back);
        Assert.Contains(back, r => r.ObjectType == ObjectType.AnalogValue && r.Settable == "W" && r.SupportsCov == "W");
        Assert.Contains(back, r => r.ObjectType == ObjectType.AnalogInput && r.Settable == "R");

        // The exported list matches the device it came from …
        var report = await CheckAsync(rig, new ComplianceOptions { Claims = [EdeFile.ToClaims(back, Instance)] });
        Assert.True(report.Passed, string.Join("; ", report.Results.Where(r => r.Status == CheckStatus.Fail).Select(r => r.Detail)));
        Assert.Equal(CheckStatus.Pass, Result(report, "ede.values").Status);

        // … and an edited one does not.
        var edited = back.Select(r => r.ObjectType == ObjectType.AnalogInput && r.ObjectInstance == 1 ? r with { ObjectName = "Renamed", UnitCode = "999" } : r).ToList();
        report = await CheckAsync(rig, new ComplianceOptions { Claims = [EdeFile.ToClaims(edited, Instance)] });
        Failed(report, "ede.names", "Renamed");
        Failed(report, "ede.values", "units");
    }

    // ---- reports ---------------------------------------------------------------------------------

    [Fact]
    public async Task Junit_and_html_reports()
    {
        await using var rig = await StartAsync();
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-property object=av:4194302 error=property:unknown-property"));
        var report = await CheckAsync(rig, new ComplianceOptions());

        using var ms = new MemoryStream();
        ReportWriter.WriteJUnit(ms, "test", [report]);
        var xml = System.Xml.Linq.XDocument.Parse(Encoding.UTF8.GetString(ms.ToArray()));
        var root = xml.Root!;
        Assert.Equal("testsuites", root.Name.LocalName);
        Assert.Equal(report.Results.Count, int.Parse(root.Attribute("tests")!.Value, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal("1", root.Attribute("failures")!.Value);
        var failure = root.Descendants("testcase").Single(t => t.Attribute("name")!.Value == "errors.unknown-object").Element("failure");
        Assert.NotNull(failure);
        Assert.NotEmpty(root.Descendants("skipped"));

        var html = new StringWriter();
        ReportWriter.WriteHtml(html, "Report <test>", [report]);
        Assert.Contains("Report &lt;test&gt;", html.ToString(), StringComparison.Ordinal);
        Assert.Contains("errors.unknown-object", html.ToString(), StringComparison.Ordinal);
    }

    // ---- test sequences --------------------------------------------------------------------------

    [Fact]
    public async Task A_yaml_sequence_runs_and_reports()
    {
        await using var rig = await StartAsync();
        var yaml = """
            name: smoke
            variables:
              target: 42.5
            steps:
              - name: write
                write: av:1 present-value
                value: ${target}
                priority: 8
              - name: read back
                read: av:1 pv
                expect: { value: "${target}", tolerance: 0.01 }
                within: 2s
                save: got
              - name: min max
                read: av:1 pv
                expect: { min: 40, max: 45 }
              - name: unknown object
                read: av:999 pv
                expect: { error: object:unknown-object }
              - name: not an array
                read: device:4001 object-name[1]
                expect: { error: property-is-not-an-array }
              - name: cov
                waitCov: av:1
                timeout: 3s
              - repeat: 2
                steps:
                  - wait: 50ms
                  - read: av:1 pv
                    name: loop-${i}
                    expect: ${got}
              - name: relinquish
                write: av:1 pv
                value: "null"
                priority: 8
              - name: deliberately wrong
                read: av:1 pv
                expect: 1234
            """;
        var runner = new SequenceRunner(rig.Client, rig.Address, Device);
        var report = await runner.RunAsync(SequenceRunner.Parse(yaml, yaml: true));
        foreach (var r in report.Results)
        {
            output.WriteLine($"{r.Status,-4} {r.Id,-20} {r.Detail}");
        }

        Assert.Equal(["write", "read back", "min max", "unknown object", "not an array", "cov", "loop-0", "loop-1", "relinquish", "deliberately wrong"], report.Results.Select(r => r.Id));
        Assert.All(report.Results.SkipLast(1), r => Assert.Equal(CheckStatus.Pass, r.Status));
        Assert.Equal(CheckStatus.Fail, report.Results[^1].Status);
        Assert.Equal("42.5", runner.Variables["got"]);
        Assert.Null(rig.Sim.Find(new ObjectIdentifier(ObjectType.AnalogValue, 1))!.PriorityArray![7]);
    }

    [Fact]
    public async Task Sequence_expectations_catch_rejects_aborts_and_timeouts()
    {
        await using var rig = await StartAsync();
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-property object=av:2 reject=parameter-out-of-range"));
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-property object=bv:1 abort=out-of-resources"));
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-property object=msv:1 drop"));
        var json = """
            { "name": "faults", "steps": [
              { "read": "av:2 pv", "expect": { "reject": "parameter-out-of-range" } },
              { "read": "bv:1 pv", "expect": { "abort": "out-of-resources" } },
              { "read": "msv:1 pv", "expect": { "timeout": true } },
              { "read": "av:2 pv" },
              { "read": "ai:1 pv", "expect": { "error": "unknown-object" } },
              { "read": "ai:1 pv", "within": "0ms" }
            ] }
            """;
        var report = await new SequenceRunner(rig.Client, rig.Address, Device).RunAsync(SequenceRunner.Parse(json, yaml: false));
        foreach (var r in report.Results)
        {
            output.WriteLine($"{r.Status,-4} {r.Id,-20} {r.Detail}");
        }

        Assert.Equal([CheckStatus.Pass, CheckStatus.Pass, CheckStatus.Pass, CheckStatus.Fail, CheckStatus.Fail, CheckStatus.Fail], report.Results.Select(r => r.Status));
    }

    // ---- soak ------------------------------------------------------------------------------------

    [Fact]
    public async Task A_short_soak_counts_everything()
    {
        await using var rig = await StartAsync();
        rig.Sim.Faults.Add(FaultRule.Parse("service=read-property object=av:2 error=device:device-busy every=4"));
        var soak = new SoakTest(rig.Client, rig.Address, Device, new SoakOptions
        {
            Duration = TimeSpan.FromSeconds(3),
            Interval = TimeSpan.FromMilliseconds(100),
            Points = [(new ObjectIdentifier(ObjectType.AnalogInput, 1), PropertyIdentifier.PresentValue), (new ObjectIdentifier(ObjectType.AnalogValue, 2), PropertyIdentifier.PresentValue)],
            Cov = [new ObjectIdentifier(ObjectType.AnalogInput, 1)],
        });
        var rounds = new List<SoakProgress>();
        soak.RoundDone += rounds.Add;
        var result = await soak.RunAsync();
        output.WriteLine($"{result.Requests} requests, {result.Ok} ok, {result.Errors} errors, p50 {result.P50Ms:0.0} p99 {result.P99Ms:0.0}, cov {result.CovNotifications}");

        // The live totals climb round by round and end at (or just short of) the final numbers.
        Assert.True(rounds.Count >= 10, $"{rounds.Count} rounds");
        Assert.True(rounds.Zip(rounds.Skip(1)).All(x => x.Second.Requests > x.First.Requests && x.Second.Elapsed >= x.First.Elapsed));
        Assert.All(rounds, r => Assert.Equal(r.Requests, r.Ok + r.Refused + r.Timeouts));
        Assert.True(rounds[^1].Requests <= result.Requests && rounds[^1].Requests >= result.Requests - 2);
        Assert.True(result.Requests >= 20, $"{result.Requests}");
        Assert.Equal(result.Requests, result.Ok + result.Errors + result.Rejects + result.Aborts + result.Timeouts);
        Assert.True(result.Errors > 0);
        Assert.True(result.ErrorCounts.ContainsKey("error device:device-busy"));
        Assert.InRange(result.SuccessRate, 0.7, 0.95);
        Assert.True(result.P50Ms <= result.P99Ms && result.P99Ms <= result.MaxMs);
        Assert.True(result.CovNotifications >= 1);
        Assert.Single(result.Minutes);
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);

        var csv = new StringWriter();
        SoakTest.WriteMinutesCsv(csv, result.Minutes);
        Assert.StartsWith("minute,requests,ok", csv.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Percentiles_are_nearest_rank()
    {
        var v = Enumerable.Range(1, 100).Select(i => (double)i).ToList();
        Assert.Equal(50, SoakTest.Pct(v, 50));
        Assert.Equal(99, SoakTest.Pct(v, 99));
        Assert.Equal(100, SoakTest.Pct(v, 100));
        Assert.Equal(0, SoakTest.Pct([], 50));
    }
}
