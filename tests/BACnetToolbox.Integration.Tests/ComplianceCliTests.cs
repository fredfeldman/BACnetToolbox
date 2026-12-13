using System.Diagnostics;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The real bactb against the simulator: compliance with JUnit/HTML, a test sequence, a soak and an EDE export.</summary>
public sealed class ComplianceCliTests : IAsyncLifetime
{
    private int _clientPort;
    private BipPort _simPort = null!;
    private SimulatedDevice _sim = null!;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bactb-m8-" + Guid.NewGuid().ToString("N"));

    public async Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        _clientPort = LoopbackDevice.FreePort();
        _simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = LoopbackDevice.FreePort(), ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientPort) });
        var profile = SimProfile.FromCounts("ai:2,av:2,bv:1,msv:1,tl:1", new SimDeviceOptions { Instance = 4002, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 2, Password = "stand-in" });
        var (objects, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(_simPort), profile.Device, objects);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();
    }

    public async Task DisposeAsync()
    {
        await _sim.DisposeAsync();
        Directory.Delete(_dir, recursive: true);
    }

    private string Addr => _simPort.LocalAddress.ToString();

    private async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args.Concat(["--interface", "127.0.0.1", "--port", _clientPort.ToString(CultureInfo.InvariantCulture), "--exclusive", "--timeout", "700", "--retries", "1"]))
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(90));
        return (process.ExitCode, await stdout, await stderr);
    }

    [Fact]
    public async Task Compliance_writes_junit_and_html_and_exits_by_result()
    {
        var junit = Path.Combine(_dir, "c.xml");
        var html = Path.Combine(_dir, "c.html");
        var (exit, output, err) = await RunAsync("compliance", "4002", "--address", Addr, "--write-tests", "--dcc-test", "--password", "stand-in", "--wait", "2", "--junit", junit, "--html", html, "-q");
        Assert.True(exit == 0, output + err);
        Assert.Contains("0 failed", output, StringComparison.Ordinal);
        var xml = System.Xml.Linq.XDocument.Load(junit).Root!;
        Assert.Equal("0", xml.Attribute("failures")!.Value);
        Assert.Contains("cov.change", File.ReadAllText(html), StringComparison.Ordinal);

        // A seeded fault turns the exit code to 1 and shows up in the report.
        _sim.Faults.Add(FaultRule.Parse("service=read-property object=av:4194302 error=property:unknown-property"));
        (exit, output, err) = await RunAsync("compliance", "4002", "--address", Addr, "--junit", junit, "-q");
        Assert.True(exit == 1, output + err);
        Assert.Contains("FAIL  errors.unknown-object", output, StringComparison.Ordinal);
        Assert.Equal("1", System.Xml.Linq.XDocument.Load(junit).Root!.Attribute("failures")!.Value);
    }

    [Fact]
    public async Task Test_sequence_and_ede_export()
    {
        var seq = Path.Combine(_dir, "s.yaml");
        await File.WriteAllTextAsync(seq, """
            name: cli
            steps:
              - write: av:1 pv
                value: ${v}
                priority: 12
              - read: av:1 pv
                expect: ${v}
              - write: av:1 pv
                value: "null"
                priority: 12
            """);
        var junit = Path.Combine(_dir, "s.xml");
        var (exit, output, err) = await RunAsync("test", "4002", seq, "--var", "v=33", "--address", Addr, "--junit", junit);
        Assert.True(exit == 0, output + err);
        Assert.Contains("3 passed, 0 failed", output, StringComparison.Ordinal);
        Assert.True(File.Exists(junit));

        var ede = Path.Combine(_dir, "points.csv");
        (exit, output, err) = await RunAsync("ede", "export", "4002", "-o", ede, "--address", Addr);
        Assert.True(exit == 0, output + err);
        var rows = EdeFile.Read(ede);
        Assert.Equal(_sim.Objects.Count, rows.Count);

        // And the export checks clean against the device it came from.
        (exit, output, err) = await RunAsync("compliance", "4002", "--address", Addr, "--ede", ede, "-q");
        Assert.True(exit == 0, output + err);
    }

    [Fact]
    public async Task Soak_reports_and_writes_csv()
    {
        var csv = Path.Combine(_dir, "soak.csv");
        var (exit, output, err) = await RunAsync("soak", "4002", "--duration", "3s", "--interval", "200ms", "--point", "ai:1", "--point", "av:1 status-flags", "--cov", "ai:1", "--csv", csv, "--address", Addr);
        Assert.True(exit == 0, output + err);
        Assert.Contains("100.000 %", output, StringComparison.Ordinal);
        Assert.Contains("p99", output, StringComparison.Ordinal);
        Assert.StartsWith("minute,requests", File.ReadAllText(csv), StringComparison.Ordinal);
    }
}
