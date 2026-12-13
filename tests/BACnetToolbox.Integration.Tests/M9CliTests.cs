using System.Diagnostics;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Transport.Bip6;
using BACnetToolbox.Transport.Sc;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The real bactb for M9: reads over BACnet/IPv6, the SC certificate helper, and sc connect.</summary>
public sealed class M9CliTests : IAsyncLifetime
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bactb-m9-" + Guid.NewGuid().ToString("N"));

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_dir);
        return Task.CompletedTask;
    }

    public Task DisposeAsync()
    {
        Directory.Delete(_dir, recursive: true);
        return Task.CompletedTask;
    }

    private static async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return (process.ExitCode, await stdout, await stderr);
    }

    [Fact]
    public async Task Read_over_ipv6_by_endpoint()
    {
        var simUdp = LoopbackDevice.FreePort();
        await using var port = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = simUdp, Vmac = Vmac6.FromInstance(4302) });
        var profile = SimProfile.FromCounts("av:1", new SimDeviceOptions { Instance = 4302, AnnounceOnStart = false });
        var (objects, _) = profile.Build();
        await using var sim = new SimulatedDevice(new NetworkLayer(port), profile.Device, objects);
        await sim.StartAsync();

        string[] common = ["--ipv6", "--interface", "::1", "--port", "0", "--exclusive", "--timeout", "800", "--retries", "1"];
        var (exit, output, err) = await RunAsync(["read", "4302", "device:4302", "object-name", "--address", $"[::1]:{simUdp.ToString(CultureInfo.InvariantCulture)}", .. common]);
        Assert.True(exit == 0, output + err);
        Assert.Contains("Simulated device", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Read_over_ipv6_as_a_foreign_device_of_a_bbmd()
    {
        // The simulator is a BBMD on ::1; bactb registers with it and finds the device by Who-Is (no --address).
        var simUdp = LoopbackDevice.FreePort();
        await using var port = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = simUdp, Vmac = Vmac6.FromInstance(4303) });
        var bbmd = port.EnableBbmd(new Bbmd6Options());
        var profile = SimProfile.FromCounts("av:1", new SimDeviceOptions { Instance = 4303, AnnounceOnStart = false });
        var (objects, _) = profile.Build();
        await using var sim = new SimulatedDevice(new NetworkLayer(port), profile.Device, objects);
        await sim.StartAsync();

        var (exit, output, err) = await RunAsync("read", "4303", "device:4303", "object-name", "--ipv6", "--interface", "::1", "--port", "0", "--exclusive",
            "--bbmd", $"[::1]:{simUdp.ToString(CultureInfo.InvariantCulture)}", "--ttl", "60", "--timeout", "1500", "--retries", "1");
        Assert.True(exit == 0, output + err);
        Assert.Contains("Simulated device", output, StringComparison.Ordinal);
        Assert.Contains("foreign device of", err, StringComparison.Ordinal);
        Assert.True(bbmd.Forwarded > 0 || bbmd.Fdt.Count > 0);
    }

    [Fact]
    public async Task Certificate_helper_makes_and_checks_certificates()
    {
        var ca = Path.Combine(_dir, "ca");
        var node = Path.Combine(_dir, "node");
        var old = Path.Combine(_dir, "old");
        Assert.Equal(0, (await RunAsync("sc", "cert", "ca", "-o", ca)).Exit);
        Assert.Equal(0, (await RunAsync("sc", "cert", "device", "--ca", ca + ".pfx", "--name", "node", "-o", node)).Exit);
        Assert.Equal(0, (await RunAsync("sc", "cert", "device", "--ca", ca + ".pfx", "--name", "old", "--expired", "-o", old)).Exit);

        var (exit, output, _) = await RunAsync("sc", "cert", "check", node + ".pfx", "--sc-ca", ca + ".pem");
        Assert.Equal(0, exit);
        Assert.Contains("Chains to the site CA", output, StringComparison.Ordinal);
        (exit, output, _) = await RunAsync("sc", "cert", "check", old + ".pfx", "--sc-ca", ca + ".pem");
        Assert.Equal(1, exit);
        Assert.Contains("expired", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sc_connect_succeeds_or_names_the_interceptor()
    {
        var ca = ScCertificates.CreateCa("cli CA");
        ScCertificates.WritePem(ca, Path.Combine(_dir, "ca.pem"));
        ScCertificates.WritePfx(ScCertificates.CreateDevice(ca, "cli-node"), Path.Combine(_dir, "node.pfx"), "pw");
        await using var hub = new ScHub(new ScHubOptions { Tls = new ScTlsOptions(ScCertificates.CreateDevice(ca, "cli-hub"), [ca]) });
        await hub.StartAsync();

        var (exit, output, err) = await RunAsync("sc", "connect", hub.Uri.ToString(), "--sc-cert", Path.Combine(_dir, "node.pfx"), "--sc-cert-password", "pw", "--sc-ca", Path.Combine(_dir, "ca.pem"));
        if (exit == 0)
        {
            Assert.Contains("Heartbeat round trip", output, StringComparison.Ordinal);
        }
        else
        {
            // An antivirus web shield re-signs TLS even on loopback (it does on the development PC).
            Assert.Equal(2, exit);
            Assert.Contains("intercepted", output + err, StringComparison.Ordinal);
        }
    }
}
