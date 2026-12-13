using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The BBMD audit against emulated BBMDs on 127.0.0.1, with seeded table faults.</summary>
public sealed class BbmdAuditTests
{
    private static Task<BipPort> OpenAsync(int port = 0) => BipPort.OpenAsync(new BipPortOptions
    {
        LocalAddress = IPAddress.Loopback,
        Port = port == 0 ? LoopbackDevice.FreePort() : port,
        ReuseAddress = false,
        BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, LoopbackDevice.FreePort()),
    });

    private static async Task<BbmdAuditReport> AuditAsync(params BipPort[] bbmds)
    {
        await using var auditor = await OpenAsync();
        return await new BbmdAudit(auditor, TimeSpan.FromMilliseconds(500)).RunAsync([.. bbmds.Select(b => b.LocalAddress.ToEndPoint())]);
    }

    private static BdtEntry Entry(BipPort p, uint mask = Bbmd.DirectMask) => new(p.LocalAddress, mask);

    [Fact]
    public async Task Consistent_bbmds_pass()
    {
        await using var a = await OpenAsync();
        await using var b = await OpenAsync();
        a.EnableBbmd(new BbmdOptions { Bdt = [Entry(b)] });
        b.EnableBbmd(new BbmdOptions { Bdt = [Entry(a)] });
        var r = await AuditAsync(a, b);
        Assert.Empty(r.Findings);
        Assert.All(r.Bbmds, s => Assert.Equal(2, s.Bdt!.Count));
    }

    [Fact]
    public async Task One_sided_entries_and_mask_mismatches_are_found()
    {
        await using var a = await OpenAsync();
        await using var b = await OpenAsync();
        await using var c = await OpenAsync();
        a.EnableBbmd(new BbmdOptions { Bdt = [Entry(b), Entry(c, 0xFFFFFF00)] });
        b.EnableBbmd(new BbmdOptions());   // B forgot A
        c.EnableBbmd(new BbmdOptions { Bdt = [Entry(a)] });

        var r = await AuditAsync(a, b, c);
        var oneSided = Assert.Single(r.Findings, f => f.Kind == "bdt-one-sided");
        Assert.Contains(b.LocalAddress.ToString(), oneSided.Text, StringComparison.Ordinal);
        Assert.Contains(r.Findings, f => f.Kind == "bdt-differs");
        Assert.Contains(r.Findings, f => f.Kind == "bdt-mask" && f.Text.Contains("255.255.255.0", StringComparison.Ordinal));
        Assert.Contains(r.Findings, f => f.Kind == "bdt-one-hop");
    }

    [Fact]
    public async Task A_host_that_is_not_a_bbmd_and_foreign_devices_registered_twice()
    {
        await using var a = await OpenAsync();
        await using var b = await OpenAsync();
        await using var plain = await OpenAsync();
        a.EnableBbmd(new BbmdOptions { Bdt = [Entry(b)] });
        b.EnableBbmd(new BbmdOptions { Bdt = [Entry(a)] });
        await using var fd = await OpenAsync();
        Assert.Equal(BvlcResultCode.Successful, await fd.RegisterForeignDeviceAsync(a.LocalAddress.ToEndPoint(), 7200));
        Assert.Equal(BvlcResultCode.Successful, await fd.RegisterForeignDeviceAsync(b.LocalAddress.ToEndPoint(), 60));

        var r = await AuditAsync(a, b, plain);
        Assert.Contains(r.Findings, f => f.Kind == "bbmd-unreadable" && f.Who == plain.LocalAddress.ToString());
        Assert.Contains(fd.LocalAddress.ToString(), Assert.Single(r.Findings, f => f.Kind == "fd-twice").Text, StringComparison.Ordinal);
        Assert.Single(r.Findings, f => f.Kind == "fd-long-ttl");
    }

    [Fact]
    public void Bbmds_on_one_subnet_but_not_on_one_ip()
    {
        BbmdState State(string self, params string[] peers) => new(IPEndPoint.Parse(self), [.. new[] { self }.Concat(peers).Select(p => new BdtEntry(BipAddress.Parse(p), Bbmd.DirectMask))], [], null, null);

        var findings = BbmdAudit.Check([State("10.0.0.1:47808", "10.0.0.2:47808"), State("10.0.0.2:47808", "10.0.0.1:47808")]);
        Assert.Contains("10.0.0.1:47808 and 10.0.0.2:47808", Assert.Single(findings, f => f.Kind == "bbmd-same-subnet").Text, StringComparison.Ordinal);

        // One IP, two ports: two B/IP networks on one host, not a duplicate.
        Assert.Empty(BbmdAudit.Check([State("10.0.0.1:47808", "10.0.0.1:47809"), State("10.0.0.1:47809", "10.0.0.1:47808")]));
    }

    [Fact]
    public async Task Broadcast_test_shows_what_a_one_sided_bdt_cuts_off()
    {
        var folder = Directory.CreateTempSubdirectory("audit").FullName;
        try
        {
            await using (var real = await EmulationTests.Host.SimulatorAsync("ai:1", 9000))
            {
                var template = await real.CloneAsync(new CloneOptions { LatencySamples = 0 });
                template.Behaviour!.LatencyMs = null;
                template.Save(Path.Combine(folder, "dev.bacdev.json"));
            }

            var portA = LoopbackDevice.FreePort();
            var portB = LoopbackDevice.FreePort();
            var site = new SiteProject
            {
                Announce = false,
                Routers =
                [
                    new SiteRouter { Port = portA, Bbmd = new SiteBbmd { Peers = [$"{portB}"] }, Networks = [new SiteNetwork { Network = 100, Copies = [new SiteCopies { Profile = "dev.bacdev.json", Count = 2, FirstInstance = 1000 }] }] },

                    // B forgot A: broadcasts from B's side never reach A's.
                    new SiteRouter { Port = portB, Bbmd = new SiteBbmd(), Networks = [new SiteNetwork { Network = 200, Copies = [new SiteCopies { Profile = "dev.bacdev.json", Count = 2, FirstInstance = 2000 }] }] },
                ],
            };
            await using var runner = await SiteRunner.StartAsync(site, folder, async (udp, ct) => await OpenAsync(udp));
            await using var auditor = await OpenAsync();
            var r = await new BbmdAudit(auditor, TimeSpan.FromMilliseconds(500)).RunAsync(
                [new IPEndPoint(IPAddress.Loopback, portA), new IPEndPoint(IPAddress.Loopback, portB)], broadcastTest: true, listen: TimeSpan.FromSeconds(2));

            Assert.Single(r.Findings, f => f.Kind == "bdt-one-sided");
            Assert.Equal([1000u, 1001u], r.Reach[0].Devices.Select(d => d.Instance));
            Assert.Equal([2000u, 2001u], r.Reach[1].Devices.Select(d => d.Instance));
            Assert.Equal(2, r.Findings.Count(f => f.Kind == "broadcast-reach"));

            // The test cleaned up its registrations.
            await Task.Delay(200);
            Assert.All(runner.Bbmds, b => Assert.Empty(b.Fdt));
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }
}
