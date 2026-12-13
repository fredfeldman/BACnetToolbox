using System.Net;
using System.Threading.Channels;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Emulated BBMDs [135 Annex J.4]: the BVLL services, and a site whose subnets are joined by BBMDs.</summary>
public sealed class BbmdTests
{
    private static Task<BipPort> OpenAsync(int port, int? broadcastTo = null, IPEndPoint? foreignOf = null) =>
        BipPort.OpenAsync(new BipPortOptions
        {
            LocalAddress = IPAddress.Loopback,
            Port = port,
            ReuseAddress = false,
            BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, broadcastTo ?? LoopbackDevice.FreePort()),
            ForeignDeviceBbmd = foreignOf,
            ForeignDeviceTtl = 60,
        });

    /// <summary>A plain port that records the BVLL messages (no NPDU) it receives.</summary>
    private sealed class Probe : IAsyncDisposable
    {
        private readonly Channel<BvlcMessage> _received = Channel.CreateUnbounded<BvlcMessage>();

        private Probe(BipPort port)
        {
            Port = port;
            port.BvlcReceived += r => _received.Writer.TryWrite(r.Message);
        }

        public BipPort Port { get; }

        public static async Task<Probe> OpenAsync() => new(await BbmdTests.OpenAsync(LoopbackDevice.FreePort()));

        public async Task<BvlcMessage> AskAsync(IPEndPoint to, BvlcMessage message)
        {
            await Port.SendBvlcAsync(to, message);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            return await _received.Reader.ReadAsync(timeout.Token);
        }

        public ValueTask DisposeAsync() => Port.DisposeAsync();
    }

    [Fact]
    public async Task Bbmd_answers_the_bvll_services()
    {
        await using var bbmdPort = await OpenAsync(LoopbackDevice.FreePort());
        var peer = new BdtEntry(BipAddress.Parse("127.0.0.1:47999"), Bbmd.DirectMask);
        var bbmd = bbmdPort.EnableBbmd(new BbmdOptions { Bdt = [peer] });
        var at = bbmdPort.LocalAddress.ToEndPoint();
        await using var probe = await Probe.OpenAsync();

        // BDT: its own entry first, then the peer.
        var bdt = await probe.AskAsync(at, new BvlcMessage(BvlcFunction.ReadBroadcastDistributionTable));
        Assert.Equal(BvlcFunction.ReadBroadcastDistributionTableAck, bdt.Function);
        Assert.Equal([new BdtEntry(bbmdPort.LocalAddress, Bbmd.DirectMask), peer], bdt.BroadcastDistributionTable);

        // Broadcasts only from registered foreign devices.
        var nak = await probe.AskAsync(at, BvlcMessage.DistributeBroadcast(new byte[] { 1, 0x20, 0xFF, 0xFF, 0, 0xFF, 0x10, 0x08 }));
        Assert.Equal(BvlcResultCode.DistributeBroadcastToNetworkNak, nak.ResultCode);

        Assert.Equal(BvlcResultCode.Successful, (await probe.AskAsync(at, BvlcMessage.RegisterForeignDevice(60))).ResultCode);
        var fdt = await probe.AskAsync(at, new BvlcMessage(BvlcFunction.ReadForeignDeviceTable));
        var entry = Assert.Single(fdt.ForeignDeviceTable!);
        Assert.Equal(probe.Port.LocalAddress, entry.Address);
        Assert.Equal(60, entry.TimeToLive);
        Assert.InRange(entry.SecondsRemaining, 85, 90);

        // Write-BDT is refused by default; Delete-FDT-Entry works once.
        Assert.Equal(BvlcResultCode.WriteBroadcastDistributionTableNak, (await probe.AskAsync(at, new BvlcMessage(BvlcFunction.WriteBroadcastDistributionTable) { BroadcastDistributionTable = [] })).ResultCode);
        var delete = new BvlcMessage(BvlcFunction.DeleteForeignDeviceTableEntry) { Address = probe.Port.LocalAddress };
        Assert.Equal(BvlcResultCode.Successful, (await probe.AskAsync(at, delete)).ResultCode);
        Assert.Equal(BvlcResultCode.DeleteForeignDeviceTableEntryNak, (await probe.AskAsync(at, delete)).ResultCode);
        Assert.Empty(bbmd.Fdt);
    }

    [Fact]
    public async Task Bbmd_with_a_full_table_refuses_registration()
    {
        await using var bbmdPort = await OpenAsync(LoopbackDevice.FreePort());
        bbmdPort.EnableBbmd(new BbmdOptions { MaxForeignDevices = 1 });
        await using var first = await Probe.OpenAsync();
        await using var second = await Probe.OpenAsync();
        var at = bbmdPort.LocalAddress.ToEndPoint();
        Assert.Equal(BvlcResultCode.Successful, await first.Port.RegisterForeignDeviceAsync(at, 60));
        Assert.Equal(BvlcResultCode.RegisterForeignDeviceNak, await second.Port.RegisterForeignDeviceAsync(at, 60));

        // Renewing an existing entry still works.
        Assert.Equal(BvlcResultCode.Successful, await first.Port.RegisterForeignDeviceAsync(at, 120));
    }

    [Fact]
    public async Task Bbmd_forwards_broadcasts_between_subnets_peers_and_foreign_devices()
    {
        // Two "subnets" (UDP ports), each with a BBMD and a plain node on the same port number's broadcast.
        var subnetA = LoopbackDevice.FreePort();
        var subnetB = LoopbackDevice.FreePort();
        await using var bbmdA = await OpenAsync(LoopbackDevice.FreePort(), subnetA);
        await using var bbmdB = await OpenAsync(LoopbackDevice.FreePort(), subnetB);
        var a = bbmdA.EnableBbmd(new BbmdOptions { Bdt = [new BdtEntry(bbmdB.LocalAddress, Bbmd.DirectMask)] });
        bbmdB.EnableBbmd(new BbmdOptions { Bdt = [new BdtEntry(bbmdA.LocalAddress, Bbmd.DirectMask)] });
        await using var nodeOnB = await OpenAsync(subnetB, bbmdB.LocalAddress.Port);
        await using var foreign = await OpenAsync(LoopbackDevice.FreePort(), foreignOf: bbmdA.LocalAddress.ToEndPoint());

        var frames = Channel.CreateUnbounded<(string Who, byte[] Source)>();
        bbmdB.FrameReceived += f => frames.Writer.TryWrite(("bbmd B", f.SourceMac));
        nodeOnB.FrameReceived += f => frames.Writer.TryWrite(("node on B", f.SourceMac));
        foreign.FrameReceived += f => frames.Writer.TryWrite(("foreign", f.SourceMac));

        async Task<List<(string Who, byte[] Source)>> CollectAsync()
        {
            await Task.Delay(300);
            var got = new List<(string, byte[])>();
            while (frames.Reader.TryRead(out var f))
            {
                got.Add(f);
            }

            return got;
        }

        byte[] whoIs = [1, 0x20, 0xFF, 0xFF, 0, 0xFF, 0x10, 0x08];

        // Foreign device → BBMD A → peer B → B's subnet; the BBMDs' own layers see it too.
        await foreign.SendAsync(null, whoIs);
        var got = await CollectAsync();
        Assert.Contains(got, f => f.Who == "bbmd B" && f.Source.SequenceEqual(foreign.LocalMac));
        Assert.Contains(got, f => f.Who == "node on B" && f.Source.SequenceEqual(foreign.LocalMac));
        Assert.DoesNotContain(got, f => f.Who == "foreign");

        // A broadcast on B's subnet reaches the foreign device of A, once, with its original source.
        await nodeOnB.SendAsync(null, whoIs);
        got = await CollectAsync();
        var toForeign = Assert.Single(got, f => f.Who == "foreign");
        Assert.Equal(nodeOnB.LocalMac, toForeign.Source);
        Assert.True(a.Forwarded > 0);
    }

    [Fact]
    public async Task A_foreign_device_sees_a_site_of_two_subnets_joined_by_bbmds()
    {
        var folder = Directory.CreateTempSubdirectory("site").FullName;
        try
        {
            await using (var real = await EmulationTests.Host.SimulatorAsync("ai:2,av:1", 9000))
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
                    new SiteRouter { Port = portA, Bbmd = new SiteBbmd { Peers = [$"{portB}"] }, Networks = [new SiteNetwork { Network = 100, Copies = [new SiteCopies { Profile = "dev.bacdev.json", Count = 2, FirstInstance = 1000, Name = "Device {instance}" }] }] },
                    new SiteRouter { Port = portB, Bbmd = new SiteBbmd { Peers = [$"127.0.0.1:{portA}"] }, Networks = [new SiteNetwork { Network = 200, Copies = [new SiteCopies { Profile = "dev.bacdev.json", Count = 2, FirstInstance = 2000, Name = "Device {instance}" }] }] },
                ],
            };
            site.Save(Path.Combine(folder, "site.json"));
            site = SiteProject.Load(Path.Combine(folder, "site.json"));
            Assert.Equal([$"{portB}"], site.Routers[0].Bbmd!.Peers);

            await using var runner = await SiteRunner.StartAsync(site, folder, async (udp, ct) => await OpenAsync(udp));
            Assert.Equal(2, runner.Bbmds.Count);
            Assert.Equal(BipAddress.Parse($"127.0.0.1:{portB}"), runner.Bbmds[0].Bdt[1].Address);

            // A BMS front end elsewhere: registers with BBMD A and finds both subnets.
            var fd = await OpenAsync(LoopbackDevice.FreePort(), foreignOf: new IPEndPoint(IPAddress.Loopback, portA));
            await using var client = new BacnetClient(new NetworkLayer(fd), new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(2), Retries = 1 });
            var found = await client.WhoIsAsync(null, null, TimeSpan.FromSeconds(3));
            Assert.Equal([1000u, 1001u, 2000u, 2001u], found.Select(d => d.IAm.Device.Instance).Order());
            Assert.Single(runner.Bbmds[0].Fdt);

            var d2001 = found.Single(d => d.IAm.Device.Instance == 2001);
            Assert.Equal(200, d2001.Address.Remote!.Network);
            Assert.Equal([BacnetValue.String("Device 2001")], await client.ReadPropertyAsync(d2001.Address, d2001.IAm.Device, PropertyIdentifier.ObjectName));
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Theory]
    [InlineData("47809", "127.0.0.1:47809", 0xFFFFFFFF)]
    [InlineData("10.0.0.5", "10.0.0.5:47808", 0xFFFFFFFF)]
    [InlineData("10.0.0.5:47810/255.255.255.0", "10.0.0.5:47810", 0xFFFFFF00)]
    public void Bbmd_peers_parse(string text, string address, uint mask)
    {
        var e = SiteBbmd.ParsePeer(text, BipAddress.Parse("127.0.0.1:47808"));
        Assert.Equal(BipAddress.Parse(address), e.Address);
        Assert.Equal(mask, e.Mask);
    }
}
