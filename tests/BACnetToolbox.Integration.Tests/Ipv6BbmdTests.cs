using System.Collections.Concurrent;
using System.Net;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip6;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// BACnet/IPv6 BBMDs and foreign devices [135 Annex U.4] on ::1. A "link" is a BBMD and a node whose broadcast
/// endpoints point at each other (loopback has no multicast between ports), so every hop is checked.
/// </summary>
public sealed class Ipv6BbmdTests
{
    private const uint Instance = 4601;

    private static IPEndPoint Lo(int port) => new(IPAddress.IPv6Loopback, port);

    private static Bip6PortOptions Node(int port, int vmac, int broadcastTo) => new()
    {
        LocalAddress = IPAddress.IPv6Loopback,
        Port = port,
        Vmac = new Vmac6(vmac),
        BroadcastEndPoint = Lo(broadcastTo),
        ResolveTimeout = TimeSpan.FromSeconds(2),
    };

    private static async Task WaitForAsync(Func<bool> condition, string what)
    {
        var until = DateTime.UtcNow.AddSeconds(5);
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < until, "Timed out waiting for " + what);
            await Task.Delay(20);
        }
    }

    [Fact]
    public async Task A_foreign_device_finds_and_reads_a_device_behind_a_peer_bbmd()
    {
        int a = LoopbackDevice.FreePort(), b = LoopbackDevice.FreePort(), simUdp = LoopbackDevice.FreePort(), fdUdp = LoopbackDevice.FreePort(), nowhere = LoopbackDevice.FreePort();

        // BBMD A (no local nodes) peers with BBMD B; the device sits on B's link.
        await using var bbmdA = Bip6Port.Open(Node(a, 0x0A0000, nowhere));
        var tableA = bbmdA.EnableBbmd(new Bbmd6Options { Peers = [Lo(b)] });
        await using var bbmdB = Bip6Port.Open(Node(b, 0x0B0000, simUdp));
        var tableB = bbmdB.EnableBbmd(new Bbmd6Options { Peers = [Lo(a)] });

        await using var simPort = Bip6Port.Open(Node(simUdp, (int)Instance, b));
        var profile = SimProfile.FromCounts("av:2", new SimDeviceOptions { Instance = Instance, AnnounceOnStart = false });
        var (objects, _) = profile.Build();
        await using var sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objects);
        await sim.StartAsync();

        // The client is a foreign device of A: Who-Is goes as Distribute-Broadcast-To-Network, A → B → B's link,
        // the I-Am comes back B → A → client, and Address-Resolution for the unicast takes the same way.
        var fdPort = await Bip6Port.OpenAsync(Node(fdUdp, 0x7F0001, nowhere) with { ForeignDeviceBbmd = Lo(a), ForeignDeviceTtl = 60 });
        Assert.True(fdPort.IsForeignDevice);
        await using var client = new BacnetClient(new NetworkLayer(fdPort), new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(2), Retries = 1 });
        var entry = Assert.Single(tableA.Fdt);
        Assert.Equal(Bip6Address.From(Lo(fdUdp)), entry.Address);
        Assert.Equal(60, entry.TimeToLive);
        Assert.InRange(entry.Remaining, 85, 90);

        var device = await client.ResolveAsync(Instance, TimeSpan.FromSeconds(3));
        Assert.Equal(simPort.Vmac.ToMac(), device.Address.Mac);
        var list = await client.ReadPropertyAsync(device.Address, new ObjectIdentifier(ObjectType.Device, Instance), PropertyIdentifier.ObjectList);
        Assert.Equal(3, list.Count);

        // The client learned the device's real address from Forwarded messages, and both BBMDs forwarded.
        Assert.Equal(Lo(simUdp), fdPort.Table[simPort.Vmac]);
        Assert.True(tableA.Forwarded > 0 && tableB.Forwarded > 0);
        Assert.Empty(tableB.Fdt);
    }

    [Fact]
    public async Task A_bbmds_own_broadcast_reaches_its_foreign_devices_and_peer_links()
    {
        int a = LoopbackDevice.FreePort(), b = LoopbackDevice.FreePort(), nodeB = LoopbackDevice.FreePort(), fd1 = LoopbackDevice.FreePort(), fd2 = LoopbackDevice.FreePort(), nowhere = LoopbackDevice.FreePort();
        await using var bbmdA = Bip6Port.Open(Node(a, 0x0A0000, nowhere));
        bbmdA.EnableBbmd(new Bbmd6Options { Peers = [Lo(b)] });
        await using var bbmdB = Bip6Port.Open(Node(b, 0x0B0000, nodeB));
        bbmdB.EnableBbmd(new Bbmd6Options { Peers = [Lo(a)] });
        await using var onB = Bip6Port.Open(Node(nodeB, 0x0B0001, b));
        await using var f1 = await Bip6Port.OpenAsync(Node(fd1, 0x0F0001, nowhere) with { ForeignDeviceBbmd = Lo(a) });
        await using var f2 = await Bip6Port.OpenAsync(Node(fd2, 0x0F0002, nowhere) with { ForeignDeviceBbmd = Lo(a) });

        var heard = new ConcurrentQueue<(string Who, Vmac6 From)>();
        void Listen(string who, Bip6Port p) => p.FrameReceived += f => heard.Enqueue((who, Vmac6.FromMac(f.SourceMac)));
        Listen("onB", onB);
        Listen("f1", f1);
        Listen("f2", f2);
        Listen("B", bbmdB);
        byte[] npdu = [0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, 0x10, 0x08];

        // A's own broadcast: to its foreign devices and, through B, onto B's link.
        await bbmdA.SendAsync(null, npdu);
        await WaitForAsync(() => heard.Count(h => h.From == bbmdA.Vmac) == 4, "A's broadcast at onB, f1, f2 and B");

        // f1's Distribute-Broadcast-To-Network: to f2 and B's link, never back to f1.
        heard.Clear();
        await f1.SendAsync(null, npdu);
        await WaitForAsync(() => heard.Count(h => h.From == f1.Vmac) == 3, "f1's broadcast at onB, f2 and B");
        await Task.Delay(200);
        Assert.DoesNotContain(heard, h => h.Who == "f1");

        // onB's local broadcast: B forwards it to A, which hands it to both foreign devices.
        heard.Clear();
        await onB.SendAsync(null, npdu);
        await WaitForAsync(() => heard.Count(h => h.From == onB.Vmac) == 3, "onB's broadcast at B, f1 and f2");
    }

    [Fact]
    public async Task Bbmd_requests_are_refused_where_they_must_be()
    {
        int plainUdp = LoopbackDevice.FreePort(), closedUdp = LoopbackDevice.FreePort(), openUdp = LoopbackDevice.FreePort(), xUdp = LoopbackDevice.FreePort(), yUdp = LoopbackDevice.FreePort(), nowhere = LoopbackDevice.FreePort();
        await using var plain = Bip6Port.Open(Node(plainUdp, 0x000001, nowhere));
        await using var closed = Bip6Port.Open(Node(closedUdp, 0x000002, nowhere));
        closed.EnableBbmd(new Bbmd6Options { AcceptForeignDevices = false });
        await using var open = Bip6Port.Open(Node(openUdp, 0x000003, nowhere));
        var table = open.EnableBbmd(new Bbmd6Options());
        await using var x = Bip6Port.Open(Node(xUdp, 0x000010, nowhere));

        // A node that is not a BBMD, and a BBMD that takes no foreign devices, both NAK the registration.
        Assert.Equal(Bvlc6ResultCode.RegisterForeignDeviceNak, await x.RegisterForeignDeviceAsync(Lo(plainUdp), 60));
        var refused = await Assert.ThrowsAsync<InvalidOperationException>(() => Bip6Port.OpenAsync(Node(yUdp, 0x000011, nowhere) with { ForeignDeviceBbmd = Lo(closedUdp) }));
        Assert.Contains("RegisterForeignDeviceNak", refused.Message, StringComparison.Ordinal);

        // Distribute-Broadcast-To-Network from a node that never registered: NAK.
        var results = new ConcurrentQueue<Bvlc6ResultCode>();
        x.BvlcReceived += (_, m) =>
        {
            if (m.Function == Bvlc6Function.Result)
            {
                results.Enqueue(m.ResultCode!.Value);
            }
        };
        await x.SendToAsync(Lo(openUdp), Bvlc6Message.DistributeBroadcast(x.Vmac, new byte[] { 0x01, 0x00 }));
        await WaitForAsync(() => results.Contains(Bvlc6ResultCode.DistributeBroadcastToNetworkNak), "the Distribute-Broadcast NAK");

        // Register, then delete the entry from elsewhere: Successful once, NAK the second time.
        Assert.Equal(Bvlc6ResultCode.Successful, await x.RegisterForeignDeviceAsync(Lo(openUdp), 120));
        Assert.Single(table.Fdt);
        await using var y = Bip6Port.Open(Node(yUdp, 0x000011, nowhere));
        var yResults = new ConcurrentQueue<Bvlc6ResultCode>();
        y.BvlcReceived += (_, m) =>
        {
            if (m.Function == Bvlc6Function.Result)
            {
                yResults.Enqueue(m.ResultCode!.Value);
            }
        };
        var entry = Bip6Address.From(Lo(xUdp));
        await y.SendToAsync(Lo(openUdp), Bvlc6Message.DeleteForeignDeviceEntry(y.Vmac, entry));
        await WaitForAsync(() => yResults.Contains(Bvlc6ResultCode.Successful), "the delete");
        Assert.Empty(table.Fdt);
        await y.SendToAsync(Lo(openUdp), Bvlc6Message.DeleteForeignDeviceEntry(y.Vmac, entry));
        await WaitForAsync(() => yResults.Contains(Bvlc6ResultCode.DeleteForeignDeviceTableEntryNak), "the second delete's NAK");

        // A BBMD needs the port to itself and a concrete address.
        await using var shared = Bip6Port.Open(Node(LoopbackDevice.FreePort(), 0x000020, nowhere) with { ReuseAddress = true });
        Assert.Throws<InvalidOperationException>(() => shared.EnableBbmd(new Bbmd6Options()));
        await using var any = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Any, Port = 0, Vmac = new Vmac6(0x000021), BroadcastEndPoint = Lo(nowhere) });
        Assert.Throws<ArgumentException>(() => any.EnableBbmd(new Bbmd6Options()));
    }
}
