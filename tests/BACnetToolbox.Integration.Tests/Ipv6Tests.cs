using System.Collections.Concurrent;
using System.Net;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip6;

namespace BACnetToolbox.Integration.Tests;

/// <summary>M9 BACnet/IPv6 [135 Annex U] on ::1: discovery, reads, VMAC resolution and duplicate-VMAC detection.</summary>
public sealed class Ipv6Tests
{
    private const uint Instance = 4201;

    [Fact]
    public async Task Client_reads_the_simulator_over_ipv6_loopback()
    {
        var simUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        await using var simPort = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = simUdp, Vmac = Vmac6.FromInstance(Instance), BroadcastEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, clientUdp) });
        var profile = SimProfile.FromCounts("ai:2,av:1", new SimDeviceOptions { Instance = Instance, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 4 });
        var (objects, rules) = profile.Build();
        await using var sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objects);
        sim.Faults.AddRange(rules);
        await sim.StartAsync();

        var clientPort = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = clientUdp, Vmac = new Vmac6(0x7F0001), BroadcastEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, simUdp) });
        await using var client = new BacnetClient(new NetworkLayer(clientPort), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(800), Retries = 1 });

        // Unknown endpoint → VMAC by Virtual-Address-Resolution.
        Assert.Equal(simPort.Vmac, await clientPort.ResolveVmacAsync(new IPEndPoint(IPAddress.IPv6Loopback, simUdp)));

        var found = await client.ResolveAsync(Instance, TimeSpan.FromSeconds(2));
        Assert.Equal(simPort.Vmac.ToMac(), found.Address.Mac);
        var list = await client.ReadPropertyAsync(found.Address, new ObjectIdentifier(ObjectType.Device, Instance), PropertyIdentifier.ObjectList);
        Assert.Equal(4, list.Count);
        Assert.Equal(new IPEndPoint(IPAddress.IPv6Loopback, simUdp), clientPort.Table[simPort.Vmac]);
    }

    [Fact]
    public async Task Unknown_vmac_is_resolved_before_unicast_and_duplicates_are_detected()
    {
        var a = LoopbackDevice.FreePort();
        var b = LoopbackDevice.FreePort();
        var c = LoopbackDevice.FreePort();
        await using var pa = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = a, Vmac = new Vmac6(0x000A), BroadcastEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, b) });
        await using var pb = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = b, Vmac = new Vmac6(0x000B), BroadcastEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, a) });
        var got = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        pb.FrameReceived += f => got.TrySetResult(f.SourceMac);

        // A unicast to a VMAC A has never heard from: Address-Resolution first, then Original-Unicast-NPDU.
        await pa.SendAsync(new Vmac6(0x000B).ToMac(), new byte[] { 0x01, 0x00, 0x10, 0x08 });
        Assert.Equal(new Vmac6(0x000A).ToMac(), await got.Task.WaitAsync(TimeSpan.FromSeconds(2)));

        // A third node with A's VMAC: A notices when it hears from it.
        var dups = new ConcurrentQueue<IPEndPoint>();
        pa.DuplicateVmac += dups.Enqueue;
        await using var pc = Bip6Port.Open(new Bip6PortOptions { LocalAddress = IPAddress.IPv6Loopback, Port = c, Vmac = new Vmac6(0x000A), BroadcastEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, a) });
        await pc.SendAsync(null, new byte[] { 0x01, 0x20, 0xFF, 0xFF, 0x00, 0xFF, 0x10, 0x08 });
        var until = DateTime.UtcNow.AddSeconds(2);
        while (dups.IsEmpty && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        Assert.Equal(c, Assert.Single(dups).Port);
    }
}
