using System.Net;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The tool as an MS/TP master: client and device on a virtual RS-485 bus (each with its own port thread
/// and token ring timing), and the IP↔MS/TP router with a B/IP client on 127.0.0.1.
/// </summary>
public sealed class MstpNodeTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ClientOptions Client = new() { ApduTimeout = TimeSpan.FromSeconds(2), Retries = 1 };
    private static readonly ServerOptions OnMstp = new() { MaxApduAccepted = 480 };

    [Fact]
    public async Task A_line_that_fails_is_reported_so_the_connection_can_end()
    {
        await using var port = MstpPort.Start(new FailingLine(), new MstpNodeOptions { Mac = 1, MaxMaster = 10 });
        var closed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        port.LineClosed += why => closed.TrySetResult(why);
        var why = await closed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Contains("unplugged", why, StringComparison.Ordinal);
    }

    /// <summary>A USB adapter pulled out a moment after opening: reading throws.</summary>
    private sealed class FailingLine : IOctetLine
    {
        public string Name => "COMtest";

        public int BaudRate => 38400;

        public TimestampSource TimestampSource => TimestampSource.SerialDriver;

        public async IAsyncEnumerable<SerialChunk> ReadAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.Delay(100, cancellationToken);
            throw new IOException("The device was unplugged.");
#pragma warning disable CS0162 // makes this an iterator
            yield break;
#pragma warning restore CS0162
        }

        public void Write(ReadOnlySpan<byte> octets)
        {
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task Client_reads_a_device_directly_over_mstp()
    {
        var bus = new VirtualMstpBus();
        await using var devicePort = MstpPort.Start(bus.Attach("device"), new MstpNodeOptions { Mac = 5, MaxMaster = 10 });
        await using var device = LoopbackDevice.On(devicePort, objectCount: 120, options: OnMstp);
        var clientPort = MstpPort.Start(bus.Attach("client"), new MstpNodeOptions { Mac = 1, MaxMaster = 10 });
        await using var client = new BacnetClient(new NetworkLayer(clientPort), Client);
        Assert.Equal(480, client.MaxApduAccepted);

        var found = await client.ResolveAsync(1001, TimeSpan.FromSeconds(3));
        Assert.Equal([5], found.Address.Mac);
        Assert.Equal([BacnetValue.Real(1)], await client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));
        await client.WritePropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(7.5f)], 8);
        Assert.Equal([BacnetValue.Real(7.5f)], await client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));

        // 123 object identifiers do not fit 480 octets: the reply comes back segmented over MS/TP.
        var list = await client.ReadPropertyAsync(found.Address, device.Id, PropertyIdentifier.ObjectList);
        Assert.Equal(123, list.Count);

        Assert.Equal(5, clientPort.NextStation);
        Assert.Equal(1, devicePort.NextStation);
        Assert.True(clientPort.TokensReceived > 10);
    }

    [Fact]
    public async Task Slave_device_answers_a_master_and_low_impact_client_leaves_the_ring_when_done()
    {
        var bus = new VirtualMstpBus();
        await using var masterPort = MstpPort.Start(bus.Attach("master"), new MstpNodeOptions { Mac = 5, MaxMaster = 10 });
        await using var slavePort = MstpPort.Start(bus.Attach("slave"), new MstpNodeOptions { Mac = 40, Slave = true });
        await using var slave = LoopbackDevice.On(slavePort, instance: 4040, objectCount: 10, options: OnMstp);
        var clientPort = MstpPort.Start(bus.Attach("client"), new MstpNodeOptions { Mac = 1, MaxMaster = 10, LowImpact = true, LeaveAfter = TimeSpan.FromSeconds(1) });
        await using var client = new BacnetClient(new NetworkLayer(clientPort), Client);

        await Task.Delay(1500);
        Assert.False(clientPort.InRing);
        Assert.Equal(0, clientPort.TokensReceived);

        // The slave is read by its MAC (it cannot answer Who-Is: I-Am would be unsolicited).
        var address = new BacnetAddress([40]);
        Assert.Equal([BacnetValue.Real(1)], await client.ReadPropertyAsync(address, Av1, PropertyIdentifier.PresentValue));
        await client.WritePropertyAsync(address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(2.5f)], 8);
        Assert.Equal([BacnetValue.Real(2.5f)], await client.ReadPropertyAsync(address, Av1, PropertyIdentifier.PresentValue));
        Assert.True(clientPort.TokensReceived > 0);
        Assert.False(slavePort.InRing);
        Assert.Equal(0, slavePort.TokensReceived);

        // Who-Is goes unanswered: the slave's I-Am is dropped.
        Assert.NotNull(await Record.ExceptionAsync(() => client.ResolveAsync(4040, TimeSpan.FromMilliseconds(800))));
        Assert.True(slavePort.FramesDropped > 0);

        // Idle again: the client leaves and the master ends up alone in the ring.
        var until = DateTime.UtcNow.AddSeconds(6);
        while ((clientPort.InRing || !masterPort.SoleMaster) && DateTime.UtcNow < until)
        {
            await Task.Delay(50);
        }

        Assert.False(clientPort.InRing);
        Assert.True(masterPort.SoleMaster);
    }

    [Fact]
    public async Task Test_request_round_trip()
    {
        var bus = new VirtualMstpBus();
        await using var a = MstpPort.Start(bus.Attach("a"), new MstpNodeOptions { Mac = 2, MaxMaster = 4 });
        await using var b = MstpPort.Start(bus.Attach("b"), new MstpNodeOptions { Mac = 3, MaxMaster = 4 });
        byte[] pattern = [.. Enumerable.Range(0, 200).Select(i => (byte)i)];
        Assert.Equal(pattern, await a.TestAsync(3, pattern, TimeSpan.FromSeconds(3)));
        Assert.Null(await a.TestAsync(4, [1, 2, 3], TimeSpan.FromMilliseconds(800)));
    }

    [Fact]
    public async Task Router_lets_an_ip_client_reach_an_mstp_device()
    {
        var clientUdp = LoopbackDevice.FreePort();
        var routerUdp = LoopbackDevice.FreePort();
        var bus = new VirtualMstpBus();

        await using var devicePort = MstpPort.Start(bus.Attach("device"), new MstpNodeOptions { Mac = 5, MaxMaster = 10 });
        await using var device = LoopbackDevice.On(devicePort, instance: 2002, objectCount: 120, options: OnMstp);

        var routerIp = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = routerUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
        var routerMstp = MstpPort.Start(bus.Attach("router"), new MstpNodeOptions { Mac = 0, MaxMaster = 10, ReplyDelay = TimeSpan.Zero });
        var log = new List<string>();
        await using var router = new BacnetRouter([new RouterPort(routerIp, 1), new RouterPort(routerMstp, 2)]);
        router.Log += m => { lock (log) { log.Add(m); } };

        var clientIp = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, routerUdp) });
        await using var client = new BacnetClient(new NetworkLayer(clientIp), Client);

        // The router answers Who-Is-Router-To-Network for the MS/TP side.
        var routers = await NetworkDiscovery.FindRoutersAsync(client.Network, TimeSpan.FromMilliseconds(500));
        Assert.Equal([2], Assert.Single(routers).Networks);

        // Global Who-Is crosses to MS/TP; the I-Am comes back with SNET 2 / SADR 5.
        var found = await client.ResolveAsync(2002, TimeSpan.FromSeconds(3));
        Assert.Equal(new NetworkAddress(2, [5]), found.Address.Remote);

        Assert.Equal([BacnetValue.Real(1)], await client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));
        await client.WritePropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(3)], 8);
        Assert.Equal([BacnetValue.Real(3)], await client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));

        // A long reply is segmented by the device to fit MS/TP and reassembled by the IP client.
        Assert.Equal(123, (await client.ReadPropertyAsync(found.Address, device.Id, PropertyIdentifier.ObjectList)).Count);
        Assert.True(router.Forwarded > 6);

        // An unknown network is rejected.
        var rejected = new TaskCompletionSource<Npdu>(TaskCreationOptions.RunContinuationsAsynchronously);
        client.Network.NetworkMessageReceived += (_, n) =>
        {
            if (n.MessageType == NetworkMessageType.RejectMessageToNetwork)
            {
                rejected.TrySetResult(n);
            }
        };
        await client.Network.SendApduAsync(new BacnetAddress(found.Address.Mac, new NetworkAddress(9, [1])), new Protocol.Application.UnconfirmedRequestPdu(UnconfirmedService.WhoIs) { ServiceData = Array.Empty<byte>() }, false);
        var reject = await rejected.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal([1, 0, 9], reject.Payload.ToArray());

        await routerMstp.DisposeAsync();
        await routerIp.DisposeAsync();
    }
}
