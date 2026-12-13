using System.Net;
using System.Net.Sockets;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Foreign device registration against a scripted BBMD on 127.0.0.1.</summary>
public class ForeignDeviceTests
{
    [Fact]
    public async Task Registers_broadcasts_through_bbmd_and_hears_forwarded_i_am()
    {
        using var bbmd = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var bbmdEp = (IPEndPoint)bbmd.Client.LocalEndPoint!;
        var clientPort = LoopbackDevice.FreePort();

        // BBMD script: accept the registration, then expect Who-Is as Distribute-Broadcast-To-Network
        // and answer with an I-Am forwarded from a device on another subnet.
        var remoteDevice = BipAddress.Parse("10.20.30.40:47808");
        var script = Task.Run(async () =>
        {
            var reg = await bbmd.ReceiveAsync();
            var msg = BvlcMessage.Decode(reg.Buffer).ValueOrThrow();
            Assert.Equal(BvlcFunction.RegisterForeignDevice, msg.Function);
            Assert.Equal((ushort)60, msg.TimeToLive);
            await bbmd.SendAsync(BvlcMessage.Result(BvlcResultCode.Successful).Encode(), reg.RemoteEndPoint);

            var who = await bbmd.ReceiveAsync();
            var whoMsg = BvlcMessage.Decode(who.Buffer).ValueOrThrow();
            Assert.Equal(BvlcFunction.DistributeBroadcastToNetwork, whoMsg.Function);
            var npdu = Npdu.Decode(whoMsg.Npdu).ValueOrThrow();
            Assert.True(npdu.Destination!.IsGlobalBroadcast);
            Assert.Equal(UnconfirmedService.WhoIs, Assert.IsType<UnconfirmedRequestPdu>(Apdu.Decode(npdu.Payload).ValueOrThrow()).Service);

            var iam = new UnconfirmedRequestPdu(UnconfirmedService.IAm) { ServiceData = ServiceCodec.Encode(new IAm(new ObjectIdentifier(ObjectType.Device, 5), 1476, Segmentation.SegmentedBoth, 7)) };
            var forwarded = BvlcMessage.Forwarded(remoteDevice, new Npdu { Payload = iam.Encode() }.Encode());
            await bbmd.SendAsync(forwarded.Encode(), who.RemoteEndPoint);
        });

        var port = await BipPort.OpenAsync(new BipPortOptions
        {
            LocalAddress = IPAddress.Loopback,
            Port = clientPort,
            ReuseAddress = false,
            ForeignDeviceBbmd = bbmdEp,
            ForeignDeviceTtl = 60,
        });
        await using var client = new BacnetClient(new NetworkLayer(port));
        Assert.True(port.IsForeignDevice);

        var found = await client.WhoIsAsync(null, null, TimeSpan.FromMilliseconds(500));
        await script;
        var device = Assert.Single(found);
        Assert.Equal(5u, device.Instance);
        Assert.Equal(BacnetAddress.Ip(remoteDevice), device.Address);
    }

    [Fact]
    public async Task Refused_registration_fails_to_open()
    {
        using var bbmd = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var script = Task.Run(async () =>
        {
            var reg = await bbmd.ReceiveAsync();
            await bbmd.SendAsync(BvlcMessage.Result(BvlcResultCode.RegisterForeignDeviceNak).Encode(), reg.RemoteEndPoint);
        });

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => BipPort.OpenAsync(new BipPortOptions
        {
            LocalAddress = IPAddress.Loopback,
            Port = 0,
            ReuseAddress = false,
            ForeignDeviceBbmd = (IPEndPoint)bbmd.Client.LocalEndPoint!,
        }));
        await script;
        Assert.Contains("RegisterForeignDeviceNak", ex.Message, StringComparison.Ordinal);
    }
}
