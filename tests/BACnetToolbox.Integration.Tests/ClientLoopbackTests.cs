using System.Net;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Client ↔ loopback device over real UDP sockets on 127.0.0.1.</summary>
public sealed class ClientLoopbackTests : IAsyncLifetime
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    private int _clientPort;
    private int _devicePort;
    private BacnetClient _client = null!;
    private LoopbackDevice _device = null!;

    public async Task InitializeAsync() => await StartAsync(new ServerOptions(), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });

    private async Task StartAsync(ServerOptions deviceOptions, ClientOptions clientOptions, int objectCount = 50, int dropEvery = 0, bool duplicateSegmentAcks = false)
    {
        _clientPort = LoopbackDevice.FreePort();
        _devicePort = LoopbackDevice.FreePort();
        _device = await LoopbackDevice.StartAsync(_devicePort, new IPEndPoint(IPAddress.Loopback, _clientPort), objectCount: objectCount, options: deviceOptions, dropEvery: dropEvery, duplicateSegmentAcks: duplicateSegmentAcks);
        var bip = await BipPort.OpenAsync(new BipPortOptions
        {
            LocalAddress = IPAddress.Loopback,
            Port = _clientPort,
            ReuseAddress = false,
            BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _devicePort),
        });
        _client = new BacnetClient(new NetworkLayer(bip), clientOptions);
    }

    private async Task RestartAsync(ServerOptions deviceOptions, ClientOptions clientOptions, int objectCount = 50, int dropEvery = 0, bool duplicateSegmentAcks = false)
    {
        await DisposeAsync();
        await StartAsync(deviceOptions, clientOptions, objectCount, dropEvery, duplicateSegmentAcks);
    }

    public async Task DisposeAsync()
    {
        await _client.DisposeAsync();
        await _device.DisposeAsync();
    }

    [Fact]
    public async Task Who_is_finds_the_device_and_learns_its_limits()
    {
        var found = await _client.WhoIsAsync(null, null, TimeSpan.FromMilliseconds(300));
        var device = Assert.Single(found);
        Assert.Equal(1001u, device.Instance);
        Assert.Equal(_device.Address, device.Address);
        Assert.Equal(1476, _client.GetPeer(device.Address).MaxApdu);

        Assert.Empty(await _client.WhoIsAsync(5, 10, TimeSpan.FromMilliseconds(200)));
        Assert.Equal(device, await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public async Task Read_and_write_property()
    {
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        Assert.Equal([BacnetValue.Real(1)], await _client.ReadPropertyAsync(device.Address, Av1, PropertyIdentifier.PresentValue));

        await _client.WritePropertyAsync(device.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(42.5f)], priority: 8);
        Assert.Equal([BacnetValue.Real(42.5f)], await _client.ReadPropertyAsync(device.Address, Av1, PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task Errors_come_back_as_service_exceptions()
    {
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => _client.ReadPropertyAsync(device.Address, Av1, PropertyIdentifier.Reliability));
        Assert.Equal(ErrorCode.UnknownProperty, ex.BasicError!.Code);

        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => _client.WritePropertyAsync(device.Address, _device.Id, PropertyIdentifier.ObjectList, [BacnetValue.Null]));
        Assert.Equal(ErrorCode.WriteAccessDenied, ex.BasicError!.Code);
        Assert.Contains("write-access-denied", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Read_property_multiple_mixes_values_and_errors()
    {
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        var ack = await _client.ReadPropertyMultipleAsync(device.Address,
        [
            new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.PresentValue), new PropertyReference(PropertyIdentifier.Reliability)]),
        ]);
        var results = Assert.Single(ack.Results).Results;
        Assert.Equal([BacnetValue.Real(1)], results[0].Value);
        Assert.Equal(ErrorCode.UnknownProperty, results[1].Error!.Code);
    }

    [Fact]
    public async Task Segmented_reply_is_reassembled()
    {
        // Client accepts 128-octet APDUs, so a 300-entry Object_List (~1.5 kB) needs about 13 segments.
        await RestartAsync(new ServerOptions { WindowSize = 4 }, new ClientOptions { MaxApduAccepted = 128, WindowSize = 3, ApduTimeout = TimeSpan.FromMilliseconds(500) }, objectCount: 300);
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        var list = await _client.ReadPropertyAsync(device.Address, _device.Id, PropertyIdentifier.ObjectList);
        Assert.Equal(303, list.Count);
        Assert.Equal(_device.Get(_device.Id, PropertyIdentifier.ObjectList), list);
    }

    [Fact]
    public async Task Segmented_reply_survives_lost_segments()
    {
        // The device drops every 5th frame it sends: lost segments are NAKed or time out and are resent.
        await RestartAsync(
            new ServerOptions { WindowSize = 4, ApduTimeout = TimeSpan.FromMilliseconds(200) },
            new ClientOptions { MaxApduAccepted = 128, WindowSize = 4, ApduTimeout = TimeSpan.FromMilliseconds(300), Retries = 3 },
            objectCount: 300,
            dropEvery: 5);
        _client.SetPeer(_device.Address, new PeerInfo(1476, Segmentation.SegmentedBoth));
        var list = await _client.ReadPropertyAsync(_device.Address, _device.Id, PropertyIdentifier.ObjectList);
        Assert.Equal(_device.Get(_device.Id, PropertyIdentifier.ObjectList), list);
    }

    [Fact]
    public async Task Segmented_request_is_sent_in_windows()
    {
        // The device accepts 206-octet APDUs, so a 2000-character description goes in about 10 segments.
        await RestartAsync(new ServerOptions { MaxApduAccepted = 206, WindowSize = 2 }, new ClientOptions { WindowSize = 8, ApduTimeout = TimeSpan.FromMilliseconds(500) });
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        Assert.Equal(206, _client.GetPeer(device.Address).MaxApdu);
        var text = new string('x', 2000);
        await _client.WritePropertyAsync(device.Address, Av1, PropertyIdentifier.Description, [BacnetValue.String(text)]);
        Assert.Equal([BacnetValue.String(text)], _device.Get(Av1, PropertyIdentifier.Description));
    }

    [Fact]
    public async Task Duplicate_segment_acks_after_the_last_segment_are_ignored()
    {
        // YABE DemoServer acknowledges the final window more than once; the reply must still be awaited.
        await RestartAsync(new ServerOptions { MaxApduAccepted = 206, WindowSize = 2 }, new ClientOptions { WindowSize = 8, ApduTimeout = TimeSpan.FromMilliseconds(500) }, duplicateSegmentAcks: true);
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        var text = new string('y', 1000);
        await _client.WritePropertyAsync(device.Address, Av1, PropertyIdentifier.Description, [BacnetValue.String(text)]);
        Assert.Equal([BacnetValue.String(text)], _device.Get(Av1, PropertyIdentifier.Description));
    }

    [Fact]
    public async Task Duplicate_segment_acks_do_not_make_the_client_resend_segments()
    {
        // The device sends every SegmentACK twice. The second copy does not fit the next window, so it
        // must be ignored rather than trigger a resend of that window.
        await RestartAsync(new ServerOptions { MaxApduAccepted = 206, WindowSize = 2 }, new ClientOptions { WindowSize = 8, ApduTimeout = TimeSpan.FromMilliseconds(500) }, duplicateSegmentAcks: true);
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = 0, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _devicePort) });
        var counting = new LossyPort(bip, 0);
        await using var client = new BacnetClient(new NetworkLayer(counting), new ClientOptions { WindowSize = 8, ApduTimeout = TimeSpan.FromMilliseconds(500) });
        client.SetPeer(_device.Address, new PeerInfo(206, Segmentation.SegmentedBoth));

        var request = new WritePropertyRequest(Av1, PropertyIdentifier.Description, null, [BacnetValue.String(new string('z', 1500))], null);
        var segments = (ServiceCodec.Encode(request).Length + 199) / 200;
        await client.WritePropertyAsync(_device.Address, Av1, PropertyIdentifier.Description, request.Value);

        Assert.True(segments > 4);
        Assert.Equal(segments, counting.Offered);
    }

    [Fact]
    public async Task Segmented_request_is_sent_again_when_the_reply_is_lost()
    {
        await RestartAsync(new ServerOptions { MaxApduAccepted = 206, WindowSize = 2 }, new ClientOptions { WindowSize = 8, ApduTimeout = TimeSpan.FromMilliseconds(300), Retries = 2 });
        _client.SetPeer(_device.Address, new PeerInfo(206, Segmentation.SegmentedBoth));
        _device.IgnoreNext = 1;
        var text = new string('w', 1000);
        await _client.WritePropertyAsync(_device.Address, Av1, PropertyIdentifier.Description, [BacnetValue.String(text)]);
        Assert.Equal([BacnetValue.String(text)], _device.Get(Av1, PropertyIdentifier.Description));
        Assert.Equal(2, _device.ConfirmedRequests);
    }

    [Fact]
    public async Task Segmented_reply_with_scattered_losses_completes_with_one_retry()
    {
        // Timeouts are counted in a row, not over the whole reply: one retry is enough when each gap recovers.
        await RestartAsync(
            new ServerOptions { WindowSize = 2, ApduTimeout = TimeSpan.FromMilliseconds(150) },
            new ClientOptions { MaxApduAccepted = 128, WindowSize = 2, ApduTimeout = TimeSpan.FromMilliseconds(250), Retries = 1 },
            objectCount: 600,
            dropEvery: 4);
        _client.SetPeer(_device.Address, new PeerInfo(1476, Segmentation.SegmentedBoth));
        var list = await _client.ReadPropertyAsync(_device.Address, _device.Id, PropertyIdentifier.ObjectList);
        Assert.Equal(_device.Get(_device.Id, PropertyIdentifier.ObjectList), list);
    }

    [Fact]
    public async Task Shared_port_sends_from_its_own_unicast_socket()
    {
        // Another program already shares the port; unicast replies must still reach this client.
        var sharedPort = LoopbackDevice.FreePort();
        using var squatter = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Dgram, System.Net.Sockets.ProtocolType.Udp);
        squatter.ExclusiveAddressUse = false;
        squatter.SetSocketOption(System.Net.Sockets.SocketOptionLevel.Socket, System.Net.Sockets.SocketOptionName.ReuseAddress, true);
        squatter.Bind(new IPEndPoint(IPAddress.Loopback, sharedPort));
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = sharedPort, ReuseAddress = true });
        Assert.NotEqual(sharedPort, bip.LocalAddress.Port);
        Assert.Equal(sharedPort, bip.BroadcastEndPoint.Port);
        await using var client = new BacnetClient(new NetworkLayer(bip), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });
        var values = await client.ReadPropertyAsync(_device.Address, Av1, PropertyIdentifier.PresentValue);
        Assert.Single(values);
    }

    [Fact]
    public async Task Array_read_falls_back_to_indexes_without_segmentation()
    {
        await RestartAsync(new ServerOptions { Segmentation = Segmentation.NoSegmentation }, new ClientOptions { MaxApduAccepted = 128, ApduTimeout = TimeSpan.FromMilliseconds(500) }, objectCount: 60);
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        var list = await _client.ReadArrayAsync(device.Address, _device.Id, PropertyIdentifier.ObjectList);
        Assert.Equal(63, list.Count); // device, 60 analog values, a schedule and a trend log
        Assert.Equal(_device.Get(_device.Id, PropertyIdentifier.ObjectList), list);
    }

    [Fact]
    public async Task Request_too_big_for_a_device_without_segmentation_is_refused_locally()
    {
        await RestartAsync(new ServerOptions { MaxApduAccepted = 206, Segmentation = Segmentation.NoSegmentation }, new ClientOptions());
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _client.WritePropertyAsync(device.Address, Av1, PropertyIdentifier.Description, [BacnetValue.String(new string('x', 500))]));
    }

    [Fact]
    public async Task Silent_device_times_out_after_retries()
    {
        var device = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(1));
        _device.Silent = true;
        var ex = await Assert.ThrowsAsync<TimeoutException>(() => _client.ReadPropertyAsync(device.Address, Av1, PropertyIdentifier.PresentValue));
        Assert.Contains("2 tries", ex.Message, StringComparison.Ordinal);
        Assert.Equal(2, _device.ConfirmedRequests); // first try and one retry, same invoke ID
    }

    [Fact]
    public async Task Unknown_device_does_not_resolve()
    {
        await Assert.ThrowsAsync<TimeoutException>(() => _client.ResolveAsync(77, TimeSpan.FromMilliseconds(200)));
    }
}
