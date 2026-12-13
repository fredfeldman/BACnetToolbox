using System.Net;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The app's engine services (M4) against the loopback device over real UDP.</summary>
public sealed class ExplorerTests : IAsyncLifetime
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    private LoopbackDevice _device = null!;
    private BacnetClient _client = null!;
    private DiscoveredDevice _found = null!;

    public async Task InitializeAsync() => await StartAsync(new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });

    private async Task StartAsync(ClientOptions clientOptions, ServerOptions? deviceOptions = null)
    {
        var clientPort = LoopbackDevice.FreePort();
        var devicePort = LoopbackDevice.FreePort();
        _device = await LoopbackDevice.StartAsync(devicePort, new IPEndPoint(IPAddress.Loopback, clientPort), objectCount: 20, options: deviceOptions);
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientPort, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, devicePort) });
        _client = new BacnetClient(new NetworkLayer(bip), clientOptions);
        _found = await _client.ResolveAsync(1001, TimeSpan.FromSeconds(2));
    }

    public async Task DisposeAsync()
    {
        await _client.DisposeAsync();
        await _device.DisposeAsync();
    }

    [Fact]
    public async Task Discover_then_browse_a_device()
    {
        var explorer = new DeviceExplorer(_client);
        var info = await explorer.ReadDeviceInfoAsync(_found);
        Assert.Equal("Loopback device", info.Name);
        Assert.Equal(999UL, info.Unsigned(PropertyIdentifier.VendorIdentifier));
        Assert.Equal(ErrorCode.UnknownProperty, info.Find(PropertyIdentifier.ModelName)!.Error!.Code);

        var objects = await explorer.ReadObjectListAsync(_found.Address, _found.IAm.Device);
        Assert.Equal(1 + 20 + 2, objects.Count);
        var names = await explorer.ReadObjectNamesAsync(_found.Address, objects);
        Assert.Contains(new ObjectEntry(Av1, "AV-1"), names);
        Assert.Contains(new ObjectEntry(_device.Schedule1, "Occupancy"), names);
    }

    [Fact]
    public async Task All_properties_come_back_identity_first()
    {
        var rows = await new DeviceExplorer(_client).ReadAllPropertiesAsync(_found.Address, Av1);
        Assert.Equal(PropertyIdentifier.ObjectIdentifier, rows[0].Property);
        Assert.Equal(PropertyIdentifier.ObjectName, rows[1].Property);
        Assert.Contains(rows, r => r.Property == PropertyIdentifier.PresentValue && r.Value is [BacnetValue.RealValue { Value: 1 }]);
    }

    [Fact]
    public async Task Without_rpm_reads_fall_back_to_single_reads_and_drop_unknown_properties()
    {
        _device.RejectRpm = true;
        var explorer = new DeviceExplorer(_client);
        var rows = await explorer.ReadAllPropertiesAsync(_found.Address, Av1);
        Assert.Contains(rows, r => r.Property == PropertyIdentifier.PresentValue && r.Value is [BacnetValue.RealValue { Value: 1 }]);
        Assert.DoesNotContain(rows, r => r.Error is { Code: ErrorCode.UnknownProperty });

        var names = await explorer.ReadObjectNamesAsync(_found.Address, [Av1, new ObjectIdentifier(ObjectType.AnalogValue, 2)]);
        Assert.Equal(["AV-1", "AV-2"], names.Select(n => n.Name));
    }

    [Fact]
    public async Task Write_with_priority_then_relinquish()
    {
        var explorer = new DeviceExplorer(_client);
        await explorer.WriteAsync(_found.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(42)], priority: 8);
        Assert.Equal([BacnetValue.Real(42)], _device.Get(Av1, PropertyIdentifier.PresentValue));
        await explorer.WriteAsync(_found.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Null], priority: 8);
        Assert.Equal([BacnetValue.Null], _device.Get(Av1, PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task Cov_subscription_gets_the_first_notification_and_changes()
    {
        await using var monitor = new CovMonitor(_client);
        var updates = new System.Collections.Concurrent.ConcurrentQueue<CovUpdate>();
        monitor.Updated += updates.Enqueue;

        var watch = await monitor.SubscribeAsync(_found.Address, _found.IAm.Device, Av1, lifetimeSeconds: 60);
        await WaitUntilAsync(() => watch.Notifications >= 1);
        Assert.Equal([BacnetValue.Real(1)], watch.Values.Single(v => v.Property == PropertyIdentifier.PresentValue).Value);

        await _client.WritePropertyAsync(_found.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(55)]);
        await WaitUntilAsync(() => watch.Notifications >= 2);
        Assert.Equal([BacnetValue.Real(55)], watch.Values.Single(v => v.Property == PropertyIdentifier.PresentValue).Value);
        Assert.False(watch.LooksSilent(DateTime.UtcNow));

        await monitor.UnsubscribeAsync(watch);
        Assert.Equal(0, _device.CovSubscriberCount);
        Assert.Empty(monitor.Watches);
    }

    [Fact]
    public async Task Cov_subscription_is_renewed_before_its_lifetime_ends()
    {
        await using var monitor = new CovMonitor(_client);
        var watch = await monitor.SubscribeAsync(_found.Address, _found.IAm.Device, Av1, lifetimeSeconds: 2);
        await WaitUntilAsync(() => watch.Renewals >= 1, TimeSpan.FromSeconds(6));
        Assert.True(_device.CovSubscribeRequests >= 2);
        Assert.Null(watch.Error);
    }

    [Fact]
    public async Task Confirmed_cov_notifications_are_acknowledged_and_unknown_ones_refused()
    {
        await using var monitor = new CovMonitor(_client);
        var watch = await monitor.SubscribeAsync(_found.Address, _found.IAm.Device, Av1, lifetimeSeconds: 60, confirmed: true);
        var clientAddress = BacnetAddress.Ip(((BipPort)_client.Network.Port).LocalAddress);

        var known = new CovNotification(watch.ProcessId, _found.IAm.Device, Av1, 60, [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(7)])]);
        var reply = await _device.SendRequestAsync(clientAddress, ConfirmedService.ConfirmedCovNotification, ServiceCodec.Encode(known), 77, TimeSpan.FromSeconds(2));
        Assert.IsType<SimpleAckPdu>(reply);
        Assert.Equal([BacnetValue.Real(7)], watch.Values.Single().Value);

        var stranger = known with { SubscriberProcessId = watch.ProcessId + 1000 };
        var refused = await _device.SendRequestAsync(clientAddress, ConfirmedService.ConfirmedCovNotification, ServiceCodec.Encode(stranger), 78, TimeSpan.FromSeconds(2));
        Assert.IsType<ErrorPdu>(refused);

        var other = await _device.SendRequestAsync(clientAddress, ConfirmedService.ReadProperty, ServiceCodec.Encode(new ReadPropertyRequest(Av1, PropertyIdentifier.PresentValue)), 79, TimeSpan.FromSeconds(2));
        Assert.IsType<RejectPdu>(other);
    }

    [Fact]
    public async Task Schedule_reads_edits_and_writes_back()
    {
        var service = new SchedulesAndTrends(_client);
        var schedule = await service.ReadScheduleAsync(_found.Address, _device.Schedule1);
        Assert.Equal(7, schedule.Weekly!.Count);
        Assert.Equal(new BacnetTime(7, 0, 0, 0), schedule.Weekly[0].Entries[0].Time);
        Assert.Empty(schedule.Weekly[6].Entries);
        Assert.Single(schedule.Exceptions!);
        Assert.Equal(BacnetValue.Real(21), schedule.PresentValue);

        var week = schedule.Weekly.ToList();
        week[0] = new DailySchedule([new TimeValue(new BacnetTime(6, 30, 0, 0), BacnetValue.Real(19.5f))]);
        await service.WriteWeeklyAsync(_found.Address, _device.Schedule1, week);
        var again = await service.ReadScheduleAsync(_found.Address, _device.Schedule1);
        Assert.Equal(week, again.Weekly);
    }

    [Fact]
    public async Task Trend_log_downloads_in_chunks_and_exports_to_csv()
    {
        // Unsegmented 206-octet replies force about 8 records per ReadRange.
        await DisposeAsync();
        await StartAsync(new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1, MaxApduAccepted = 206 }, new ServerOptions { Segmentation = Segmentation.NoSegmentation, MaxApduAccepted = 206 });

        var progress = new List<(int Done, int Total)>();
        var records = await new SchedulesAndTrends(_client).ReadTrendLogAsync(_found.Address, _device.TrendLog1, progress: new SyncProgress<(int, int)>(progress.Add));
        Assert.Equal(LoopbackDevice.TrendRecords, records.Count);
        Assert.Equal(Enumerable.Range(1, LoopbackDevice.TrendRecords).Select(i => (ulong?)i), records.Select(r => r.Sequence));
        Assert.Equal(_device.Log, records.Select(r => r.Record));
        Assert.True(progress.Count > 20, $"{progress.Count} chunks");
        Assert.Equal((LoopbackDevice.TrendRecords, LoopbackDevice.TrendRecords), progress[^1]);

        using var csv = new StringWriter();
        TrendCsv.Write(csv, records);
        var lines = csv.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(LoopbackDevice.TrendRecords + 1, lines.Length);
        Assert.Equal("2026-12-01T00:00:00.00,1,real,20,0,0,0,0", lines[1].TrimEnd());
        Assert.Equal("2026-12-01T00:01:00.00,2,real,21,0,0,0,0", lines[2].TrimEnd());
    }

    [Fact]
    public async Task Trend_log_download_never_asks_past_record_count()
    {
        // Segmented: 200-record chunks, so the last request (from 401) would ask past record 500.
        _device.FailReadRangePastEnd = true;
        var records = await new SchedulesAndTrends(_client).ReadTrendLogAsync(_found.Address, _device.TrendLog1);
        Assert.Equal(_device.Log, records.Select(r => r.Record));
    }

    [Fact]
    public async Task Routers_answer_who_is_router_to_network()
    {
        _device.RoutedNetworks = [5, 7];
        var routers = await NetworkDiscovery.FindRoutersAsync(_client.Network, TimeSpan.FromMilliseconds(500));
        var router = Assert.Single(routers);
        Assert.Equal([5, 7], router.Networks);
        Assert.Equal(_device.Address, router.Address);
    }

    [Fact]
    public void Frame_decoder_returns_layers_with_details()
    {
        var decode = FrameDecoder.Decode(FrameDecoder.ParseHex("0x55 0xFF 05-01-03 00:0D BA 01 04 00 03 00 0C 0C 00 00 00 0D 19 55 7F 89"));
        Assert.True(decode.Complete);
        Assert.Equal(["MS/TP", "NPDU", "APDU"], decode.Layers.Select(l => l.Layer));
        Assert.Contains("read-property-request", decode.Layers[2].Text, StringComparison.Ordinal);
        Assert.Single(decode.Layers[2].Children);

        var bad = FrameDecoder.Decode(FrameDecoder.ParseHex("55FF000201000000"));
        Assert.False(bad.Complete);
        Assert.True(bad.Layers[0].IsError);
        Assert.Equal("expected header CRC 73", bad.Layers[0].Children.Single().Text);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan? timeout = null)
    {
        var until = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(3));
        while (!condition())
        {
            Assert.True(DateTime.UtcNow < until, "timed out waiting");
            await Task.Delay(20);
        }
    }

    /// <summary>IProgress that reports on the calling thread (Progress&lt;T&gt; posts asynchronously).</summary>
    private sealed class SyncProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }
}
