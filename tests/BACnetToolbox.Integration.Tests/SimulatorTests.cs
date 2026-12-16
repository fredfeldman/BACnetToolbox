using System.Collections.Concurrent;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Client ↔ simulator over B/IP on 127.0.0.1: services, COV, trend logs, DCC/Reinitialize and every fault.</summary>
public sealed class SimulatorTests
{
    private static readonly ObjectIdentifier Ai1 = new(ObjectType.AnalogInput, 1);
    private static readonly ObjectIdentifier Ao1 = new(ObjectType.AnalogOutput, 1);
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Av2 = new(ObjectType.AnalogValue, 2);
    private static readonly ObjectIdentifier Bv1 = new(ObjectType.BinaryValue, 1);
    private static readonly ObjectIdentifier Msv1 = new(ObjectType.MultiStateValue, 1);
    private static readonly ObjectIdentifier Tl1 = new(ObjectType.TrendLog, 1);

    /// <summary>A simulator and a client on loopback, each sending broadcasts to the other.</summary>
    internal sealed class Rig : IAsyncDisposable
    {
        public required SimulatedDevice Sim { get; init; }

        public required BacnetClient Client { get; init; }

        public required BipPort SimPort { get; init; }

        public BacnetAddress Address => BacnetAddress.Ip(SimPort.LocalAddress);

        public static async Task<Rig> StartAsync(
            string objects = "ai:2,ao:2,av:2,bi:1,bo:1,bv:1,msi:1,mso:1,msv:1,tl:1",
            SimDeviceOptions? device = null,
            ClientOptions? client = null,
            BipFaults? ipFaults = null,
            Action<SimProfile>? tweak = null)
        {
            var simUdp = LoopbackDevice.FreePort();
            var clientUdp = LoopbackDevice.FreePort();
            var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
            IDatalinkPort port = ipFaults is null ? bip : new FaultyBipPort(bip, ipFaults);
            var profile = SimProfile.FromCounts(objects, device ?? new SimDeviceOptions { Instance = 4001, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
            tweak?.Invoke(profile);
            var (objs, rules) = profile.Build();
            var sim = new SimulatedDevice(new NetworkLayer(port), profile.Device, objs);
            sim.Faults.AddRange(rules);
            await sim.StartAsync();
            var cbip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, simUdp) });
            var c = new BacnetClient(new NetworkLayer(cbip), client ?? new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });
            return new Rig { Sim = sim, Client = c, SimPort = bip };
        }

        public Task<IReadOnlyList<BacnetValue>> ReadAsync(ObjectIdentifier o, PropertyIdentifier p, uint? index = null) => Client.ReadPropertyAsync(Address, o, p, index);

        public Task WriteAsync(ObjectIdentifier o, PropertyIdentifier p, BacnetValue v, byte? priority = null) => Client.WritePropertyAsync(Address, o, p, [v], priority);

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await Sim.DisposeAsync();
        }
    }

    private static async Task<BacnetError> ErrorOf(Func<Task> call)
    {
        var ex = await Assert.ThrowsAsync<BacnetServiceException>(call);
        return Assert.IsType<BacnetError>(ex.BasicError);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task With_iam_to_asker_a_directed_who_is_is_answered_where_broadcasts_go_nowhere(bool toAsker)
    {
        // The simulator's broadcasts go to a port nobody listens on, as on a PC or runner where loopback broadcasts are lost.
        var simUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, LoopbackDevice.FreePort()) });
        var profile = BACnetToolbox.Engine.Simulator.SimProfile.FromCounts("av:1", new SimDeviceOptions { Instance = 4501, AnnounceOnStart = false, IAmToAsker = toAsker, Seed = 1 });
        var (objs, _) = profile.Build();
        await using var sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        await sim.StartAsync();

        await using var session = new BACnetToolbox.Hosting.ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, LoopbackDevice.FreePort()) });
        session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });
        var to = new BacnetAddress(await BACnetToolbox.Hosting.LinkAddress.ParseAsync(bip, $"127.0.0.1:{simUdp}", CancellationToken.None));
        var found = await session.DiscoverAsync(null, null, TimeSpan.FromMilliseconds(500), to);
        Assert.Equal(toAsker, found.Devices.Any(d => d.Instance == 4501));
    }

    [Fact]
    public async Task Discovery_and_the_device_object()
    {
        await using var rig = await Rig.StartAsync();
        var found = await rig.Client.ResolveAsync(4001, TimeSpan.FromSeconds(2));
        Assert.Equal(1476u, found.IAm.MaxApduLengthAccepted);
        Assert.Equal(Segmentation.SegmentedBoth, found.IAm.Segmentation);

        var dev = new ObjectIdentifier(ObjectType.Device, 4001);
        var list = await rig.ReadAsync(dev, PropertyIdentifier.ObjectList);
        Assert.Equal(14, list.Count);
        Assert.Equal(new BacnetValue.ObjectIdValue(dev), list[0]);
        Assert.Equal([BacnetValue.Unsigned(14)], await rig.ReadAsync(dev, PropertyIdentifier.ObjectList, 0));

        // The wildcard instance 4194303 means "this device".
        Assert.Equal([BacnetValue.String("Simulated device")], await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, ObjectIdentifier.MaxInstance), PropertyIdentifier.ObjectName));

        // Every required Device property is there.
        var required = await rig.Client.ReadPropertyMultipleAsync(rig.Address, [new ReadAccessSpecification(dev, [new PropertyReference(PropertyIdentifier.Required)])]);
        var names = required.Results[0].Results.Select(r => r.Property).ToHashSet();
        foreach (var p in new[] { PropertyIdentifier.SystemStatus, PropertyIdentifier.VendorIdentifier, PropertyIdentifier.ProtocolServicesSupported, PropertyIdentifier.ObjectList, PropertyIdentifier.DatabaseRevision, PropertyIdentifier.PropertyList })
        {
            Assert.Contains(p, names);
        }

        Assert.All(required.Results[0].Results, r => Assert.Null(r.Error));

        // Who-Has by name answers with I-Have.
        var ihave = new TaskCompletionSource<IHave>(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Client.UnconfirmedRequestReceived += u =>
        {
            if (u.Decoded is IHave h)
            {
                ihave.TrySetResult(h);
            }
        };
        await rig.Client.SendUnconfirmedAsync(BacnetAddress.LocalBroadcast, UnconfirmedService.WhoHas, new WhoHas(null, BacnetCharacterString.Utf8("AV-2")));
        Assert.Equal(Av2, (await ihave.Task.WaitAsync(TimeSpan.FromSeconds(2))).ObjectId);
    }

    [Fact]
    public async Task Priority_array_and_write_errors()
    {
        await using var rig = await Rig.StartAsync();

        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(42.5f), 8);
        Assert.Equal([BacnetValue.Real(42.5f)], await rig.ReadAsync(Ao1, PropertyIdentifier.PresentValue));
        Assert.Equal(BacnetValue.Real(42.5f), (await rig.ReadAsync(Ao1, PropertyIdentifier.PriorityArray))[7]);
        Assert.Equal([BacnetValue.Unsigned(8)], await rig.ReadAsync(Ao1, PropertyIdentifier.CurrentCommandPriority));

        // A higher priority wins; relinquishing it falls back to priority 8, then to Relinquish_Default.
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(10), 3);
        Assert.Equal([BacnetValue.Real(10)], await rig.ReadAsync(Ao1, PropertyIdentifier.PresentValue));
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Null, 3);
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Null, 8);
        Assert.Equal(await rig.ReadAsync(Ao1, PropertyIdentifier.RelinquishDefault), await rig.ReadAsync(Ao1, PropertyIdentifier.PresentValue));
        Assert.Equal([BacnetValue.Null], await rig.ReadAsync(Ao1, PropertyIdentifier.CurrentCommandPriority));

        Assert.Equal(ErrorCode.WriteAccessDenied, (await ErrorOf(() => rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(1), 6))).Code);
        Assert.Equal(ErrorCode.WriteAccessDenied, (await ErrorOf(() => rig.WriteAsync(Ai1, PropertyIdentifier.PresentValue, BacnetValue.Real(1)))).Code);
        await rig.WriteAsync(Ai1, PropertyIdentifier.OutOfService, BacnetValue.Of(true));
        await rig.WriteAsync(Ai1, PropertyIdentifier.PresentValue, BacnetValue.Real(99));
        Assert.Equal([BacnetValue.Real(99)], await rig.ReadAsync(Ai1, PropertyIdentifier.PresentValue));
        var flags = Assert.IsType<BacnetValue.BitStringValue>(Assert.Single(await rig.ReadAsync(Ai1, PropertyIdentifier.StatusFlags)));
        Assert.True(flags.Value[3]);

        Assert.Equal(ErrorCode.InvalidDataType, (await ErrorOf(() => rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, BacnetValue.Real(1)))).Code);
        Assert.Equal(ErrorCode.ValueOutOfRange, (await ErrorOf(() => rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, BacnetValue.Enumerated(2)))).Code);
        Assert.Equal(ErrorCode.ValueOutOfRange, (await ErrorOf(() => rig.WriteAsync(Msv1, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(4)))).Code);
        Assert.Equal(ErrorCode.DuplicateName, (await ErrorOf(() => rig.WriteAsync(Av1, PropertyIdentifier.ObjectName, BacnetValue.String("AV-2")))).Code);
        Assert.Equal(ErrorCode.WriteAccessDenied, (await ErrorOf(() => rig.WriteAsync(Av1, PropertyIdentifier.Units, BacnetValue.Enumerated(98)))).Code);
        Assert.Equal(ErrorCode.UnknownObject, (await ErrorOf(() => rig.ReadAsync(new ObjectIdentifier(ObjectType.AnalogValue, 99), PropertyIdentifier.PresentValue))).Code);
        Assert.Equal(ErrorCode.UnknownProperty, (await ErrorOf(() => rig.ReadAsync(Av1, PropertyIdentifier.Polarity))).Code);
        Assert.Equal(ErrorCode.PropertyIsNotAnArray, (await ErrorOf(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue, 1))).Code);
        Assert.Equal(ErrorCode.InvalidArrayIndex, (await ErrorOf(() => rig.ReadAsync(Av1, PropertyIdentifier.PriorityArray, 17))).Code);
        Assert.Equal(ErrorCode.ReadAccessDenied, (await ErrorOf(() => rig.ReadAsync(Tl1, PropertyIdentifier.LogBuffer))).Code);

        // WritePropertyMultiple stops at the first failure and says which write it was.
        var wpm = await Assert.ThrowsAsync<BacnetServiceException>(() => rig.Client.WritePropertyMultipleAsync(rig.Address,
        [
            new WriteAccessSpecification(Av1, [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(5)], 16)]),
            new WriteAccessSpecification(Av2, [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.String("x")], 16)]),
        ]));
        var wpmError = Assert.IsType<WritePropertyMultipleError>(wpm.Error);
        Assert.Equal(new ObjectPropertyReference(Av2, PropertyIdentifier.PresentValue), wpmError.FirstFailedWrite);
        Assert.Equal([BacnetValue.Real(5)], await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));

        // A service the device does not execute is rejected.
        var reject = await Assert.ThrowsAsync<BacnetServiceException>(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AddListElement, new byte[] { 0x0C, 0x00, 0x80, 0x00, 0x01, 0x19, 0x4C, 0x3E, 0x3F }));
        Assert.Equal(RejectReason.UnrecognizedService, reject.RejectReason);
    }

    [Fact]
    public async Task Read_property_multiple_all_and_object_list_segmented()
    {
        await using var rig = await Rig.StartAsync(objects: "av:150", client: new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1, MaxApduAccepted = 480 });
        var all = await rig.Client.ReadPropertyMultipleAsync(rig.Address, [new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.All)])]);
        var props = all.Results[0].Results.Select(r => r.Property).ToList();
        Assert.Contains(PropertyIdentifier.PriorityArray, props);
        Assert.Contains(PropertyIdentifier.PropertyList, props);
        Assert.Equal(PropertyIdentifier.ObjectIdentifier, props[0]);

        // 151 object identifiers do not fit 480 octets: segmented reply.
        var list = await rig.ReadAsync(rig.Sim.Id, PropertyIdentifier.ObjectList);
        Assert.Equal(151, list.Count);
    }

    [Fact]
    public async Task Cov_notifications_follow_changes()
    {
        await using var rig = await Rig.StartAsync();
        var notes = new ConcurrentQueue<CovNotification>();
        rig.Client.UnconfirmedRequestReceived += u =>
        {
            if (u.Decoded is CovNotification n)
            {
                notes.Enqueue(n);
            }
        };

        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(7, Av1, false, 60)));
        await WaitFor(() => !notes.IsEmpty);
        Assert.Equal(1, rig.Sim.CovSubscriptionCount);

        // Below COV_Increment (0.1): no notification. Above it: one.
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(21.05f), 16);
        await Task.Delay(200);
        Assert.Single(notes);
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(30), 16);
        await WaitFor(() => notes.Count >= 2);
        var last = notes.Last();
        Assert.Equal(Av1, last.MonitoredObject);
        Assert.Equal([BacnetValue.Real(30)], last.Values[0].Value);
        Assert.InRange(last.TimeRemaining, 55u, 60u);

        // COV on a device or trend log is not supported; cancelling works.
        Assert.Equal(ErrorCode.OptionalFunctionalityNotSupported, (await ErrorOf(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(7, Tl1, false, 60)))) ).Code);
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(7, Av1, null, null)));
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
    }

    /// <summary>What the app's Simulator tab does: hold or swap a value function, force Reliability, go off line and back.</summary>
    [Fact]
    public async Task Control_panel_holds_values_forces_faults_and_goes_off_line()
    {
        await using var rig = await Rig.StartAsync();

        // Held: the input keeps the value it is given although the tick runs every 50 ms.
        rig.Sim.SetFunction(Ai1, null);
        rig.Sim.SetPresentValue(Ai1, BacnetValue.Real(55));
        await Task.Delay(200);
        Assert.Equal([BacnetValue.Real(55)], await rig.ReadAsync(Ai1, PropertyIdentifier.PresentValue));

        // A new function takes over again.
        rig.Sim.SetFunction(Ai1, ValueFunction.Parse("square:70:80:0.2"));
        var until = DateTime.UtcNow.AddSeconds(3);
        while (await rig.ReadAsync(Ai1, PropertyIdentifier.PresentValue) is not [BacnetValue.RealValue { Value: 70 or 80 }])
        {
            Assert.True(DateTime.UtcNow < until, "The new function never took over.");
            await Task.Delay(50);
        }

        rig.Sim.SetFunction(Ai1, null);

        // Reliability: the fault flag follows, and a COV subscriber hears about it.
        var notes = new ConcurrentQueue<CovNotification>();
        rig.Client.UnconfirmedRequestReceived += u =>
        {
            if (u.Decoded is CovNotification n)
            {
                notes.Enqueue(n);
            }
        };
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(9, Ai1, false, 60)));
        await WaitFor(() => !notes.IsEmpty);
        notes.Clear();
        rig.Sim.SetProperty(Ai1, PropertyIdentifier.Reliability, [BacnetValue.Enumerated(2)]);
        await WaitFor(() => !notes.IsEmpty);
        var flags = Assert.IsType<BacnetValue.BitStringValue>(Assert.Single(notes.Last().Values, v => v.Property == PropertyIdentifier.StatusFlags).Value[0]);
        Assert.True(flags.Value[1]);
        Assert.Equal([BacnetValue.Enumerated(2)], await rig.ReadAsync(Ai1, PropertyIdentifier.Reliability));

        // Off line: nothing answers; back on line: it does again.
        rig.Sim.Offline = true;
        Assert.True(rig.Sim.Offline);
        await Assert.ThrowsAnyAsync<Exception>(() => rig.ReadAsync(Ai1, PropertyIdentifier.PresentValue));
        Assert.Empty(await rig.Client.WhoIsAsync(4001, 4001, TimeSpan.FromMilliseconds(300)));
        rig.Sim.Offline = false;
        Assert.Equal([BacnetValue.Enumerated(2)], await rig.ReadAsync(Ai1, PropertyIdentifier.Reliability));
    }

    [Fact]
    public async Task Trend_log_fills_and_downloads_by_read_range()
    {
        await using var rig = await Rig.StartAsync(tweak: _ => { });
        var tl = rig.Sim.Find(Tl1)!;
        tl.Trend!.Interval = TimeSpan.FromMilliseconds(50);
        await WaitFor(() => tl.Trend.Records.Count >= 20, TimeSpan.FromSeconds(5));
        var records = await new SchedulesAndTrends(rig.Client).ReadTrendLogAsync(rig.Address, Tl1);
        Assert.True(records.Count >= 20);
        Assert.All(records, r => Assert.Equal(LogDatumKind.Real, r.Record.Kind));

        // RECORD_COUNT written to 0 clears the log.
        await rig.WriteAsync(Tl1, PropertyIdentifier.Enable, BacnetValue.Of(false));
        await rig.WriteAsync(Tl1, PropertyIdentifier.RecordCount, BacnetValue.Unsigned(0));
        Assert.Equal([BacnetValue.Unsigned(0)], await rig.ReadAsync(Tl1, PropertyIdentifier.RecordCount));
    }

    [Fact]
    public async Task Device_communication_control_and_reinitialize()
    {
        await using var rig = await Rig.StartAsync(device: new SimDeviceOptions { Instance = 4002, Password = "letmein", RestartTime = TimeSpan.FromSeconds(2), AnnounceOnStart = false });
        var dcc = (string pw, EnableDisable mode) => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.DeviceCommunicationControl,
            ServiceCodec.Encode(new DeviceCommunicationControlRequest(null, mode, BacnetCharacterString.Utf8(pw))));

        var bad = await ErrorOf(() => dcc("wrong", EnableDisable.Disable));
        Assert.Equal((ErrorClass.Security, ErrorCode.PasswordFailure), (bad.Class, bad.Code));

        await dcc("letmein", EnableDisable.Disable);
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        await dcc("letmein", EnableDisable.Enable);
        Assert.Single(await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));

        // Warm start: SimpleACK, silence while restarting, then I-Am.
        var iam = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.Client.IAmReceived += d => iam.TrySetResult();
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.ReinitializeDevice, ServiceCodec.Encode(new ReinitializeDeviceRequest(ReinitializedState.Warmstart, BacnetCharacterString.Utf8("letmein"))));
        await Task.Delay(150);
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        await iam.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.Equal([BacnetValue.Enumerated(2)], await rig.ReadAsync(rig.Sim.Id, PropertyIdentifier.LastRestartReason));
    }

    // ---- fault injection -------------------------------------------------------------------------

    [Fact]
    public async Task Every_error_reject_and_abort_is_reproducible()
    {
        await using var rig = await Rig.StartAsync(objects: "av:1");
        var classes = Enum.GetValues<ErrorClass>();
        var codes = Enum.GetValues<ErrorCode>();
        for (var i = 0; i < codes.Length; i++)
        {
            var rule = new FaultRule { Kind = FaultKind.Error, ErrorClass = classes[i % classes.Length], ErrorCode = codes[i] };
            Set(rig, rule);
            var e = await ErrorOf(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
            Assert.Equal((rule.ErrorClass, rule.ErrorCode), (e.Class, e.Code));
        }

        foreach (var reason in Enum.GetValues<RejectReason>())
        {
            Set(rig, new FaultRule { Kind = FaultKind.Reject, RejectReason = reason });
            Assert.Equal(reason, (await Assert.ThrowsAsync<BacnetServiceException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue))).RejectReason);
        }

        foreach (var reason in Enum.GetValues<AbortReason>())
        {
            Set(rig, new FaultRule { Kind = FaultKind.Abort, AbortReason = reason });
            var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
            Assert.Equal(reason, ex.AbortReason);
            Assert.True(((AbortPdu)ex.Response).FromServer);
        }

        Assert.Equal(codes.Length + Enum.GetValues<RejectReason>().Length + Enum.GetValues<AbortReason>().Length, rig.Sim.FaultsInjected);
    }

    private static void Set(Rig rig, params FaultRule[] rules)
    {
        lock (rig.Sim.Faults)
        {
            rig.Sim.Faults.Clear();
            rig.Sim.Faults.AddRange(rules);
        }
    }

    [Fact]
    public async Task Rules_match_by_service_object_property_and_count()
    {
        await using var rig = await Rig.StartAsync(objects: "av:2");
        Set(rig, FaultRule.Parse("service=read-property object=av:2 property=present-value error=property:unknown-property every=2"));

        // Other objects and properties are untouched; every second matching read fails.
        for (var i = 0; i < 4; i++)
        {
            Assert.Single(await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
            Assert.Single(await rig.ReadAsync(Av2, PropertyIdentifier.ObjectName));
        }

        Assert.Single(await rig.ReadAsync(Av2, PropertyIdentifier.PresentValue));
        Assert.Equal(ErrorCode.UnknownProperty, (await ErrorOf(() => rig.ReadAsync(Av2, PropertyIdentifier.PresentValue))).Code);
        Assert.Single(await rig.ReadAsync(Av2, PropertyIdentifier.PresentValue));

        // A write that is turned into an error is not carried out.
        Set(rig, FaultRule.Parse("service=write-property error=device:device-busy limit=1"));
        Assert.Equal(ErrorCode.DeviceBusy, (await ErrorOf(() => rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(77), 16))).Code);
        Assert.NotEqual([BacnetValue.Real(77)], await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(77), 16);
        Assert.Equal([BacnetValue.Real(77)], await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task Timing_faults_drop_delay_duplicate_and_wrong_invoke_id()
    {
        await using var rig = await Rig.StartAsync(objects: "av:1", client: new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(400), Retries = 2 });

        Set(rig, FaultRule.Parse("drop"));
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        Assert.Equal(3, rig.Sim.FaultsInjected);

        Set(rig, FaultRule.Parse("wrong-invoke-id"));
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));

        // Past the APDU timeout: the client retries, and the late reply still completes the request.
        Set(rig, FaultRule.Parse("delay=600 limit=1"));
        Assert.Single(await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));

        // A reply sent twice is harmless: the second copy matches no transaction.
        Set(rig, FaultRule.Parse("duplicate"));
        for (var i = 0; i < 3; i++)
        {
            Assert.Single(await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        }
    }

    [Fact]
    public async Task Segmentation_faults()
    {
        var options = new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 3, MaxApduAccepted = 206, WindowSize = 4 };
        await using var rig = await Rig.StartAsync(objects: "av:120", client: options);
        var dev = rig.Sim.Id;

        // A lost segment is NAKed (or times out) and sent again; segments out of order are put back in order.
        Set(rig, FaultRule.Parse("drop-segment=2 limit=1"));
        Assert.Equal(121, (await rig.ReadAsync(dev, PropertyIdentifier.ObjectList)).Count);
        Set(rig, FaultRule.Parse("swap-segments limit=1"));
        Assert.Equal(121, (await rig.ReadAsync(dev, PropertyIdentifier.ObjectList)).Count);

        // Oversize: one ComplexACK far beyond the 206 octets the client accepts.
        var biggest = 0;
        rig.Client.Network.ApduReceived += e =>
        {
            if (e.Apdu is ComplexAckPdu { Segmented: false } c)
            {
                biggest = Math.Max(biggest, c.ServiceData.Length);
            }
        };
        Set(rig, FaultRule.Parse("oversize limit=1"));
        await rig.ReadAsync(dev, PropertyIdentifier.ObjectList);
        await WaitFor(() => Volatile.Read(ref biggest) > 0);
        Assert.True(biggest > 206, $"largest unsegmented reply {biggest}");

        // Window size 0 is invalid: the client must not hang on it.
        Set(rig, FaultRule.Parse("window=0 limit=1"));
        var task = rig.ReadAsync(dev, PropertyIdentifier.ObjectList);
        // Finishing at all (answer or error) is the point; WaitAsync throws TimeoutException if it hangs.
        await ((Task)task).WaitAsync(TimeSpan.FromSeconds(10)).ContinueWith(_ => { }, TaskScheduler.Default);
        Assert.True(task.IsCompleted);
    }

    [Fact]
    public async Task Device_faults_in_i_am_and_off_line()
    {
        await using var rig = await Rig.StartAsync(objects: "av:1");
        rig.Sim.DeviceFaults = new DeviceFaults { IAmMaxApdu = 50, IAmSegmentation = Segmentation.NoSegmentation };
        var found = await rig.Client.ResolveAsync(4001, TimeSpan.FromSeconds(2));
        Assert.Equal(50u, found.IAm.MaxApduLengthAccepted);
        Assert.Equal(Segmentation.NoSegmentation, found.IAm.Segmentation);

        rig.Sim.DeviceFaults = new DeviceFaults { Offline = true };
        Assert.Empty(await rig.Client.WhoIsAsync(4001, 4001, TimeSpan.FromMilliseconds(400)));
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task Duplicate_device_instance_shows_twice()
    {
        var clientUdp = LoopbackDevice.FreePort();
        var sims = new List<SimulatedDevice>();
        var ports = new List<int>();
        for (var i = 0; i < 2; i++)
        {
            var udp = LoopbackDevice.FreePort();
            ports.Add(udp);
            var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = udp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
            sims.Add(new SimulatedDevice(new NetworkLayer(bip), new SimDeviceOptions { Instance = 4500, AnnounceOnStart = false }));
        }

        // The client's broadcast reaches both simulators through a small fan-out.
        var fanout = new FanOutPort(await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false }), ports);
        await using var client = new BacnetClient(new NetworkLayer(fanout));
        var found = await client.WhoIsAsync(4500, 4500, TimeSpan.FromMilliseconds(500));
        Assert.Equal(2, found.Count);
        Assert.All(found, d => Assert.Equal(4500u, d.Instance));
        foreach (var s in sims)
        {
            await s.DisposeAsync();
        }
    }

    [Fact]
    public async Task Ip_faults_bad_length_bad_origin_and_naks()
    {
        await using var rig = await Rig.StartAsync(objects: "av:1", ipFaults: new BipFaults { BadLengthEvery = 1 });
        var bvlcPort = (BipPort)rig.Client.Network.Port;
        var malformed = 0;
        bvlcPort.Malformed += (_, _, _) => Interlocked.Increment(ref malformed);
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        Assert.True(malformed >= 2);

        var faulty = (FaultyBipPort)rig.Sim.Network.Port;
        faulty.Faults = new BipFaults { ForwardedBadOriginEvery = 1 };
        await Assert.ThrowsAsync<TimeoutException>(() => rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));

        faulty.Faults = new BipFaults { NakBbmdRequests = true };
        Assert.Single(await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue));
        Assert.Equal(BvlcResultCode.RegisterForeignDeviceNak, await bvlcPort.RegisterForeignDeviceAsync(rig.SimPort.LocalAddress.ToEndPoint(), 60));
    }

    [Fact]
    public void Fault_rules_parse_and_print()
    {
        var r = FaultRule.Parse("service=read-property object=ai:3 property=pv error=property:unknown-property every=3 chance=50% limit=2");
        Assert.Equal(ConfirmedService.ReadProperty, r.Service);
        Assert.Equal(new ObjectIdentifier(ObjectType.AnalogInput, 3), r.Object);
        Assert.Equal(PropertyIdentifier.PresentValue, r.Property);
        Assert.Equal((FaultKind.Error, ErrorClass.Property, ErrorCode.UnknownProperty, 3, 0.5, 2), (r.Kind, r.ErrorClass, r.ErrorCode, r.Every, r.Chance, r.Limit));
        Assert.Equal("service=read-property object=analog-input:3 property=present-value every=3 chance=0.5 limit=2 error=property:unknown-property", r.ToString());
        Assert.Equal(AbortReason.SegmentationNotSupported, FaultRule.Parse("abort=segmentation-not-supported").AbortReason);
        Assert.Equal(RejectReason.UnrecognizedService, FaultRule.Parse("reject=9").RejectReason);
        Assert.Throws<FormatException>(() => FaultRule.Parse("service=read-property"));
        Assert.Throws<FormatException>(() => FaultRule.Parse("explode"));
    }

    [Fact]
    public void Profiles_round_trip_through_json()
    {
        var path = Path.Combine(Path.GetTempPath(), $"sim-{Guid.NewGuid():N}.json");
        try
        {
            var p = SimProfile.FromCounts("ai:2,msv:1,tl:1", new SimDeviceOptions { Instance = 77, Name = "Plant room" }) with { Faults = ["service=read-property drop every=5"], MstpFaults = "postpone" };
            p.Save(path);
            var back = SimProfile.Load(path);
            Assert.Equal(77u, back.Device.Instance);
            Assert.Equal(4, back.Objects.Count);
            var (objects, rules) = back.Build();
            Assert.Equal("sine:20:24:120", objects[1].Function!.ToString());
            Assert.Equal(FaultKind.Drop, Assert.Single(rules).Kind);
            Assert.Equal(new ObjectIdentifier(ObjectType.AnalogInput, 1), objects[3].Trend!.Source);
            Assert.Contains("\"segmentation\": \"segmented-both\"", File.ReadAllText(path), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(path);
        }
    }

    internal static async Task WaitFor(Func<bool> condition, TimeSpan? timeout = null)
    {
        var until = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(3));
        while (!condition())
        {
            if (DateTime.UtcNow > until)
            {
                throw new TimeoutException("Condition not met in time.");
            }

            await Task.Delay(20);
        }
    }

    [Fact]
    public async Task A_refused_broadcast_is_logged_and_the_device_keeps_running()
    {
        // The OS refusing the start-up I-Am (no route for the broadcast) used to stop the simulator before it served anything.
        var simUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
        var log = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var profile = SimProfile.FromCounts("ai:1", new SimDeviceOptions { Instance = 4002, AnnounceOnStart = true, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, _) = profile.Build();
        await using var sim = new SimulatedDevice(new NetworkLayer(new NoBroadcastPort(bip)), profile.Device, objs);
        sim.Log += log.Enqueue;
        await sim.StartAsync();
        Assert.True(log.Any(l => l.StartsWith("Could not send iam ", StringComparison.OrdinalIgnoreCase)), string.Join(" | ", log));

        var cbip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, simUdp) });
        await using var client = new BacnetClient(new NetworkLayer(cbip), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });
        var device = new ObjectIdentifier(ObjectType.Device, 4002);

        // A Who-Is makes it answer with another refused broadcast; it is logged again and requests are still served.
        await client.WhoIsAsync(4002, 4002, TimeSpan.FromMilliseconds(300));
        await WaitFor(() => log.Count(l => l.StartsWith("Could not send iam ", StringComparison.OrdinalIgnoreCase)) >= 2);
        var name = await client.ReadPropertyAsync(BacnetAddress.Ip(bip.LocalAddress), device, PropertyIdentifier.ObjectName);
        Assert.IsType<BacnetValue.CharacterStringValue>(Assert.Single(name));
    }

    /// <summary>Refuses every broadcast the way Windows does when it has no route for one.</summary>
    private sealed class NoBroadcastPort(BipPort inner) : IDatalinkPort
    {
        public string Name => inner.Name;

        public byte[] LocalMac => inner.LocalMac;

        public int MaxNpduLength => inner.MaxNpduLength;

        public event Action<DatalinkFrame>? FrameReceived
        {
            add => inner.FrameReceived += value;
            remove => inner.FrameReceived -= value;
        }

        public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default) =>
            destinationMac is null ? throw new System.Net.Sockets.SocketException((int)System.Net.Sockets.SocketError.NetworkUnreachable) : inner.SendAsync(destinationMac, npdu, cancellationToken);

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    /// <summary>Sends broadcasts to several loopback ports (each simulator listens on its own).</summary>
    private sealed class FanOutPort(BipPort inner, IReadOnlyList<int> ports) : IDatalinkPort
    {
        public string Name => inner.Name;

        public byte[] LocalMac => inner.LocalMac;

        public int MaxNpduLength => inner.MaxNpduLength;

        public event Action<DatalinkFrame>? FrameReceived
        {
            add => inner.FrameReceived += value;
            remove => inner.FrameReceived -= value;
        }

        public async ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
        {
            if (destinationMac is not null)
            {
                await inner.SendAsync(destinationMac, npdu, cancellationToken);
                return;
            }

            foreach (var p in ports)
            {
                await inner.SendBvlcAsync(new IPEndPoint(IPAddress.Loopback, p), BvlcMessage.Broadcast(npdu), cancellationToken);
            }
        }

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }
}
