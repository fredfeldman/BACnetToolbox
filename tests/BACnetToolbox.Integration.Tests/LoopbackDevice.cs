using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// A small BACnet device on 127.0.0.1 for tests: a Device object and <c>objectCount</c> Analog Values.
/// It answers Who-Is, ReadProperty, ReadPropertyMultiple and WriteProperty through
/// <see cref="ServerTransactions"/>, so segmentation runs through the real engine code.
/// </summary>
internal sealed class LoopbackDevice : IAsyncDisposable
{
    private readonly ConcurrentDictionary<(ObjectIdentifier, PropertyIdentifier), IReadOnlyList<BacnetValue>> _values = new();
    private readonly NetworkLayer _network;
    private readonly ServerTransactions _server;

    private LoopbackDevice(NetworkLayer network, uint instance, int objectCount, ServerOptions options)
    {
        _network = network;
        Id = new ObjectIdentifier(ObjectType.Device, instance);
        Options = options;
        var objects = new List<BacnetValue> { new BacnetValue.ObjectIdValue(Id) };
        for (uint i = 1; i <= objectCount; i++)
        {
            var av = new ObjectIdentifier(ObjectType.AnalogValue, i);
            objects.Add(new BacnetValue.ObjectIdValue(av));
            _values[(av, PropertyIdentifier.PresentValue)] = [BacnetValue.Real(i)];
            _values[(av, PropertyIdentifier.ObjectName)] = [BacnetValue.String($"AV-{i}")];
        }

        // A schedule (weekdays 07:00 on, 18:00 off) and a trend log of TrendRecords one-minute samples.
        Schedule1 = new ObjectIdentifier(ObjectType.Schedule, 1);
        TrendLog1 = new ObjectIdentifier(ObjectType.TrendLog, 1);
        objects.Add(new BacnetValue.ObjectIdValue(Schedule1));
        objects.Add(new BacnetValue.ObjectIdValue(TrendLog1));
        var workday = new DailySchedule([new TimeValue(new BacnetTime(7, 0, 0, 0), BacnetValue.Real(21)), new TimeValue(new BacnetTime(18, 0, 0, 0), BacnetValue.Null)]);
        var week = Enumerable.Range(0, 7).Select(d => d < 5 ? workday : new DailySchedule([])).Cast<object>().ToList();
        _values[(Schedule1, PropertyIdentifier.ObjectName)] = [BacnetValue.String("Occupancy")];
        _values[(Schedule1, PropertyIdentifier.WeeklySchedule)] = PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.WeeklySchedule), week));
        _values[(Schedule1, PropertyIdentifier.ExceptionSchedule)] = PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.ExceptionSchedule),
            [new SpecialEvent(CalendarEntry.OfDate(new BacnetDate(126, 12, 25, BacnetDate.Unspecified)), null, [new TimeValue(new BacnetTime(0, 0, 0, 0), BacnetValue.Null)], 10)]));
        _values[(Schedule1, PropertyIdentifier.ScheduleDefault)] = [BacnetValue.Null];
        _values[(Schedule1, PropertyIdentifier.PresentValue)] = [BacnetValue.Real(21)];
        _values[(TrendLog1, PropertyIdentifier.ObjectName)] = [BacnetValue.String("AV-1 trend")];
        for (var i = 0; i < TrendRecords; i++)
        {
            var t = new DateTime(2026, 12, 1, 0, 0, 0).AddMinutes(i);
            _log.Add(new LogRecord(new BacnetDateTime(BacnetDate.FromDate(DateOnly.FromDateTime(t)), BacnetTime.FromTime(TimeOnly.FromDateTime(t))), LogDatumKind.Real, BacnetValue.Real(20 + (i % 10)), null, null, new BacnetBitString([false, false, false, false])));
        }

        _values[(TrendLog1, PropertyIdentifier.RecordCount)] = [BacnetValue.Unsigned(TrendRecords)];
        _values[(Id, PropertyIdentifier.ObjectList)] = objects;
        _values[(Id, PropertyIdentifier.ObjectName)] = [BacnetValue.String("Loopback device")];
        _values[(Id, PropertyIdentifier.VendorIdentifier)] = [BacnetValue.Unsigned(999)];
        _server = new ServerTransactions(network, options, HandleAsync);
        network.ApduReceived += OnApdu;
        network.NetworkMessageReceived += OnNetworkMessage;
    }

    public const int TrendRecords = 500;

    private readonly List<LogRecord> _log = [];
    private readonly ConcurrentDictionary<(uint ProcessId, ObjectIdentifier Object), BacnetAddress> _covSubscribers = new();

    public ObjectIdentifier Id { get; }

    public ObjectIdentifier Schedule1 { get; }

    public ObjectIdentifier TrendLog1 { get; }

    public IReadOnlyList<LogRecord> Log => _log;

    /// <summary>When true, ReadPropertyMultiple is rejected (unrecognized service), as on small devices.</summary>
    public bool RejectRpm { get; set; }

    /// <summary>Networks the device claims to route to when asked Who-Is-Router-To-Network (empty: not a router).</summary>
    public ushort[] RoutedNetworks { get; set; } = [];

    public int CovSubscribeRequests;

    /// <summary>When true, a ReadRange asking past the last record fails (as YABE's DemoServer does) instead of returning fewer.</summary>
    public bool FailReadRangePastEnd { get; set; }

    public int CovSubscriberCount => _covSubscribers.Count;

    public ServerOptions Options { get; }

    public BipPort Port => _network.Port as BipPort ?? ((LossyPort)_network.Port).Inner;

    public BacnetAddress Address => BacnetAddress.Ip(Port.LocalAddress);

    /// <summary>When true, confirmed requests get no answer.</summary>
    public bool Silent { get; set; }

    public int ConfirmedRequests;

    /// <summary>Number of confirmed requests still to leave unanswered before answering again.</summary>
    public int IgnoreNext;

    public static async Task<LoopbackDevice> StartAsync(int port, IPEndPoint broadcastTo, uint instance = 1001, int objectCount = 50, ServerOptions? options = null, int dropEvery = 0, bool duplicateSegmentAcks = false)
    {
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = port, ReuseAddress = false, BroadcastEndPoint = broadcastTo });
        IDatalinkPort link = dropEvery > 0 || duplicateSegmentAcks ? new LossyPort(bip, dropEvery, duplicateSegmentAcks) : bip;
        return new LoopbackDevice(new NetworkLayer(link), instance, objectCount, options ?? new ServerOptions());
    }

    /// <summary>The same device on any datalink (MS/TP, a router port, …).</summary>
    public static LoopbackDevice On(IDatalinkPort link, uint instance = 1001, int objectCount = 50, ServerOptions? options = null) =>
        new(new NetworkLayer(link), instance, objectCount, options ?? new ServerOptions());

    public static int FreePort()
    {
        using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        s.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)s.LocalEndPoint!).Port;
    }

    /// <summary>A TCP port free on loopback (a free UDP port says nothing about TCP).</summary>
    public static int FreeTcpPort()
    {
        var l = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    public IReadOnlyList<BacnetValue>? Get(ObjectIdentifier obj, PropertyIdentifier prop) => _values.GetValueOrDefault((obj, prop));

    private void OnApdu(ApduReceived e)
    {
        if (e.Apdu is UnconfirmedRequestPdu { Service: UnconfirmedService.WhoIs } u && ServiceCodec.Decode<WhoIs>(u.ServiceData).Value is { } whoIs
            && (whoIs.LowLimit is null || (Id.Instance >= whoIs.LowLimit && Id.Instance <= whoIs.HighLimit)))
        {
            var iam = new IAm(Id, (uint)Options.MaxApduAccepted, Options.Segmentation, 999);
            var pdu = new UnconfirmedRequestPdu(UnconfirmedService.IAm) { ServiceData = ServiceCodec.Encode(iam) };
            _ = _network.SendApduAsync(BacnetAddress.GlobalBroadcast, pdu, false).AsTask();
        }
    }

    private void OnNetworkMessage(BacnetAddress source, Npdu npdu)
    {
        if (npdu.MessageType == NetworkMessageType.WhoIsRouterToNetwork && RoutedNetworks.Length > 0)
        {
            var payload = RoutedNetworks.SelectMany(n => new[] { (byte)(n >> 8), (byte)n }).ToArray();
            _ = _network.SendNetworkMessageAsync(BacnetAddress.LocalBroadcast, NetworkMessageType.IAmRouterToNetwork, payload).AsTask();
        }
    }

    /// <summary>Send a confirmed request to the client by hand and wait for its answer (for COV notification tests).</summary>
    public async Task<Apdu> SendRequestAsync(BacnetAddress to, ConfirmedService service, byte[] serviceData, byte invokeId, TimeSpan timeout)
    {
        var tcs = new TaskCompletionSource<Apdu>(TaskCreationOptions.RunContinuationsAsynchronously);
        void Watch(ApduReceived e)
        {
            if (e.Apdu is SimpleAckPdu s && s.InvokeId == invokeId || e.Apdu is ErrorPdu er && er.InvokeId == invokeId || e.Apdu is RejectPdu r && r.InvokeId == invokeId)
            {
                tcs.TrySetResult(e.Apdu);
            }
        }

        _network.ApduReceived += Watch;
        try
        {
            await _network.SendApduAsync(to, ConfirmedRequestPdu.Create(invokeId, service, serviceData, 1476, false, 0), true);
            return await tcs.Task.WaitAsync(timeout);
        }
        finally
        {
            _network.ApduReceived -= Watch;
        }
    }

    private void Notify(ObjectIdentifier obj)
    {
        foreach (var ((pid, o), subscriber) in _covSubscribers)
        {
            if (o != obj)
            {
                continue;
            }

            var values = new List<PropertyValue>
            {
                new(PropertyIdentifier.PresentValue, null, _values.GetValueOrDefault((obj, PropertyIdentifier.PresentValue)) ?? [BacnetValue.Null]),
                new(PropertyIdentifier.StatusFlags, null, [new BacnetValue.BitStringValue(new BacnetBitString([false, false, false, false]))]),
            };
            var pdu = new UnconfirmedRequestPdu(UnconfirmedService.UnconfirmedCovNotification) { ServiceData = ServiceCodec.Encode(new CovNotification(pid, Id, obj, 300, values)) };
            _ = _network.SendApduAsync(subscriber, pdu, false).AsTask();
        }
    }

    private ServerReply SubscribeCov(BacnetAddress source, SubscribeCovRequest req)
    {
        Interlocked.Increment(ref CovSubscribeRequests);
        if (!_values.ContainsKey((req.MonitoredObject, PropertyIdentifier.ObjectName)))
        {
            return new ServerReply.ErrorReply(ServiceCodec.Encode(new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject)));
        }

        if (req.IssueConfirmedNotifications is null && req.Lifetime is null)
        {
            _covSubscribers.TryRemove((req.SubscriberProcessId, req.MonitoredObject), out _);
            return new ServerReply.Simple();
        }

        var isNew = _covSubscribers.TryAdd((req.SubscriberProcessId, req.MonitoredObject), source);

        // The first notification follows the SimpleACK [135 §13.14.1.1].
        if (isNew)
        {
            _ = Task.Delay(20).ContinueWith(_ => Notify(req.MonitoredObject), TaskScheduler.Default);
        }

        return new ServerReply.Simple();
    }

    private ServerReply ReadRange(ReadRangeRequest req)
    {
        if (req.ObjectId != TrendLog1 || req.Property != PropertyIdentifier.LogBuffer || req.Range is not { Kind: ReadRangeRequest.RangeKind.ByPosition } range || range.Count <= 0)
        {
            return new ServerReply.ErrorReply(ServiceCodec.Encode(new BacnetError(ErrorClass.Services, ErrorCode.ServiceRequestDenied)));
        }

        var start = (int)range.Reference - 1;
        if (FailReadRangePastEnd && start + range.Count > _log.Count)
        {
            return new ServerReply.ErrorReply(ServiceCodec.Encode(new BacnetError(ErrorClass.Device, ErrorCode.Other)));
        }

        var slice = _log.Skip(start).Take(range.Count).ToList();
        var items = PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.LogBuffer, ObjectType.TrendLog), [.. slice.Cast<object>()]));
        var flags = new BacnetBitString([start == 0, start + slice.Count >= _log.Count, start + slice.Count < _log.Count]);
        return new ServerReply.Complex(ServiceCodec.Encode(new ReadRangeAck(req.ObjectId, req.Property, null, flags, (uint)slice.Count, items, (uint)(start + 1))));
    }

    private Task<ServerReply> HandleAsync(ConfirmedRequest request, CancellationToken ct)
    {
        Interlocked.Increment(ref ConfirmedRequests);
        if (Silent || Interlocked.Decrement(ref IgnoreNext) >= 0)
        {
            return Task.FromResult<ServerReply>(new ServerReply.None());
        }

        ServerReply reply = request.Service switch
        {
            ConfirmedService.ReadProperty => Read(ServiceCodec.Decode<ReadPropertyRequest>(request.ServiceData).ValueOrThrow()),
            ConfirmedService.ReadPropertyMultiple when RejectRpm => new ServerReply.Reject(RejectReason.UnrecognizedService),
            ConfirmedService.SubscribeCov => SubscribeCov(request.Source, ServiceCodec.Decode<SubscribeCovRequest>(request.ServiceData).ValueOrThrow()),
            ConfirmedService.ReadRange => ReadRange(ServiceCodec.Decode<ReadRangeRequest>(request.ServiceData).ValueOrThrow()),
            ConfirmedService.ReadPropertyMultiple => ReadMultiple(ServiceCodec.Decode<ReadPropertyMultipleRequest>(request.ServiceData).ValueOrThrow()),
            ConfirmedService.WriteProperty => Write(ServiceCodec.Decode<WritePropertyRequest>(request.ServiceData).ValueOrThrow()),
            _ => new ServerReply.Reject(RejectReason.UnrecognizedService),
        };
        return Task.FromResult(reply);
    }

    private (IReadOnlyList<BacnetValue>? Value, BacnetError? Error) Lookup(ObjectIdentifier obj, PropertyIdentifier prop, uint? index)
    {
        if (!_values.ContainsKey((obj, PropertyIdentifier.ObjectName)))
        {
            return (null, new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject));
        }

        if (prop == PropertyIdentifier.ObjectIdentifier)
        {
            return index is null ? ([new BacnetValue.ObjectIdValue(obj)], null) : (null, new BacnetError(ErrorClass.Property, ErrorCode.PropertyIsNotAnArray));
        }

        if (!_values.TryGetValue((obj, prop), out var value))
        {
            return (null, new BacnetError(ErrorClass.Property, ErrorCode.UnknownProperty));
        }

        return index switch
        {
            null => (value, null),
            0 => ([BacnetValue.Unsigned((ulong)value.Count)], null),
            _ when index <= value.Count => ([value[(int)index - 1]], null),
            _ => (null, new BacnetError(ErrorClass.Property, ErrorCode.InvalidArrayIndex)),
        };
    }

    private ServerReply Read(ReadPropertyRequest req)
    {
        var (value, error) = Lookup(req.ObjectId, req.Property, req.ArrayIndex);
        return error is not null
            ? new ServerReply.ErrorReply(ServiceCodec.Encode(error))
            : new ServerReply.Complex(ServiceCodec.Encode(new ReadPropertyAck(req.ObjectId, req.Property, req.ArrayIndex, value!)));
    }

    private ServerReply ReadMultiple(ReadPropertyMultipleRequest req)
    {
        var results = req.Specifications.Select(spec => new ReadAccessResult(spec.ObjectId, Expand(spec).Select(p =>
        {
            var (value, error) = Lookup(spec.ObjectId, p.Property, p.ArrayIndex);
            return new ReadResult(p.Property, p.ArrayIndex, value, error);
        }).ToList())).ToList();
        return new ServerReply.Complex(ServiceCodec.Encode(new ReadPropertyMultipleAck(results)));
    }

    /// <summary>ALL expands to every property the object has [135 §15.7.3.1.2].</summary>
    private IEnumerable<PropertyReference> Expand(ReadAccessSpecification spec) =>
        spec.Properties.SelectMany(p => p.Property == PropertyIdentifier.All
            ? _values.Keys.Where(k => k.Item1 == spec.ObjectId).Select(k => new PropertyReference(k.Item2)).Prepend(new PropertyReference(PropertyIdentifier.ObjectIdentifier))
            : [p]);

    private ServerReply Write(WritePropertyRequest req)
    {
        if (!_values.ContainsKey((req.ObjectId, PropertyIdentifier.ObjectName)))
        {
            return new ServerReply.ErrorReply(ServiceCodec.Encode(new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject)));
        }

        if (req.Property == PropertyIdentifier.ObjectList)
        {
            return new ServerReply.ErrorReply(ServiceCodec.Encode(new BacnetError(ErrorClass.Property, ErrorCode.WriteAccessDenied)));
        }

        _values[(req.ObjectId, req.Property)] = req.Value;
        if (req.Property == PropertyIdentifier.PresentValue)
        {
            Notify(req.ObjectId);
        }

        return new ServerReply.Simple();
    }

    public async ValueTask DisposeAsync()
    {
        _network.ApduReceived -= OnApdu;
        _network.NetworkMessageReceived -= OnNetworkMessage;
        _server.Dispose();
        await _network.DisposeAsync();
    }
}

/// <summary>Drops every Nth unicast frame and, optionally, sends each SegmentACK twice (as some stacks do).</summary>
internal sealed class LossyPort(BipPort inner, int dropEvery, bool duplicateSegmentAcks = false) : IDatalinkPort
{
    private int _sent;

    public BipPort Inner => inner;

    public int Dropped;

    /// <summary>Every frame handed to this port to send, dropped or not.</summary>
    public int Offered;

    public string Name => inner.Name + " (lossy)";

    public byte[] LocalMac => inner.LocalMac;

    public int MaxNpduLength => inner.MaxNpduLength;

    public event Action<DatalinkFrame>? FrameReceived
    {
        add => inner.FrameReceived += value;
        remove => inner.FrameReceived -= value;
    }

    public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Offered);
        if (dropEvery > 0 && destinationMac is not null && Interlocked.Increment(ref _sent) % dropEvery == 0)
        {
            Interlocked.Increment(ref Dropped);
            return ValueTask.CompletedTask;
        }

        // Local NPDU (control 0x00) carrying a SegmentACK (PDU type 4).
        if (duplicateSegmentAcks && npdu.Length > 2 && npdu.Span[1] == 0 && npdu.Span[2] >> 4 == 4)
        {
            return SendTwiceAsync(destinationMac, npdu, cancellationToken);
        }

        return inner.SendAsync(destinationMac, npdu, cancellationToken);
    }

    private async ValueTask SendTwiceAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken)
    {
        await inner.SendAsync(destinationMac, npdu, cancellationToken).ConfigureAwait(false);
        await inner.SendAsync(destinationMac, npdu, cancellationToken).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync() => inner.DisposeAsync();
}
