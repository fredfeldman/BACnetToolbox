using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading.Channels;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Application;

public sealed record ClientOptions
{
    /// <summary>APDU_Timeout: how long to wait for a reply or SegmentACK before retrying.</summary>
    public TimeSpan ApduTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>Number_Of_APDU_Retries.</summary>
    public int Retries { get; init; } = 3;

    /// <summary>Max APDU we accept; 0 = the most the datalink allows.</summary>
    public int MaxApduAccepted { get; init; }

    /// <summary>Max-segments code we put in requests: 7 = more than 64.</summary>
    public byte MaxSegmentsCode { get; init; } = 7;

    /// <summary>Window size we propose when sending, and the largest we accept when receiving.</summary>
    public byte WindowSize { get; init; } = 16;

    /// <summary>Max APDU to assume for a device whose I-Am we have not seen.</summary>
    public int DefaultPeerMaxApdu { get; init; } = 480;
}

/// <summary>What we know about a peer's limits, from its I-Am (or defaults).</summary>
public sealed record PeerInfo(int MaxApdu, Segmentation Segmentation)
{
    public bool CanReceiveSegments => Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedReceive;
}

/// <summary>A device that answered Who-Is.</summary>
public sealed record DiscoveredDevice(BacnetAddress Address, IAm IAm)
{
    public uint Instance => IAm.Device.Instance;
}

/// <summary>The body of a successful confirmed request: null for SimpleACK, the service data for ComplexACK.</summary>
public sealed record ConfirmedResponse(ConfirmedService Service, byte[]? ServiceData);

/// <summary>An unconfirmed request that arrived.</summary>
public sealed record UnconfirmedReceived(BacnetAddress Source, UnconfirmedRequestPdu Pdu, object? Decoded);

/// <summary>
/// BACnet client: the requesting side of the transaction state machine [135 §5.4] (invoke IDs,
/// timeouts and retries, segmentation in both directions) plus the common services.
/// </summary>
public sealed class BacnetClient : IAsyncDisposable
{
    private readonly ClientOptions _options;
    private readonly ConcurrentDictionary<byte, Transaction> _transactions = new();
    private readonly ConcurrentDictionary<BacnetAddress, PeerInfo> _peers = new();
    private readonly ConcurrentDictionary<uint, DiscoveredDevice> _devices = new();
    private readonly ConcurrentDictionary<ConfirmedService, int> _answered = new();
    private readonly object _invokeLock = new();
    private byte _nextInvokeId;

    public BacnetClient(NetworkLayer network, ClientOptions? options = null)
    {
        Network = network;
        _options = options ?? new ClientOptions();
        MaxApduAccepted = _options.MaxApduAccepted > 0 ? Math.Min(_options.MaxApduAccepted, network.MaxApduLength) : network.MaxApduLength;
        network.ApduReceived += OnApdu;
    }

    public NetworkLayer Network { get; }

    public ClientOptions Options => _options;

    public int MaxApduAccepted { get; }

    /// <summary>Every device heard from so far, by instance.</summary>
    public IReadOnlyDictionary<uint, DiscoveredDevice> Devices => _devices;

    public event Action<DiscoveredDevice>? IAmReceived;

    public event Action<UnconfirmedReceived>? UnconfirmedRequestReceived;

    /// <summary>
    /// A confirmed request addressed to us. Without a handler the client answers Reject
    /// (unrecognized-service); a handler takes over the reply.
    /// </summary>
    public event Action<ApduReceived>? ConfirmedRequestReceived;

    /// <summary>
    /// Claim the replies to a confirmed service while a handler answers it (an audit listener, say), so other handlers
    /// that reject what they do not know leave it alone. Dispose to give it back.
    /// </summary>
    public IDisposable Answer(ConfirmedService service)
    {
        _answered.AddOrUpdate(service, 1, (_, n) => n + 1);
        return new Claim(this, service);
    }

    /// <summary>Whether a handler has claimed the replies to <paramref name="service"/> (see <see cref="Answer"/>).</summary>
    public bool IsAnswered(ConfirmedService service) => _answered.TryGetValue(service, out var n) && n > 0;

    private sealed class Claim(BacnetClient client, ConfirmedService service) : IDisposable
    {
        private int _disposed;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                client._answered.AddOrUpdate(service, 0, (_, n) => Math.Max(0, n - 1));
            }
        }
    }

    /// <summary>Set the limits used for <paramref name="address"/> (normally learned from I-Am).</summary>
    public void SetPeer(BacnetAddress address, PeerInfo info) => _peers[address] = info;

    public PeerInfo GetPeer(BacnetAddress address) =>
        _peers.TryGetValue(address, out var p) ? p : new PeerInfo(_options.DefaultPeerMaxApdu, Segmentation.SegmentedBoth);

    // ---- unconfirmed ---------------------------------------------------------------------------

    public ValueTask SendUnconfirmedAsync<T>(BacnetAddress destination, UnconfirmedService service, T body, CancellationToken cancellationToken = default)
        where T : IBacnetService<T>
    {
        var pdu = new UnconfirmedRequestPdu(service) { ServiceData = ServiceCodec.Encode(body) };
        return Network.SendApduAsync(destination, pdu, false, cancellationToken: cancellationToken);
    }

    /// <summary>Send Who-Is and collect I-Am answers for <paramref name="listen"/>.</summary>
    public async Task<IReadOnlyList<DiscoveredDevice>> WhoIsAsync(uint? low, uint? high, TimeSpan listen, BacnetAddress? destination = null, CancellationToken cancellationToken = default)
    {
        var found = new ConcurrentDictionary<(uint, BacnetAddress), DiscoveredDevice>();
        void Collect(DiscoveredDevice d)
        {
            if ((low is null || d.Instance >= low) && (high is null || d.Instance <= high))
            {
                found.TryAdd((d.Instance, d.Address), d);
            }
        }

        IAmReceived += Collect;
        try
        {
            await SendUnconfirmedAsync(destination ?? BacnetAddress.GlobalBroadcast, UnconfirmedService.WhoIs, new WhoIs(low, high), cancellationToken).ConfigureAwait(false);
            await Task.Delay(listen, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            IAmReceived -= Collect;
        }

        return [.. found.Values.OrderBy(d => d.Instance)];
    }

    /// <summary>Find a device by instance: from the cache, else Who-Is for that instance (returns as soon as it answers).</summary>
    public async Task<DiscoveredDevice> ResolveAsync(uint instance, TimeSpan timeout, BacnetAddress? destination = null, CancellationToken cancellationToken = default)
    {
        if (_devices.TryGetValue(instance, out var known))
        {
            return known;
        }

        var tcs = new TaskCompletionSource<DiscoveredDevice>(TaskCreationOptions.RunContinuationsAsynchronously);
        void Match(DiscoveredDevice d)
        {
            if (d.Instance == instance)
            {
                tcs.TrySetResult(d);
            }
        }

        IAmReceived += Match;
        try
        {
            await SendUnconfirmedAsync(destination ?? BacnetAddress.GlobalBroadcast, UnconfirmedService.WhoIs, new WhoIs(instance, instance), cancellationToken).ConfigureAwait(false);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout);
            try
            {
                return await tcs.Task.WaitAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException($"Device {instance} did not answer Who-Is within {timeout.TotalSeconds:0.#} s.");
            }
        }
        finally
        {
            IAmReceived -= Match;
        }
    }

    // ---- confirmed services --------------------------------------------------------------------

    public async Task<IReadOnlyList<BacnetValue>> ReadPropertyAsync(BacnetAddress device, ObjectIdentifier objectId, PropertyIdentifier property, uint? arrayIndex = null, CancellationToken cancellationToken = default)
    {
        var ack = await RequestAsync<ReadPropertyRequest, ReadPropertyAck>(device, ConfirmedService.ReadProperty, new ReadPropertyRequest(objectId, property, arrayIndex), cancellationToken).ConfigureAwait(false);
        return ack.Value;
    }

    public Task<ReadPropertyMultipleAck> ReadPropertyMultipleAsync(BacnetAddress device, IReadOnlyList<ReadAccessSpecification> specifications, CancellationToken cancellationToken = default) =>
        RequestAsync<ReadPropertyMultipleRequest, ReadPropertyMultipleAck>(device, ConfirmedService.ReadPropertyMultiple, new ReadPropertyMultipleRequest(specifications), cancellationToken);

    public Task WritePropertyAsync(BacnetAddress device, ObjectIdentifier objectId, PropertyIdentifier property, IReadOnlyList<BacnetValue> value, byte? priority = null, uint? arrayIndex = null, CancellationToken cancellationToken = default) =>
        SendConfirmedAsync(device, ConfirmedService.WriteProperty, ServiceCodec.Encode(new WritePropertyRequest(objectId, property, arrayIndex, value, priority)), cancellationToken);

    public Task WritePropertyMultipleAsync(BacnetAddress device, IReadOnlyList<WriteAccessSpecification> specifications, CancellationToken cancellationToken = default) =>
        SendConfirmedAsync(device, ConfirmedService.WritePropertyMultiple, ServiceCodec.Encode(new WritePropertyMultipleRequest(specifications)), cancellationToken);

    /// <summary>
    /// Read a whole array (e.g. Object_List). If the device cannot send it in one reply (segmentation
    /// not supported, or too long), read index 0 for the size and then each element.
    /// </summary>
    public async Task<IReadOnlyList<BacnetValue>> ReadArrayAsync(BacnetAddress device, ObjectIdentifier objectId, PropertyIdentifier property, IProgress<(int Done, int Total)>? progress = null, CancellationToken cancellationToken = default)
    {
        try
        {
            return await ReadPropertyAsync(device, objectId, property, null, cancellationToken).ConfigureAwait(false);
        }
        catch (BacnetServiceException ex) when (ex.AbortReason is Protocol.AbortReason.SegmentationNotSupported or Protocol.AbortReason.BufferOverflow or Protocol.AbortReason.ApduTooLong
            || ex.RejectReason is Protocol.RejectReason.BufferOverflow)
        {
            var sizeValue = await ReadPropertyAsync(device, objectId, property, 0, cancellationToken).ConfigureAwait(false);
            if (sizeValue is not [BacnetValue.UnsignedValue { Value: var size }])
            {
                throw new InvalidOperationException($"{BacnetNames.Of(property)}[0] did not return an Unsigned size.");
            }

            var items = new List<BacnetValue>();
            for (uint i = 1; i <= size; i++)
            {
                items.AddRange(await ReadPropertyAsync(device, objectId, property, i, cancellationToken).ConfigureAwait(false));
                progress?.Report(((int)i, (int)size));
            }

            return items;
        }
    }

    /// <summary>Send a confirmed request whose ComplexACK body is <typeparamref name="TAck"/>.</summary>
    public async Task<TAck> RequestAsync<TRequest, TAck>(BacnetAddress device, ConfirmedService service, TRequest request, CancellationToken cancellationToken = default)
        where TRequest : IBacnetService<TRequest>
        where TAck : IBacnetService<TAck>
    {
        var response = await SendConfirmedAsync(device, service, ServiceCodec.Encode(request), cancellationToken).ConfigureAwait(false);
        if (response.ServiceData is null)
        {
            throw new InvalidOperationException($"{BacnetNames.Of(service)} got a SimpleACK where a ComplexACK was expected.");
        }

        var decoded = ServiceCodec.Decode<TAck>(response.ServiceData);
        return decoded.Success ? decoded.Value! : throw new InvalidOperationException($"Could not decode {BacnetNames.Of(service)}-ACK: {decoded.Error}");
    }

    /// <summary>
    /// Send a confirmed request and wait for its reply, segmenting the request if it is larger than the
    /// device accepts and reassembling a segmented reply. Error/Reject/Abort throw
    /// <see cref="BacnetServiceException"/>; no reply after all retries throws <see cref="TimeoutException"/>.
    /// </summary>
    public async Task<ConfirmedResponse> SendConfirmedAsync(BacnetAddress device, ConfirmedService service, ReadOnlyMemory<byte> serviceData, CancellationToken cancellationToken = default)
    {
        if (device.IsBroadcast)
        {
            throw new ArgumentException("Confirmed requests need a unicast address.", nameof(device));
        }

        var tx = Allocate(device);
        try
        {
            var peer = GetPeer(device);
            var maxApduCode = ApduLimits.CodeForMaxApdu(MaxApduAccepted);
            if (4 + serviceData.Length <= peer.MaxApdu)
            {
                var pdu = new ConfirmedRequestPdu(false, false, true, _options.MaxSegmentsCode, maxApduCode, tx.InvokeId, null, null, service) { ServiceData = serviceData };
                for (var attempt = 0; attempt <= _options.Retries; attempt++)
                {
                    await Network.SendApduAsync(device, pdu, true, cancellationToken: cancellationToken).ConfigureAwait(false);
                    var reply = await tx.ReceiveAsync(_options.ApduTimeout, cancellationToken).ConfigureAwait(false);
                    if (reply is not null)
                    {
                        return await CompleteAsync(tx, service, reply, cancellationToken).ConfigureAwait(false);
                    }
                }

                throw new TimeoutException($"{BacnetNames.Of(service)} to {device}: no reply after {_options.Retries + 1} tries of {_options.ApduTimeout.TotalSeconds:0.#} s.");
            }

            if (!peer.CanReceiveSegments)
            {
                throw new InvalidOperationException($"{BacnetNames.Of(service)} needs {4 + serviceData.Length} octets but {device} accepts {peer.MaxApdu} and does not accept segmented requests.");
            }

            // On a timeout awaiting the reply the whole request is sent again, like the unsegmented case [135 5.4.4.1].
            for (var attempt = 0; attempt <= _options.Retries; attempt++)
            {
                await SendSegmentedRequestAsync(tx, service, serviceData, peer, maxApduCode, cancellationToken).ConfigureAwait(false);

                // Duplicate SegmentACKs for the last window are ignored while awaiting the reply [135 5.4.4.3].
                var final = await ReceiveWithinAsync(tx, a => a is SegmentAckPdu { FromServer: true }, cancellationToken).ConfigureAwait(false);
                if (final is not null)
                {
                    return await CompleteAsync(tx, service, final, cancellationToken).ConfigureAwait(false);
                }
            }

            throw new TimeoutException($"{BacnetNames.Of(service)} to {device}: all segments acknowledged but no reply after {_options.Retries + 1} tries of {_options.ApduTimeout.TotalSeconds:0.#} s.");
        }
        finally
        {
            _transactions.TryRemove(tx.InvokeId, out _);
        }
    }

    private async Task SendSegmentedRequestAsync(Transaction tx, ConfirmedService service, ReadOnlyMemory<byte> data, PeerInfo peer, byte maxApduCode, CancellationToken cancellationToken)
    {
        const int SegmentedHeader = 6;
        var sender = new SegmentSender(data, peer.MaxApdu - SegmentedHeader, _options.WindowSize);
        if (sender.Count > 256)
        {
            throw new InvalidOperationException($"{BacnetNames.Of(service)} would need {sender.Count} segments; the most a transaction can carry is 256.");
        }

        var tries = 0;
        while (!sender.AllAcknowledged)
        {
            foreach (var i in sender.CurrentWindow())
            {
                var pdu = new ConfirmedRequestPdu(true, !sender.IsLast(i), true, _options.MaxSegmentsCode, maxApduCode, tx.InvokeId, (byte)i, sender.ProposedWindowSize, service) { ServiceData = sender.Segment(i) };
                await Network.SendApduAsync(tx.Peer, pdu, true, cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            // A SegmentACK that does not fit the window just sent (a duplicate) is discarded, and the
            // wait goes on for the rest of the timeout instead of resending the window [135 5.4.4.3].
            var reply = await ReceiveWithinAsync(
                tx,
                a => a is SegmentAckPdu { FromServer: true } ack && !sender.OnAck(ack.SequenceNumber, ack.NegativeAck, ack.ActualWindowSize),
                cancellationToken).ConfigureAwait(false);
            switch (reply)
            {
                case null when ++tries > _options.Retries:
                    await AbortAsync(tx, Protocol.AbortReason.TsmTimeout, cancellationToken).ConfigureAwait(false);
                    throw new TimeoutException($"{BacnetNames.Of(service)} to {tx.Peer}: no SegmentACK after {tries} tries.");
                case null:
                    continue;
                case SegmentAckPdu { FromServer: true }:
                    tries = 0;
                    break;
                default:
                    // The device answered early (Error, Reject, Abort, or a reply).
                    tx.PushBack(reply);
                    return;
            }
        }
    }

    private async Task<ConfirmedResponse> CompleteAsync(Transaction tx, ConfirmedService service, Apdu reply, CancellationToken cancellationToken)
    {
        switch (reply)
        {
            case SimpleAckPdu:
                return new ConfirmedResponse(service, null);
            case ComplexAckPdu { Segmented: false } c:
                return new ConfirmedResponse(service, c.ServiceData.ToArray());
            case ComplexAckPdu first:
                return new ConfirmedResponse(service, await ReceiveSegmentsAsync(tx, first, cancellationToken).ConfigureAwait(false));
            case ErrorPdu or RejectPdu or AbortPdu:
                var decoded = ServiceRegistry.Decode(reply);
                throw new BacnetServiceException(reply, decoded.Success ? decoded.Value : null);
            default:
                throw new InvalidOperationException($"Unexpected {reply.Type} in reply to {BacnetNames.Of(service)}.");
        }
    }

    private async Task<byte[]> ReceiveSegmentsAsync(Transaction tx, ComplexAckPdu first, CancellationToken cancellationToken)
    {
        if (first.SequenceNumber != 0)
        {
            await AbortAsync(tx, Protocol.AbortReason.InvalidApduInThisState, cancellationToken).ConfigureAwait(false);
            throw new InvalidOperationException($"Segmented reply started at sequence {first.SequenceNumber}, not 0.");
        }

        var receiver = new SegmentReceiver(first.ProposedWindowSize ?? 1, _options.WindowSize);
        var pending = (Apdu?)first;
        var timeouts = 0;
        while (true)
        {
            if (pending is ComplexAckPdu { Segmented: true } seg)
            {
                var before = receiver.SegmentCount;
                if (receiver.Accept(seg.SequenceNumber ?? 0, seg.MoreFollows, seg.ServiceData.Span) is { } ack)
                {
                    var pdu = new SegmentAckPdu(ack.Negative, false, tx.InvokeId, ack.SequenceNumber, ack.WindowSize);
                    await Network.SendApduAsync(tx.Peer, pdu, false, cancellationToken: cancellationToken).ConfigureAwait(false);
                }

                if (receiver.Complete)
                {
                    return receiver.ToArray();
                }

                // Count only timeouts in a row: a long reply that keeps making progress is not aborted.
                if (receiver.SegmentCount > before)
                {
                    timeouts = 0;
                }
            }
            else if (pending is AbortPdu or ErrorPdu or RejectPdu)
            {
                throw new BacnetServiceException(pending, null);
            }

            pending = await tx.ReceiveAsync(_options.ApduTimeout, cancellationToken).ConfigureAwait(false);
            if (pending is null && ++timeouts > _options.Retries)
            {
                await AbortAsync(tx, Protocol.AbortReason.TsmTimeout, cancellationToken).ConfigureAwait(false);
                throw new TimeoutException($"Segmented reply from {tx.Peer} stopped after {receiver.SegmentCount} segments.");
            }
        }
    }

    /// <summary>
    /// Wait up to one APDU timeout for a PDU of this transaction, skipping those <paramref name="skip"/>
    /// says to ignore without restarting the timeout. Null on timeout.
    /// </summary>
    private async Task<Apdu?> ReceiveWithinAsync(Transaction tx, Func<Apdu, bool> skip, CancellationToken cancellationToken)
    {
        var start = Stopwatch.GetTimestamp();
        while (true)
        {
            var remaining = _options.ApduTimeout - Stopwatch.GetElapsedTime(start);
            if (remaining <= TimeSpan.Zero)
            {
                return null;
            }

            var reply = await tx.ReceiveAsync(remaining, cancellationToken).ConfigureAwait(false);
            if (reply is null || !skip(reply))
            {
                return reply;
            }
        }
    }

    private ValueTask AbortAsync(Transaction tx, Protocol.AbortReason reason, CancellationToken cancellationToken) =>
        Network.SendApduAsync(tx.Peer, new AbortPdu(false, tx.InvokeId, reason), false, cancellationToken: cancellationToken);

    private Transaction Allocate(BacnetAddress peer)
    {
        lock (_invokeLock)
        {
            for (var n = 0; n < 256; n++)
            {
                var id = _nextInvokeId++;
                var tx = new Transaction(id, peer);
                if (_transactions.TryAdd(id, tx))
                {
                    return tx;
                }
            }
        }

        throw new InvalidOperationException("All 256 invoke IDs are in use.");
    }

    // ---- receive -------------------------------------------------------------------------------

    /// <summary>Replies (ACKs and segments) longer than <see cref="MaxApduAccepted"/>: the peer ignored our limit.</summary>
    public long OversizeReplies => Interlocked.Read(ref _oversizeReplies);

    /// <summary>The longest reply APDU received, in octets.</summary>
    public int LargestReply { get; private set; }

    private long _oversizeReplies;

    private void OnApdu(ApduReceived e)
    {
        if (e.Apdu is ComplexAckPdu or SimpleAckPdu or ErrorPdu)
        {
            var length = e.Npdu.Payload.Length;
            LargestReply = Math.Max(LargestReply, length);
            if (length > MaxApduAccepted)
            {
                Interlocked.Increment(ref _oversizeReplies);
            }
        }

        switch (e.Apdu)
        {
            case UnconfirmedRequestPdu u:
                OnUnconfirmed(e.Source, u);
                break;
            case ConfirmedRequestPdu c:
                if (ConfirmedRequestReceived is { } handler)
                {
                    handler(e);
                }
                else if (!c.Segmented || c.SequenceNumber == 0)
                {
                    _ = Network.SendApduAsync(e.Source, new RejectPdu(c.InvokeId, Protocol.RejectReason.UnrecognizedService), false).AsTask();
                }

                break;
            default:
                var invokeId = e.Apdu switch
                {
                    SimpleAckPdu s => s.InvokeId,
                    ComplexAckPdu c => c.InvokeId,
                    SegmentAckPdu s => s.InvokeId,
                    ErrorPdu er => er.InvokeId,
                    RejectPdu r => r.InvokeId,
                    AbortPdu a => a.InvokeId,
                    _ => (byte?)null,
                };

                // Only server-side PDUs belong to our transactions (a SegmentACK or Abort from a client is for a server).
                var fromServer = e.Apdu is not (SegmentAckPdu { FromServer: false } or AbortPdu { FromServer: false });
                if (invokeId is { } id && fromServer && _transactions.TryGetValue(id, out var tx) && tx.Peer.Equals(e.Source))
                {
                    tx.Post(e.Apdu);
                }

                break;
        }
    }

    private void OnUnconfirmed(BacnetAddress source, UnconfirmedRequestPdu pdu)
    {
        var decoded = ServiceRegistry.Decode(pdu);
        if (decoded.Value is IAm iam)
        {
            _peers[source] = new PeerInfo((int)Math.Min(iam.MaxApduLengthAccepted, 1476), iam.Segmentation);
            var device = new DiscoveredDevice(source, iam);
            _devices[iam.Device.Instance] = device;
            IAmReceived?.Invoke(device);
        }

        UnconfirmedRequestReceived?.Invoke(new UnconfirmedReceived(source, pdu, decoded.Value));
    }

    public async ValueTask DisposeAsync()
    {
        Network.ApduReceived -= OnApdu;
        await Network.DisposeAsync().ConfigureAwait(false);
    }

    private sealed class Transaction(byte invokeId, BacnetAddress peer)
    {
        private readonly Channel<Apdu> _inbox = Channel.CreateUnbounded<Apdu>();
        private Apdu? _pushedBack;

        public byte InvokeId { get; } = invokeId;

        public BacnetAddress Peer { get; } = peer;

        public void Post(Apdu apdu) => _inbox.Writer.TryWrite(apdu);

        public void PushBack(Apdu apdu) => _pushedBack = apdu;

        /// <summary>The next PDU for this transaction, or null after <paramref name="timeout"/>.</summary>
        public async Task<Apdu?> ReceiveAsync(TimeSpan timeout, CancellationToken cancellationToken)
        {
            if (_pushedBack is { } p)
            {
                _pushedBack = null;
                return p;
            }

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(timeout);
            try
            {
                return await _inbox.Reader.ReadAsync(cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return null;
            }
        }
    }
}
