using System.Collections.Concurrent;
using System.Threading.Channels;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;

namespace BACnetToolbox.Engine.Application;

public sealed record ServerOptions
{
    /// <summary>Max APDU this device accepts (and announces in I-Am).</summary>
    public int MaxApduAccepted { get; init; } = 1476;

    public Segmentation Segmentation { get; init; } = Segmentation.SegmentedBoth;

    public byte WindowSize { get; init; } = 16;

    public TimeSpan ApduTimeout { get; init; } = TimeSpan.FromSeconds(3);

    public int Retries { get; init; } = 3;

    public bool CanReceiveSegments => Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedReceive;

    public bool CanSendSegments => Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedTransmit;
}

/// <summary>A complete (reassembled) confirmed request handed to the device logic.</summary>
public sealed record ConfirmedRequest(BacnetAddress Source, byte InvokeId, ConfirmedService Service, byte[] ServiceData, int ClientMaxApdu, bool SegmentedResponseAccepted, int? ClientMaxSegments);

/// <summary>
/// Ways to send a reply wrongly, for fault injection. The device logic attaches them to its
/// <see cref="ServerReply"/>; <see cref="ServerTransactions"/> applies them while sending.
/// </summary>
public sealed record ReplyFaults
{
    /// <summary>Wait this long before replying (past the client's APDU timeout makes it retry).</summary>
    public TimeSpan Delay { get; init; }

    /// <summary>Send every reply PDU twice.</summary>
    public bool SendTwice { get; init; }

    /// <summary>Added to the invoke ID of every reply PDU (non-zero: the client cannot match the reply).</summary>
    public byte InvokeIdOffset { get; init; }

    /// <summary>Ignore the client's Max_APDU: send an unsegmented ComplexACK up to our own limit.</summary>
    public bool IgnoreClientMaxApdu { get; init; }

    /// <summary>Leave out the segment with this sequence number the first time it is sent.</summary>
    public int? DropSegment { get; init; }

    /// <summary>Send the first two segments of the first window in reverse order.</summary>
    public bool SwapSegments { get; init; }

    /// <summary>Proposed window size to put in segment headers instead of the real one (0 and over 127 are invalid).</summary>
    public byte? WindowSize { get; init; }
}

/// <summary>The device logic's answer to a confirmed request.</summary>
public abstract record ServerReply
{
    /// <summary>Faults to apply while sending this reply (null: send it correctly).</summary>
    public ReplyFaults? Faults { get; init; }

    public sealed record Simple : ServerReply;

    public sealed record Complex(byte[] ServiceData) : ServerReply;

    public sealed record ErrorReply(byte[] ServiceData) : ServerReply;

    public sealed record Reject(RejectReason Reason) : ServerReply;

    public sealed record Abort(AbortReason Reason) : ServerReply;

    /// <summary>Send nothing (fault injection: let the client time out).</summary>
    public sealed record None : ServerReply;
}

/// <summary>
/// The responding side of the transaction state machine [135 §5.4.5]: reassembles segmented
/// requests, hands complete requests to <see cref="ServerTransactions"/>'s handler, and sends the
/// reply, segmenting a ComplexACK that is larger than the client accepts.
/// </summary>
public sealed class ServerTransactions : IDisposable
{
    private readonly NetworkLayer _network;
    private readonly ServerOptions _options;
    private readonly Func<ConfirmedRequest, CancellationToken, Task<ServerReply>> _handler;
    private readonly ConcurrentDictionary<(BacnetAddress, byte), Channel<Apdu>> _active = new();
    private readonly CancellationTokenSource _stop = new();

    public ServerTransactions(NetworkLayer network, ServerOptions options, Func<ConfirmedRequest, CancellationToken, Task<ServerReply>> handler)
    {
        _network = network;
        _options = options;
        _handler = handler;
        network.ApduReceived += OnApdu;
    }

    public ServerOptions Options => _options;

    private void OnApdu(ApduReceived e)
    {
        switch (e.Apdu)
        {
            case ConfirmedRequestPdu c:
                var key = (e.Source, c.InvokeId);
                if (_active.TryGetValue(key, out var running))
                {
                    running.Writer.TryWrite(c);
                    return;
                }

                if (c.Segmented && c.SequenceNumber != 0)
                {
                    return;
                }

                var inbox = Channel.CreateUnbounded<Apdu>();
                if (_active.TryAdd(key, inbox))
                {
                    _ = Task.Run(() => RunAsync(e.Source, c, inbox, _stop.Token), CancellationToken.None);
                }

                break;
            case SegmentAckPdu { FromServer: false } s:
                Route(e.Source, s.InvokeId, s);
                break;
            case AbortPdu { FromServer: false } a:
                Route(e.Source, a.InvokeId, a);
                break;
        }
    }

    private void Route(BacnetAddress source, byte invokeId, Apdu apdu)
    {
        if (_active.TryGetValue((source, invokeId), out var inbox))
        {
            inbox.Writer.TryWrite(apdu);
        }
    }

    private async Task RunAsync(BacnetAddress client, ConfirmedRequestPdu first, Channel<Apdu> inbox, CancellationToken ct)
    {
        try
        {
            var data = first.Segmented ? await ReceiveSegmentsAsync(client, first, inbox, ct).ConfigureAwait(false) : first.ServiceData.ToArray();
            if (data is null)
            {
                return;
            }

            var request = new ConfirmedRequest(client, first.InvokeId, first.Service, data, first.MaxApduAccepted ?? 50, first.SegmentedResponseAccepted, first.MaxSegmentsAccepted);
            ServerReply reply;
            try
            {
                reply = await _handler(request, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                reply = new ServerReply.Abort(AbortReason.Other);
            }

            await SendReplyAsync(request, reply, inbox, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            _active.TryRemove((client, first.InvokeId), out _);
        }
    }

    private async Task<byte[]?> ReceiveSegmentsAsync(BacnetAddress client, ConfirmedRequestPdu first, Channel<Apdu> inbox, CancellationToken ct)
    {
        if (!_options.CanReceiveSegments)
        {
            await SendAsync(client, new AbortPdu(true, first.InvokeId, AbortReason.SegmentationNotSupported), ct).ConfigureAwait(false);
            return null;
        }

        var receiver = new SegmentReceiver(first.ProposedWindowSize ?? 1, _options.WindowSize);
        Apdu? pending = first;
        var timeouts = 0;
        while (true)
        {
            if (pending is ConfirmedRequestPdu { Segmented: true } seg)
            {
                if (receiver.Length + seg.ServiceData.Length > 256 * _options.MaxApduAccepted)
                {
                    await SendAsync(client, new AbortPdu(true, first.InvokeId, AbortReason.BufferOverflow), ct).ConfigureAwait(false);
                    return null;
                }

                if (receiver.Accept(seg.SequenceNumber ?? 0, seg.MoreFollows, seg.ServiceData.Span) is { } ack)
                {
                    await SendAsync(client, new SegmentAckPdu(ack.Negative, true, first.InvokeId, ack.SequenceNumber, ack.WindowSize), ct).ConfigureAwait(false);
                }

                if (receiver.Complete)
                {
                    return receiver.ToArray();
                }
            }
            else if (pending is AbortPdu)
            {
                return null;
            }

            pending = await ReadAsync(inbox, ct).ConfigureAwait(false);
            if (pending is null && ++timeouts > _options.Retries)
            {
                return null;
            }
        }
    }

    private async Task SendReplyAsync(ConfirmedRequest request, ServerReply reply, Channel<Apdu> inbox, CancellationToken ct)
    {
        var faults = reply.Faults ?? NoFaults;
        if (faults.Delay > TimeSpan.Zero)
        {
            await Task.Delay(faults.Delay, ct).ConfigureAwait(false);
        }

        var id = unchecked((byte)(request.InvokeId + faults.InvokeIdOffset));
        var service = request.Service;
        Task Send(Apdu pdu) => SendFaultyAsync(request.Source, pdu, faults, ct);
        Apdu? pdu = reply switch
        {
            ServerReply.Simple => new SimpleAckPdu(id, service),
            ServerReply.ErrorReply e => new ErrorPdu(id, service) { ServiceData = e.ServiceData },
            ServerReply.Reject r => new RejectPdu(id, r.Reason),
            ServerReply.Abort a => new AbortPdu(true, id, a.Reason),
            ServerReply.None => null,
            _ => null,
        };

        if (reply is not ServerReply.Complex complex)
        {
            if (pdu is not null)
            {
                await Send(pdu).ConfigureAwait(false);
            }

            return;
        }

        var limit = faults.IgnoreClientMaxApdu ? _options.MaxApduAccepted : Math.Min(request.ClientMaxApdu, _options.MaxApduAccepted);
        if (3 + complex.ServiceData.Length <= limit)
        {
            await Send(new ComplexAckPdu(false, false, id, null, null, service) { ServiceData = complex.ServiceData }).ConfigureAwait(false);
            return;
        }

        if (!request.SegmentedResponseAccepted || !_options.CanSendSegments)
        {
            await Send(new AbortPdu(true, id, AbortReason.SegmentationNotSupported)).ConfigureAwait(false);
            return;
        }

        const int SegmentedHeader = 5;
        var sender = new SegmentSender(complex.ServiceData, limit - SegmentedHeader, _options.WindowSize);
        if (sender.Count > Math.Min(request.ClientMaxSegments ?? 256, 256))
        {
            await Send(new AbortPdu(true, id, AbortReason.BufferOverflow)).ConfigureAwait(false);
            return;
        }

        var tries = 0;
        var dropped = false;
        var swapped = false;
        while (!sender.AllAcknowledged)
        {
            var window = sender.CurrentWindow().ToList();
            if (faults.SwapSegments && !swapped && window.Count >= 2)
            {
                swapped = true;
                (window[0], window[1]) = (window[1], window[0]);
            }

            foreach (var i in window)
            {
                if (faults.DropSegment == i && !dropped)
                {
                    dropped = true;
                    continue;
                }

                var seg = new ComplexAckPdu(true, !sender.IsLast(i), id, (byte)i, faults.WindowSize ?? sender.ProposedWindowSize, service) { ServiceData = sender.Segment(i) };
                await Send(seg).ConfigureAwait(false);
            }

            var ack = await ReadAsync(inbox, ct).ConfigureAwait(false);
            switch (ack)
            {
                case null when ++tries > _options.Retries:
                    await Send(new AbortPdu(true, id, AbortReason.TsmTimeout)).ConfigureAwait(false);
                    return;
                case SegmentAckPdu s when sender.OnAck(s.SequenceNumber, s.NegativeAck, s.ActualWindowSize):
                    tries = 0;
                    break;
                case AbortPdu:
                    return;
            }
        }
    }

    private static readonly ReplyFaults NoFaults = new();

    private async Task SendFaultyAsync(BacnetAddress to, Apdu pdu, ReplyFaults faults, CancellationToken ct)
    {
        await SendAsync(to, pdu, ct).ConfigureAwait(false);
        if (faults.SendTwice)
        {
            await SendAsync(to, pdu, ct).ConfigureAwait(false);
        }
    }

    private async Task<Apdu?> ReadAsync(Channel<Apdu> inbox, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(_options.ApduTimeout);
        try
        {
            return await inbox.Reader.ReadAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
    }

    private Task SendAsync(BacnetAddress to, Apdu pdu, CancellationToken ct) =>
        _network.SendApduAsync(to, pdu, false, cancellationToken: ct).AsTask();

    public void Dispose()
    {
        _network.ApduReceived -= OnApdu;
        _stop.Cancel();
        _stop.Dispose();
    }
}
