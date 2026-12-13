using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Application;

/// <summary>Max-APDU and max-segments codes in the confirmed-request header [135 §20.1.2.4–5].</summary>
public static class ApduLimits
{
    private static readonly int[] MaxApduSizes = [50, 128, 206, 480, 1024, 1476];

    /// <summary>Size in octets, or null for reserved codes 6–15.</summary>
    public static int? MaxApduFromCode(byte code) => code < MaxApduSizes.Length ? MaxApduSizes[code] : null;

    /// <summary>Largest code whose size is ≤ <paramref name="size"/>.</summary>
    public static byte CodeForMaxApdu(int size)
    {
        byte code = 0;
        for (byte i = 0; i < MaxApduSizes.Length; i++)
        {
            if (MaxApduSizes[i] <= size)
            {
                code = i;
            }
        }

        return code;
    }

    /// <summary>Segments accepted: null = unspecified (code 0), 65 means "more than 64" (code 7).</summary>
    public static int? MaxSegmentsFromCode(byte code) => code switch
    {
        0 => null,
        >= 1 and <= 6 => 1 << code,
        _ => 65,
    };
}

/// <summary>
/// Application-layer PDU header [135 §20.1]. <see cref="ServiceData"/> holds the encoded service
/// parameters; decode them with the matching service type (see <see cref="Services.ServiceRegistry"/>).
/// </summary>
public abstract record Apdu
{
    private protected Apdu()
    {
    }

    public abstract PduType Type { get; }

    /// <summary>Absolute offset of <see cref="ServiceData"/> in the decoded buffer.</summary>
    public int ServiceDataOffset { get; init; }

    public ReadOnlyMemory<byte> ServiceData { get; init; }

    public IReadOnlyList<DecodeError> Warnings { get; init; } = [];

    public static DecodeResult<Apdu> Decode(ReadOnlyMemory<byte> data, int baseOffset = 0)
    {
        try
        {
            return DecodeResult<Apdu>.Ok(DecodeStrict(data, baseOffset));
        }
        catch (BacnetDecodeException ex)
        {
            return DecodeResult<Apdu>.Fail(ex.Offset, ex.Reason);
        }
    }

    private static Apdu DecodeStrict(ReadOnlyMemory<byte> data, int baseOffset)
    {
        var s = data.Span;
        var i = 0;
        var warnings = new List<DecodeError>();

        byte Next(string what)
        {
            var span = data.Span;
            if (i >= span.Length)
            {
                throw new BacnetDecodeException(baseOffset + i, $"APDU truncated: {what} missing");
            }

            return span[i++];
        }

        void Reserved(int mask, string bits)
        {
            if ((data.Span[0] & mask) != 0)
            {
                warnings.Add(new DecodeError(baseOffset, $"APDU header bits {bits} are reserved and must be 0"));
            }
        }

        var first = Next("PDU type");
        var type = (PduType)(first >> 4);
        switch (type)
        {
            case PduType.ConfirmedRequest:
            {
                Reserved(0x01, "0");
                var seg = (first & 0x08) != 0;
                var mor = (first & 0x04) != 0;
                var sa = (first & 0x02) != 0;
                var limits = Next("max segments/max APDU");
                if ((limits & 0x80) != 0)
                {
                    warnings.Add(new DecodeError(baseOffset + 1, "bit 7 of the max-segments octet is reserved"));
                }

                var invoke = Next("invoke ID");
                byte? seq = null, win = null;
                if (seg)
                {
                    seq = Next("sequence number");
                    win = Next("proposed window size");
                }

                var service = (ConfirmedService)Next("service choice");
                return new ConfirmedRequestPdu(seg, mor, sa, (byte)((limits >> 4) & 0x07), (byte)(limits & 0x0F), invoke, seq, win, service)
                {
                    ServiceData = data[i..], ServiceDataOffset = baseOffset + i, Warnings = warnings,
                };
            }

            case PduType.UnconfirmedRequest:
            {
                Reserved(0x0F, "3–0");
                var service = (UnconfirmedService)Next("service choice");
                return new UnconfirmedRequestPdu(service) { ServiceData = data[i..], ServiceDataOffset = baseOffset + i, Warnings = warnings };
            }

            case PduType.SimpleAck:
            {
                Reserved(0x0F, "3–0");
                var invoke = Next("invoke ID");
                var service = (ConfirmedService)Next("service ACK choice");
                ExpectEnd(s, i, baseOffset, "SimpleACK");
                return new SimpleAckPdu(invoke, service) { ServiceDataOffset = baseOffset + i, Warnings = warnings };
            }

            case PduType.ComplexAck:
            {
                Reserved(0x03, "1–0");
                var seg = (first & 0x08) != 0;
                var mor = (first & 0x04) != 0;
                var invoke = Next("invoke ID");
                byte? seq = null, win = null;
                if (seg)
                {
                    seq = Next("sequence number");
                    win = Next("proposed window size");
                }

                var service = (ConfirmedService)Next("service ACK choice");
                return new ComplexAckPdu(seg, mor, invoke, seq, win, service)
                {
                    ServiceData = data[i..], ServiceDataOffset = baseOffset + i, Warnings = warnings,
                };
            }

            case PduType.SegmentAck:
            {
                Reserved(0x0C, "3–2");
                var nak = (first & 0x02) != 0;
                var srv = (first & 0x01) != 0;
                var invoke = Next("invoke ID");
                var seq = Next("sequence number");
                var win = Next("actual window size");
                ExpectEnd(s, i, baseOffset, "SegmentACK");
                return new SegmentAckPdu(nak, srv, invoke, seq, win) { ServiceDataOffset = baseOffset + i, Warnings = warnings };
            }

            case PduType.Error:
            {
                Reserved(0x0F, "3–0");
                var invoke = Next("invoke ID");
                var service = (ConfirmedService)Next("error choice");
                return new ErrorPdu(invoke, service) { ServiceData = data[i..], ServiceDataOffset = baseOffset + i, Warnings = warnings };
            }

            case PduType.Reject:
            {
                Reserved(0x0F, "3–0");
                var invoke = Next("invoke ID");
                var reason = (RejectReason)Next("reject reason");
                ExpectEnd(s, i, baseOffset, "Reject");
                return new RejectPdu(invoke, reason) { ServiceDataOffset = baseOffset + i, Warnings = warnings };
            }

            case PduType.Abort:
            {
                Reserved(0x0E, "3–1");
                var srv = (first & 0x01) != 0;
                var invoke = Next("invoke ID");
                var reason = (AbortReason)Next("abort reason");
                ExpectEnd(s, i, baseOffset, "Abort");
                return new AbortPdu(srv, invoke, reason) { ServiceDataOffset = baseOffset + i, Warnings = warnings };
            }

            default:
                throw new BacnetDecodeException(baseOffset, $"reserved PDU type {(int)type}");
        }
    }

    private static void ExpectEnd(ReadOnlySpan<byte> s, int i, int baseOffset, string what)
    {
        if (i != s.Length)
        {
            throw new BacnetDecodeException(baseOffset + i, $"{s.Length - i} unexpected octets after {what}");
        }
    }

    /// <summary>Encode header + <see cref="ServiceData"/>.</summary>
    public byte[] Encode()
    {
        var w = new BacnetWriter(8 + ServiceData.Length);
        WriteHeader(w);
        w.WriteBytes(ServiceData.Span);
        return w.ToArray();
    }

    protected abstract void WriteHeader(BacnetWriter w);
}

public sealed record ConfirmedRequestPdu(
    bool Segmented,
    bool MoreFollows,
    bool SegmentedResponseAccepted,
    byte MaxSegmentsCode,
    byte MaxApduCode,
    byte InvokeId,
    byte? SequenceNumber,
    byte? ProposedWindowSize,
    ConfirmedService Service) : Apdu
{
    public override PduType Type => PduType.ConfirmedRequest;

    public int? MaxApduAccepted => ApduLimits.MaxApduFromCode(MaxApduCode);

    public int? MaxSegmentsAccepted => ApduLimits.MaxSegmentsFromCode(MaxSegmentsCode);

    public static ConfirmedRequestPdu Create(byte invokeId, ConfirmedService service, ReadOnlyMemory<byte> data, int maxApdu = 1476, bool segmentedResponseAccepted = false, byte maxSegmentsCode = 0) =>
        new(false, false, segmentedResponseAccepted, maxSegmentsCode, ApduLimits.CodeForMaxApdu(maxApdu), invokeId, null, null, service) { ServiceData = data };

    protected override void WriteHeader(BacnetWriter w)
    {
        var first = (byte)((byte)PduType.ConfirmedRequest << 4);
        first |= Segmented ? (byte)0x08 : (byte)0;
        first |= MoreFollows ? (byte)0x04 : (byte)0;
        first |= SegmentedResponseAccepted ? (byte)0x02 : (byte)0;
        w.WriteByte(first);
        w.WriteByte((byte)(((MaxSegmentsCode & 0x07) << 4) | (MaxApduCode & 0x0F)));
        w.WriteByte(InvokeId);
        if (Segmented)
        {
            w.WriteByte(SequenceNumber ?? 0);
            w.WriteByte(ProposedWindowSize ?? 1);
        }

        w.WriteByte((byte)Service);
    }
}

public sealed record UnconfirmedRequestPdu(UnconfirmedService Service) : Apdu
{
    public override PduType Type => PduType.UnconfirmedRequest;

    protected override void WriteHeader(BacnetWriter w)
    {
        w.WriteByte((byte)PduType.UnconfirmedRequest << 4);
        w.WriteByte((byte)Service);
    }
}

public sealed record SimpleAckPdu(byte InvokeId, ConfirmedService Service) : Apdu
{
    public override PduType Type => PduType.SimpleAck;

    protected override void WriteHeader(BacnetWriter w)
    {
        w.WriteByte((byte)PduType.SimpleAck << 4);
        w.WriteByte(InvokeId);
        w.WriteByte((byte)Service);
    }
}

public sealed record ComplexAckPdu(
    bool Segmented,
    bool MoreFollows,
    byte InvokeId,
    byte? SequenceNumber,
    byte? ProposedWindowSize,
    ConfirmedService Service) : Apdu
{
    public override PduType Type => PduType.ComplexAck;

    protected override void WriteHeader(BacnetWriter w)
    {
        var first = (byte)((byte)PduType.ComplexAck << 4);
        first |= Segmented ? (byte)0x08 : (byte)0;
        first |= MoreFollows ? (byte)0x04 : (byte)0;
        w.WriteByte(first);
        w.WriteByte(InvokeId);
        if (Segmented)
        {
            w.WriteByte(SequenceNumber ?? 0);
            w.WriteByte(ProposedWindowSize ?? 1);
        }

        w.WriteByte((byte)Service);
    }
}

public sealed record SegmentAckPdu(bool NegativeAck, bool FromServer, byte InvokeId, byte SequenceNumber, byte ActualWindowSize) : Apdu
{
    public override PduType Type => PduType.SegmentAck;

    protected override void WriteHeader(BacnetWriter w)
    {
        var first = (byte)((byte)PduType.SegmentAck << 4);
        first |= NegativeAck ? (byte)0x02 : (byte)0;
        first |= FromServer ? (byte)0x01 : (byte)0;
        w.WriteByte(first);
        w.WriteByte(InvokeId);
        w.WriteByte(SequenceNumber);
        w.WriteByte(ActualWindowSize);
    }
}

public sealed record ErrorPdu(byte InvokeId, ConfirmedService Service) : Apdu
{
    public override PduType Type => PduType.Error;

    protected override void WriteHeader(BacnetWriter w)
    {
        w.WriteByte((byte)PduType.Error << 4);
        w.WriteByte(InvokeId);
        w.WriteByte((byte)Service);
    }
}

public sealed record RejectPdu(byte InvokeId, RejectReason Reason) : Apdu
{
    public override PduType Type => PduType.Reject;

    protected override void WriteHeader(BacnetWriter w)
    {
        w.WriteByte((byte)PduType.Reject << 4);
        w.WriteByte(InvokeId);
        w.WriteByte((byte)Reason);
    }
}

public sealed record AbortPdu(bool FromServer, byte InvokeId, AbortReason Reason) : Apdu
{
    public override PduType Type => PduType.Abort;

    protected override void WriteHeader(BacnetWriter w)
    {
        w.WriteByte((byte)(((byte)PduType.Abort << 4) | (FromServer ? 1 : 0)));
        w.WriteByte(InvokeId);
        w.WriteByte((byte)Reason);
    }
}
