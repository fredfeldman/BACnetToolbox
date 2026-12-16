using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>BACnetDateTime [135 §21]: application Date followed by application Time.</summary>
public readonly record struct BacnetDateTime(BacnetDate Date, BacnetTime Time)
{
    internal void Encode(BacnetWriter w)
    {
        w.WriteDate(Date);
        w.WriteTime(Time);
    }

    internal static BacnetDateTime Decode(BacnetReader r) => new(r.ReadDate(), r.ReadTime());

    internal void EncodeContext(BacnetWriter w, byte tag)
    {
        w.WriteOpeningTag(tag);
        Encode(w);
        w.WriteClosingTag(tag);
    }

    internal static BacnetDateTime DecodeContext(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        var dt = Decode(r);
        r.ReadClosingTag(tag);
        return dt;
    }

    public override string ToString() => $"{Date} {Time}";
}

/// <summary>
/// BACnetTimeStamp [135 §21]: a CHOICE of time [0], sequence number [1] or date-time [2].
/// Exactly one of the three is set.
/// </summary>
public sealed record BacnetTimeStamp
{
    public BacnetTime? Time { get; private init; }

    public ushort? SequenceNumber { get; private init; }

    public BacnetDateTime? DateTime { get; private init; }

    public static BacnetTimeStamp OfTime(BacnetTime t) => new() { Time = t };

    public static BacnetTimeStamp OfSequence(ushort n) => new() { SequenceNumber = n };

    public static BacnetTimeStamp OfDateTime(BacnetDateTime dt) => new() { DateTime = dt };

    internal void Encode(BacnetWriter w)
    {
        if (Time is { } t)
        {
            w.WriteContextTime(0, t);
        }
        else if (SequenceNumber is { } n)
        {
            w.WriteContextUnsigned(1, n);
        }
        else
        {
            DateTime!.Value.EncodeContext(w, 2);
        }
    }

    /// <summary>Encode wrapped in opening/closing tag <paramref name="tag"/>, as most services carry it.</summary>
    internal void EncodeContext(BacnetWriter w, byte tag)
    {
        w.WriteOpeningTag(tag);
        Encode(w);
        w.WriteClosingTag(tag);
    }

    internal static BacnetTimeStamp Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        if (r.NextIsContext(0))
        {
            return OfTime(r.ReadContextTime(0));
        }

        if (r.NextIsContext(1))
        {
            var n = r.ReadContextUnsigned(1);
            return n <= ushort.MaxValue ? OfSequence((ushort)n) : throw new BacnetDecodeException(at, $"sequence number {n} exceeds 16 bits");
        }

        if (r.NextIsOpening(2))
        {
            return OfDateTime(BacnetDateTime.DecodeContext(r, 2));
        }

        throw new BacnetDecodeException(at, "expected BACnetTimeStamp choice [0], [1] or [2]");
    }

    internal static BacnetTimeStamp DecodeContext(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        var ts = Decode(r);
        r.ReadClosingTag(tag);
        return ts;
    }

    public override string ToString() => Time?.ToString() ?? SequenceNumber?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? DateTime.ToString()!;
}

/// <summary>BACnetObjectPropertyReference [135 §21].</summary>
public sealed record ObjectPropertyReference(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex = null)
{
    internal void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, ObjectId);
        w.WriteContextEnumerated(1, (uint)Property);
        if (ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(2, i);
        }
    }

    internal static ObjectPropertyReference Decode(BacnetReader r)
    {
        var id = r.ReadContextObjectId(0);
        var prop = (PropertyIdentifier)r.ReadContextEnumerated(1);
        var at = r.AbsolutePosition;
        var index = r.ReadOptionalContextUnsigned(2);
        return new ObjectPropertyReference(id, prop, index is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null);
    }
}

/// <summary>
/// BACnetRecipient [135 §21]: a device [0], or an address [1] (network number + MAC). Network 0 =
/// local network; an empty MAC = broadcast.
/// </summary>
public sealed record BacnetRecipient
{
    public ObjectIdentifier? Device { get; private init; }

    public ushort? Network { get; private init; }

    public byte[]? Mac { get; private init; }

    public static BacnetRecipient OfDevice(ObjectIdentifier device) => new() { Device = device };

    public static BacnetRecipient OfAddress(ushort network, byte[] mac) => new() { Network = network, Mac = mac };

    internal void Encode(BacnetWriter w)
    {
        if (Device is { } d)
        {
            w.WriteContextObjectId(0, d);
            return;
        }

        w.WriteOpeningTag(1);
        w.WriteUnsigned(Network!.Value);
        w.WriteOctetString(Mac);
        w.WriteClosingTag(1);
    }

    internal static BacnetRecipient Decode(BacnetReader r)
    {
        if (r.NextIsContext(0))
        {
            return OfDevice(r.ReadContextObjectId(0));
        }

        r.ReadOpeningTag(1);
        var at = r.AbsolutePosition;
        var net = r.ReadUnsigned();
        if (net > ushort.MaxValue)
        {
            throw new BacnetDecodeException(at, $"network number {net} exceeds 16 bits");
        }

        var mac = r.ReadOctetString();
        r.ReadClosingTag(1);
        return OfAddress((ushort)net, mac);
    }

    public bool Equals(BacnetRecipient? other) =>
        other is not null && Device == other.Device && Network == other.Network
        && (Mac is null ? other.Mac is null : other.Mac is not null && Mac.AsSpan().SequenceEqual(other.Mac));

    public override int GetHashCode() => HashCode.Combine(Device, Network);

    /// <summary>The device, or the address: a 6-octet MAC is shown as B/IP (address:port), on network n as "n:address:port".</summary>
    public override string ToString()
    {
        if (Device is { } d)
        {
            return d.ToString();
        }

        var mac = Mac is { Length: 6 } m ? $"{m[0]}.{m[1]}.{m[2]}.{m[3]}:{(m[4] << 8) | m[5]}" : Convert.ToHexString(Mac ?? []);
        return Network is null or 0 ? mac : $"{Network}:{mac}";
    }
}

/// <summary>BACnetRecipientProcess [135 §21].</summary>
public sealed record RecipientProcess(BacnetRecipient Recipient, uint ProcessId)
{
    internal void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        Recipient.Encode(w);
        w.WriteClosingTag(0);
        w.WriteContextUnsigned(1, ProcessId);
    }

    internal static RecipientProcess Decode(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        var rec = BacnetRecipient.Decode(r);
        r.ReadClosingTag(0);
        var at = r.AbsolutePosition;
        return new RecipientProcess(rec, ServiceCodec.ToUInt32(r.ReadContextUnsigned(1), at, "process identifier"));
    }
}

/// <summary>Shared encode/decode helpers for service bodies.</summary>
internal static class ServiceHelpers
{
    public static void WriteAbstract(BacnetWriter w, byte tag, IReadOnlyList<BacnetValue> values)
    {
        w.WriteOpeningTag(tag);
        foreach (var v in values)
        {
            w.WriteValue(v);
        }

        w.WriteClosingTag(tag);
    }

    public static List<BacnetValue> ReadAbstract(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        return r.ReadValuesUntilClosing(tag);
    }

    public static bool SameValues(IReadOnlyList<BacnetValue>? a, IReadOnlyList<BacnetValue>? b) =>
        a is null ? b is null : b is not null && a.SequenceEqual(b);

    public static bool SameList<T>(IReadOnlyList<T>? a, IReadOnlyList<T>? b) =>
        a is null ? b is null : b is not null && a.SequenceEqual(b);

    public static byte ReadByte(ulong v, int at, string what) =>
        v <= byte.MaxValue ? (byte)v : throw new BacnetDecodeException(at, $"{what} {v} exceeds 8 bits");

    public static ushort ReadUInt16(ulong v, int at, string what) =>
        v <= ushort.MaxValue ? (ushort)v : throw new BacnetDecodeException(at, $"{what} {v} exceeds 16 bits");

    public static byte Priority(ulong v, int at) =>
        v is >= 1 and <= 16 ? (byte)v : throw new BacnetDecodeException(at, $"priority {v} outside 1–16");

    public static BacnetDecodeException Expected(BacnetReader r, string what) => new(r.AbsolutePosition, $"expected {what}");
}
