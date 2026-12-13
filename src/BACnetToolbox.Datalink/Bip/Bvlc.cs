using System.Buffers.Binary;
using System.Net;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Datalink.Bip;

/// <summary>BVLC function codes for BACnet/IPv4 (BVLC type 0x81) [135 Annex J.2].</summary>
public enum BvlcFunction : byte
{
    Result = 0x00,
    WriteBroadcastDistributionTable = 0x01,
    ReadBroadcastDistributionTable = 0x02,
    ReadBroadcastDistributionTableAck = 0x03,
    ForwardedNpdu = 0x04,
    RegisterForeignDevice = 0x05,
    ReadForeignDeviceTable = 0x06,
    ReadForeignDeviceTableAck = 0x07,
    DeleteForeignDeviceTableEntry = 0x08,
    DistributeBroadcastToNetwork = 0x09,
    OriginalUnicastNpdu = 0x0A,
    OriginalBroadcastNpdu = 0x0B,
    SecureBvll = 0x0C,
}

/// <summary>BVLC-Result codes [135 Annex J.2.1].</summary>
public enum BvlcResultCode : ushort
{
    Successful = 0x0000,
    WriteBroadcastDistributionTableNak = 0x0010,
    ReadBroadcastDistributionTableNak = 0x0020,
    RegisterForeignDeviceNak = 0x0030,
    ReadForeignDeviceTableNak = 0x0040,
    DeleteForeignDeviceTableEntryNak = 0x0050,
    DistributeBroadcastToNetworkNak = 0x0060,
}

/// <summary>A B/IP address: IPv4 address and UDP port, six octets on the wire [135 Annex J.1.2].</summary>
public readonly record struct BipAddress(uint Ip, ushort Port)
{
    public const ushort DefaultPort = 0xBAC0;

    public static BipAddress From(IPEndPoint ep)
    {
        var bytes = ep.Address.MapToIPv4().GetAddressBytes();
        return new BipAddress(BinaryPrimitives.ReadUInt32BigEndian(bytes), (ushort)ep.Port);
    }

    public static BipAddress FromMac(ReadOnlySpan<byte> mac) =>
        mac.Length == 6
            ? new BipAddress(BinaryPrimitives.ReadUInt32BigEndian(mac), BinaryPrimitives.ReadUInt16BigEndian(mac[4..]))
            : throw new ArgumentException($"B/IP address needs 6 octets, got {mac.Length}.", nameof(mac));

    /// <summary>"192.168.1.10" or "192.168.1.10:47809".</summary>
    public static BipAddress Parse(string text)
    {
        var ep = IPEndPoint.Parse(text);
        return From(new IPEndPoint(ep.Address, ep.Port == 0 ? DefaultPort : ep.Port));
    }

    public IPEndPoint ToEndPoint()
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, Ip);
        return new IPEndPoint(new IPAddress(b), Port);
    }

    public byte[] ToMac()
    {
        var mac = new byte[6];
        BinaryPrimitives.WriteUInt32BigEndian(mac, Ip);
        BinaryPrimitives.WriteUInt16BigEndian(mac.AsSpan(4), Port);
        return mac;
    }

    public override string ToString() => ToEndPoint().ToString();
}

/// <summary>One Broadcast Distribution Table entry: a BBMD address and its broadcast distribution mask.</summary>
public readonly record struct BdtEntry(BipAddress Address, uint Mask)
{
    public override string ToString() => $"{Address} mask {new IPAddress(BinaryPrimitives.ReverseEndianness(Mask))}";
}

/// <summary>One Foreign Device Table entry: TTL as registered and seconds left (including the 30 s grace).</summary>
public readonly record struct FdtEntry(BipAddress Address, ushort TimeToLive, ushort SecondsRemaining);

/// <summary>
/// A BVLL message for BACnet/IPv4 [135 Annex J.2]. Only the fields of its <see cref="Function"/> are
/// set. <see cref="Npdu"/> carries the NPDU for the NPDU-bearing functions.
/// </summary>
public sealed record BvlcMessage(BvlcFunction Function)
{
    public const byte TypeIPv4 = 0x81;
    public const int HeaderLength = 4;

    /// <summary>Largest NPDU in a B/IP frame: 1497 octets (1476-octet APDU plus NPDU header room) [135 Annex J.2].</summary>
    public const int MaxNpduLength = 1497;

    public BvlcResultCode? ResultCode { get; init; }

    public ReadOnlyMemory<byte> Npdu { get; init; }

    /// <summary>Offset of <see cref="Npdu"/> in the decoded datagram.</summary>
    public int NpduOffset { get; init; }

    /// <summary>Original source of a Forwarded-NPDU, or the entry to delete for Delete-FDT-Entry.</summary>
    public BipAddress? Address { get; init; }

    public ushort? TimeToLive { get; init; }

    public IReadOnlyList<BdtEntry>? BroadcastDistributionTable { get; init; }

    public IReadOnlyList<FdtEntry>? ForeignDeviceTable { get; init; }

    public bool CarriesNpdu => Function is BvlcFunction.ForwardedNpdu or BvlcFunction.DistributeBroadcastToNetwork
        or BvlcFunction.OriginalUnicastNpdu or BvlcFunction.OriginalBroadcastNpdu;

    public static BvlcMessage Unicast(ReadOnlyMemory<byte> npdu) => new(BvlcFunction.OriginalUnicastNpdu) { Npdu = npdu };

    public static BvlcMessage Broadcast(ReadOnlyMemory<byte> npdu) => new(BvlcFunction.OriginalBroadcastNpdu) { Npdu = npdu };

    public static BvlcMessage DistributeBroadcast(ReadOnlyMemory<byte> npdu) => new(BvlcFunction.DistributeBroadcastToNetwork) { Npdu = npdu };

    public static BvlcMessage Forwarded(BipAddress source, ReadOnlyMemory<byte> npdu) => new(BvlcFunction.ForwardedNpdu) { Address = source, Npdu = npdu };

    public static BvlcMessage Result(BvlcResultCode code) => new(BvlcFunction.Result) { ResultCode = code };

    public static BvlcMessage RegisterForeignDevice(ushort ttlSeconds) => new(BvlcFunction.RegisterForeignDevice) { TimeToLive = ttlSeconds };

    public byte[] Encode()
    {
        var body = new List<byte>();
        void U16(int v)
        {
            body.Add((byte)(v >> 8));
            body.Add((byte)v);
        }

        void U32(uint v)
        {
            U16((int)(v >> 16));
            U16((int)(v & 0xFFFF));
        }

        void Addr(BipAddress a) => body.AddRange(a.ToMac());

        switch (Function)
        {
            case BvlcFunction.Result:
                U16((int)(ResultCode ?? BvlcResultCode.Successful));
                break;
            case BvlcFunction.WriteBroadcastDistributionTable or BvlcFunction.ReadBroadcastDistributionTableAck:
                foreach (var e in BroadcastDistributionTable ?? [])
                {
                    Addr(e.Address);
                    U32(e.Mask);
                }

                break;
            case BvlcFunction.ReadForeignDeviceTableAck:
                foreach (var e in ForeignDeviceTable ?? [])
                {
                    Addr(e.Address);
                    U16(e.TimeToLive);
                    U16(e.SecondsRemaining);
                }

                break;
            case BvlcFunction.RegisterForeignDevice:
                U16(TimeToLive ?? throw new InvalidOperationException("Register-Foreign-Device needs a TTL."));
                break;
            case BvlcFunction.DeleteForeignDeviceTableEntry:
                Addr(Address ?? throw new InvalidOperationException("Delete-FDT-Entry needs an address."));
                break;
            case BvlcFunction.ForwardedNpdu:
                Addr(Address ?? throw new InvalidOperationException("Forwarded-NPDU needs the original source address."));
                body.AddRange(Npdu.ToArray());
                break;
            case BvlcFunction.DistributeBroadcastToNetwork or BvlcFunction.OriginalUnicastNpdu or BvlcFunction.OriginalBroadcastNpdu or BvlcFunction.SecureBvll:
                body.AddRange(Npdu.ToArray());
                break;
        }

        var length = HeaderLength + body.Count;
        if (length > ushort.MaxValue)
        {
            throw new InvalidOperationException($"BVLL message of {length} octets is too long.");
        }

        var result = new byte[length];
        result[0] = TypeIPv4;
        result[1] = (byte)Function;
        BinaryPrimitives.WriteUInt16BigEndian(result.AsSpan(2), (ushort)length);
        body.CopyTo(result, HeaderLength);
        return result;
    }

    /// <summary>Decode one UDP datagram. Errors carry the offset within the datagram (plus <paramref name="baseOffset"/>).</summary>
    public static DecodeResult<BvlcMessage> Decode(ReadOnlyMemory<byte> datagram, int baseOffset = 0)
    {
        var d = datagram.Span;
        if (d.Length < HeaderLength)
        {
            return DecodeResult<BvlcMessage>.Fail(baseOffset, $"BVLL header needs 4 octets, got {d.Length}");
        }

        if (d[0] != TypeIPv4)
        {
            return DecodeResult<BvlcMessage>.Fail(baseOffset, d[0] == 0x82 ? "BVLC type 0x82 is BACnet/IPv6, not IPv4" : $"BVLC type 0x{d[0]:X2} is not 0x81 (BACnet/IPv4)");
        }

        var function = (BvlcFunction)d[1];
        int length = BinaryPrimitives.ReadUInt16BigEndian(d[2..]);
        if (length != d.Length)
        {
            return DecodeResult<BvlcMessage>.Fail(baseOffset + 2, $"BVLC length {length} but the datagram has {d.Length} octets");
        }

        var body = datagram[HeaderLength..];
        var b = body.Span;
        var at = baseOffset + HeaderLength;
        var bodyLength = b.Length;

        DecodeResult<BvlcMessage> NeedLength(int expected) =>
            DecodeResult<BvlcMessage>.Fail(at, $"{function} body must be {expected} octets, got {bodyLength}");

        DecodeResult<BvlcMessage> NeedMultiple(int unit) =>
            DecodeResult<BvlcMessage>.Fail(at + (bodyLength / unit * unit), $"{function} body of {bodyLength} octets is not a multiple of {unit}");

        switch (function)
        {
            case BvlcFunction.Result:
                return b.Length == 2
                    ? DecodeResult<BvlcMessage>.Ok(Result((BvlcResultCode)BinaryPrimitives.ReadUInt16BigEndian(b)))
                    : NeedLength(2);

            case BvlcFunction.WriteBroadcastDistributionTable or BvlcFunction.ReadBroadcastDistributionTableAck:
                if (b.Length % 10 != 0)
                {
                    return NeedMultiple(10);
                }

                var bdt = new List<BdtEntry>();
                for (var i = 0; i < b.Length; i += 10)
                {
                    bdt.Add(new BdtEntry(BipAddress.FromMac(b.Slice(i, 6)), BinaryPrimitives.ReadUInt32BigEndian(b[(i + 6)..])));
                }

                return DecodeResult<BvlcMessage>.Ok(new BvlcMessage(function) { BroadcastDistributionTable = bdt });

            case BvlcFunction.ReadForeignDeviceTableAck:
                if (b.Length % 10 != 0)
                {
                    return NeedMultiple(10);
                }

                var fdt = new List<FdtEntry>();
                for (var i = 0; i < b.Length; i += 10)
                {
                    fdt.Add(new FdtEntry(BipAddress.FromMac(b.Slice(i, 6)), BinaryPrimitives.ReadUInt16BigEndian(b[(i + 6)..]), BinaryPrimitives.ReadUInt16BigEndian(b[(i + 8)..])));
                }

                return DecodeResult<BvlcMessage>.Ok(new BvlcMessage(function) { ForeignDeviceTable = fdt });

            case BvlcFunction.ReadBroadcastDistributionTable or BvlcFunction.ReadForeignDeviceTable:
                return b.Length == 0 ? DecodeResult<BvlcMessage>.Ok(new BvlcMessage(function)) : NeedLength(0);

            case BvlcFunction.RegisterForeignDevice:
                return b.Length == 2
                    ? DecodeResult<BvlcMessage>.Ok(RegisterForeignDevice(BinaryPrimitives.ReadUInt16BigEndian(b)))
                    : NeedLength(2);

            case BvlcFunction.DeleteForeignDeviceTableEntry:
                return b.Length == 6
                    ? DecodeResult<BvlcMessage>.Ok(new BvlcMessage(function) { Address = BipAddress.FromMac(b) })
                    : NeedLength(6);

            case BvlcFunction.ForwardedNpdu:
                if (b.Length < 6)
                {
                    return DecodeResult<BvlcMessage>.Fail(at, $"Forwarded-NPDU needs a 6-octet original source, got {b.Length} octets");
                }

                return DecodeResult<BvlcMessage>.Ok(Forwarded(BipAddress.FromMac(b[..6]), body[6..]) with { NpduOffset = at + 6 });

            case BvlcFunction.DistributeBroadcastToNetwork or BvlcFunction.OriginalUnicastNpdu or BvlcFunction.OriginalBroadcastNpdu or BvlcFunction.SecureBvll:
                return DecodeResult<BvlcMessage>.Ok(new BvlcMessage(function) { Npdu = body, NpduOffset = at });

            default:
                return DecodeResult<BvlcMessage>.Fail(baseOffset + 1, $"unknown BVLC function 0x{(byte)function:X2}");
        }
    }

    public override string ToString() => Function switch
    {
        BvlcFunction.Result => $"BVLC-Result {ResultCode}",
        BvlcFunction.ForwardedNpdu => $"Forwarded-NPDU from {Address} ({Npdu.Length} octets)",
        BvlcFunction.RegisterForeignDevice => $"Register-Foreign-Device TTL {TimeToLive} s",
        _ when CarriesNpdu => $"{Function} ({Npdu.Length} octets)",
        _ => Function.ToString(),
    };
}
