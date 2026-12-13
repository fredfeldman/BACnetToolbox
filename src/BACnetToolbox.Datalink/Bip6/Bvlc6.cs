using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Datalink.Bip6;

/// <summary>BVLC function codes for BACnet/IPv6 (BVLC type 0x82) [135 Annex U.2].</summary>
public enum Bvlc6Function : byte
{
    Result = 0x00,
    OriginalUnicastNpdu = 0x01,
    OriginalBroadcastNpdu = 0x02,
    AddressResolution = 0x03,
    ForwardedAddressResolution = 0x04,
    AddressResolutionAck = 0x05,
    VirtualAddressResolution = 0x06,
    VirtualAddressResolutionAck = 0x07,
    ForwardedNpdu = 0x08,
    RegisterForeignDevice = 0x09,
    DeleteForeignDeviceTableEntry = 0x0A,
    SecureBvll = 0x0B,
    DistributeBroadcastToNetwork = 0x0C,
}

/// <summary>BVLC-Result codes for BACnet/IPv6 [135 Annex U.2.1].</summary>
public enum Bvlc6ResultCode : ushort
{
    Successful = 0x0000,
    AddressResolutionNak = 0x0030,
    VirtualAddressResolutionNak = 0x0060,
    RegisterForeignDeviceNak = 0x0090,
    DeleteForeignDeviceTableEntryNak = 0x00A0,
    DistributeBroadcastToNetworkNak = 0x00C0,
}

/// <summary>
/// A BACnet/IPv6 virtual address: 3 octets, unique on the BACnet network [135 Annex U.5]. It is what the
/// network layer sees as the MAC; the port maps it to an IPv6 address and UDP port.
/// </summary>
public readonly record struct Vmac6(int Value)
{
    public const int Length = 3;

    public static Vmac6 FromMac(ReadOnlySpan<byte> mac) =>
        mac.Length == Length ? new Vmac6((mac[0] << 16) | (mac[1] << 8) | mac[2]) : throw new ArgumentException($"A B/IPv6 VMAC needs 3 octets, got {mac.Length}.", nameof(mac));

    /// <summary>The usual choice: the device instance (22 bits fit in 3 octets).</summary>
    public static Vmac6 FromInstance(uint instance) => new((int)(instance & 0x3F_FFFF));

    public static Vmac6 Random() => new(System.Security.Cryptography.RandomNumberGenerator.GetInt32(0x40_0000, 0xFF_FFFF));

    /// <summary>Six hex digits, e.g. "0003E9" or "00:03:E9".</summary>
    public static Vmac6 Parse(string text) => FromMac(Convert.FromHexString(text.Replace(":", "", StringComparison.Ordinal)));

    public byte[] ToMac() => [(byte)(Value >> 16), (byte)(Value >> 8), (byte)Value];

    public void Write(Span<byte> to)
    {
        to[0] = (byte)(Value >> 16);
        to[1] = (byte)(Value >> 8);
        to[2] = (byte)Value;
    }

    public override string ToString() => Value.ToString("X6", System.Globalization.CultureInfo.InvariantCulture);
}

/// <summary>A B/IPv6 address: IPv6 address and UDP port, 18 octets on the wire [135 Annex U.1].</summary>
public readonly record struct Bip6Address(UInt128 Ip, ushort Port)
{
    public const int Length = 18;

    public static Bip6Address From(IPEndPoint ep)
    {
        var address = ep.Address.AddressFamily == AddressFamily.InterNetworkV6 ? ep.Address : ep.Address.MapToIPv6();
        return new Bip6Address(BinaryPrimitives.ReadUInt128BigEndian(address.GetAddressBytes()), (ushort)ep.Port);
    }

    public static Bip6Address Read(ReadOnlySpan<byte> b) =>
        b.Length >= Length ? new Bip6Address(BinaryPrimitives.ReadUInt128BigEndian(b), BinaryPrimitives.ReadUInt16BigEndian(b[16..])) : throw new ArgumentException("B/IPv6 address needs 18 octets.", nameof(b));

    public void Write(Span<byte> to)
    {
        BinaryPrimitives.WriteUInt128BigEndian(to, Ip);
        BinaryPrimitives.WriteUInt16BigEndian(to[16..], Port);
    }

    public IPEndPoint ToEndPoint()
    {
        Span<byte> b = stackalloc byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(b, Ip);
        return new IPEndPoint(new IPAddress(b), Port);
    }

    public override string ToString() => ToEndPoint().ToString();
}

/// <summary>
/// A BVLL message for BACnet/IPv6 [135 Annex U.2]. Every message carries the sender's VMAC; the other
/// fields are set by function.
/// </summary>
public sealed record Bvlc6Message(Bvlc6Function Function, Vmac6 Source)
{
    public const byte TypeIPv6 = 0x82;
    public const int HeaderLength = 4;
    public const int MaxNpduLength = 1497;

    /// <summary>All-BACnet-nodes multicast groups [135 Annex U.3]: link-local FF02::BAC0, site-local FF05::BAC0.</summary>
    public static IPAddress LinkLocalGroup { get; } = IPAddress.Parse("ff02::bac0");

    public static IPAddress SiteLocalGroup { get; } = IPAddress.Parse("ff05::bac0");

    public Bvlc6ResultCode? ResultCode { get; init; }

    /// <summary>Destination VMAC (unicast, ACKs) or target VMAC (address resolution).</summary>
    public Vmac6? Destination { get; init; }

    /// <summary>Original source of a Forwarded-NPDU / Forwarded-Address-Resolution, or the FDT entry to delete.</summary>
    public Bip6Address? Address { get; init; }

    public ushort? TimeToLive { get; init; }

    public ReadOnlyMemory<byte> Npdu { get; init; }

    public int NpduOffset { get; init; }

    public bool CarriesNpdu => Function is Bvlc6Function.OriginalUnicastNpdu or Bvlc6Function.OriginalBroadcastNpdu
        or Bvlc6Function.ForwardedNpdu or Bvlc6Function.DistributeBroadcastToNetwork;

    public static Bvlc6Message Unicast(Vmac6 source, Vmac6 destination, ReadOnlyMemory<byte> npdu) => new(Bvlc6Function.OriginalUnicastNpdu, source) { Destination = destination, Npdu = npdu };

    public static Bvlc6Message Broadcast(Vmac6 source, ReadOnlyMemory<byte> npdu) => new(Bvlc6Function.OriginalBroadcastNpdu, source) { Npdu = npdu };

    public static Bvlc6Message Resolve(Vmac6 source, Vmac6 target) => new(Bvlc6Function.AddressResolution, source) { Destination = target };

    public static Bvlc6Message ResolveAck(Vmac6 source, Vmac6 destination) => new(Bvlc6Function.AddressResolutionAck, source) { Destination = destination };

    public static Bvlc6Message VirtualResolve(Vmac6 source) => new(Bvlc6Function.VirtualAddressResolution, source);

    public static Bvlc6Message VirtualResolveAck(Vmac6 source, Vmac6 destination) => new(Bvlc6Function.VirtualAddressResolutionAck, source) { Destination = destination };

    public static Bvlc6Message Result(Vmac6 source, Bvlc6ResultCode code) => new(Bvlc6Function.Result, source) { ResultCode = code };

    /// <summary>Forwarded-NPDU: the original source's VMAC and B/IPv6 address travel with the NPDU.</summary>
    public static Bvlc6Message Forwarded(Vmac6 originalSource, Bip6Address originalAddress, ReadOnlyMemory<byte> npdu) => new(Bvlc6Function.ForwardedNpdu, originalSource) { Address = originalAddress, Npdu = npdu };

    /// <summary>Forwarded-Address-Resolution: the target answers the original source at its B/IPv6 address.</summary>
    public static Bvlc6Message ForwardedResolve(Vmac6 originalSource, Vmac6 target, Bip6Address originalAddress) => new(Bvlc6Function.ForwardedAddressResolution, originalSource) { Destination = target, Address = originalAddress };

    public static Bvlc6Message RegisterForeignDevice(Vmac6 source, ushort ttlSeconds) => new(Bvlc6Function.RegisterForeignDevice, source) { TimeToLive = ttlSeconds };

    public static Bvlc6Message DeleteForeignDeviceEntry(Vmac6 source, Bip6Address entry) => new(Bvlc6Function.DeleteForeignDeviceTableEntry, source) { Address = entry };

    public static Bvlc6Message DistributeBroadcast(Vmac6 source, ReadOnlyMemory<byte> npdu) => new(Bvlc6Function.DistributeBroadcastToNetwork, source) { Npdu = npdu };

    public byte[] Encode()
    {
        var size = HeaderLength + Vmac6.Length + Function switch
        {
            Bvlc6Function.Result => 2,
            Bvlc6Function.OriginalUnicastNpdu => 3 + Npdu.Length,
            Bvlc6Function.OriginalBroadcastNpdu or Bvlc6Function.DistributeBroadcastToNetwork or Bvlc6Function.SecureBvll => Npdu.Length,
            Bvlc6Function.AddressResolution or Bvlc6Function.AddressResolutionAck or Bvlc6Function.VirtualAddressResolutionAck => 3,
            Bvlc6Function.ForwardedAddressResolution => 3 + Bip6Address.Length,
            Bvlc6Function.VirtualAddressResolution => 0,
            Bvlc6Function.ForwardedNpdu => Bip6Address.Length + Npdu.Length,
            Bvlc6Function.RegisterForeignDevice => 2,
            Bvlc6Function.DeleteForeignDeviceTableEntry => Bip6Address.Length,
            _ => throw new InvalidOperationException($"Cannot encode {Function}."),
        };
        var o = new byte[size];
        o[0] = TypeIPv6;
        o[1] = (byte)Function;
        BinaryPrimitives.WriteUInt16BigEndian(o.AsSpan(2), (ushort)size);
        Source.Write(o.AsSpan(4));
        var at = HeaderLength + Vmac6.Length;
        Vmac6 Need() => Destination ?? throw new InvalidOperationException($"{Function} needs a destination VMAC.");
        switch (Function)
        {
            case Bvlc6Function.Result:
                BinaryPrimitives.WriteUInt16BigEndian(o.AsSpan(at), (ushort)(ResultCode ?? Bvlc6ResultCode.Successful));
                break;
            case Bvlc6Function.OriginalUnicastNpdu:
                Need().Write(o.AsSpan(at));
                Npdu.Span.CopyTo(o.AsSpan(at + 3));
                break;
            case Bvlc6Function.OriginalBroadcastNpdu or Bvlc6Function.DistributeBroadcastToNetwork or Bvlc6Function.SecureBvll:
                Npdu.Span.CopyTo(o.AsSpan(at));
                break;
            case Bvlc6Function.AddressResolution or Bvlc6Function.AddressResolutionAck or Bvlc6Function.VirtualAddressResolutionAck:
                Need().Write(o.AsSpan(at));
                break;
            case Bvlc6Function.ForwardedAddressResolution:
                Need().Write(o.AsSpan(at));
                (Address ?? throw new InvalidOperationException("Forwarded-Address-Resolution needs the original source.")).Write(o.AsSpan(at + 3));
                break;
            case Bvlc6Function.ForwardedNpdu:
                (Address ?? throw new InvalidOperationException("Forwarded-NPDU needs the original source.")).Write(o.AsSpan(at));
                Npdu.Span.CopyTo(o.AsSpan(at + Bip6Address.Length));
                break;
            case Bvlc6Function.RegisterForeignDevice:
                BinaryPrimitives.WriteUInt16BigEndian(o.AsSpan(at), TimeToLive ?? throw new InvalidOperationException("Register-Foreign-Device needs a TTL."));
                break;
            case Bvlc6Function.DeleteForeignDeviceTableEntry:
                (Address ?? throw new InvalidOperationException("Delete-FDT-Entry needs an address.")).Write(o.AsSpan(at));
                break;
        }

        return o;
    }

    public static DecodeResult<Bvlc6Message> Decode(ReadOnlyMemory<byte> datagram, int baseOffset = 0)
    {
        var d = datagram.Span;
        if (d.Length < HeaderLength + Vmac6.Length)
        {
            return DecodeResult<Bvlc6Message>.Fail(baseOffset, $"BVLL6 header needs 7 octets, got {d.Length}");
        }

        if (d[0] != TypeIPv6)
        {
            return DecodeResult<Bvlc6Message>.Fail(baseOffset, d[0] == 0x81 ? "BVLC type 0x81 is BACnet/IPv4, not IPv6" : $"BVLC type 0x{d[0]:X2} is not 0x82 (BACnet/IPv6)");
        }

        var function = (Bvlc6Function)d[1];
        int length = BinaryPrimitives.ReadUInt16BigEndian(d[2..]);
        if (length != d.Length)
        {
            return DecodeResult<Bvlc6Message>.Fail(baseOffset + 2, $"BVLC length {length} but the datagram has {d.Length} octets");
        }

        var source = Vmac6.FromMac(d.Slice(4, 3));
        var at = HeaderLength + Vmac6.Length;
        var b = d[at..];
        var abs = baseOffset + at;
        var m = new Bvlc6Message(function, source);

        var bodyLength = b.Length;
        DecodeResult<Bvlc6Message> Exactly(int n, Func<Bvlc6Message> make) =>
            bodyLength == n ? DecodeResult<Bvlc6Message>.Ok(make()) : DecodeResult<Bvlc6Message>.Fail(abs, $"{function} body must be {n} octets after the source VMAC, got {bodyLength}");

        switch (function)
        {
            case Bvlc6Function.Result:
                var code = b.Length == 2 ? (Bvlc6ResultCode)BinaryPrimitives.ReadUInt16BigEndian(b) : default;
                return Exactly(2, () => m with { ResultCode = code });
            case Bvlc6Function.OriginalUnicastNpdu:
                if (b.Length < 3)
                {
                    return DecodeResult<Bvlc6Message>.Fail(abs, "Original-Unicast-NPDU needs a destination VMAC");
                }

                return DecodeResult<Bvlc6Message>.Ok(m with { Destination = Vmac6.FromMac(b[..3]), Npdu = datagram[(at + 3)..], NpduOffset = abs + 3 });
            case Bvlc6Function.OriginalBroadcastNpdu or Bvlc6Function.DistributeBroadcastToNetwork or Bvlc6Function.SecureBvll:
                return DecodeResult<Bvlc6Message>.Ok(m with { Npdu = datagram[at..], NpduOffset = abs });
            case Bvlc6Function.AddressResolution or Bvlc6Function.AddressResolutionAck or Bvlc6Function.VirtualAddressResolutionAck:
                var target = b.Length == 3 ? Vmac6.FromMac(b) : default;
                return Exactly(3, () => m with { Destination = target });
            case Bvlc6Function.ForwardedAddressResolution:
                if (b.Length != 3 + Bip6Address.Length)
                {
                    return DecodeResult<Bvlc6Message>.Fail(abs, $"Forwarded-Address-Resolution body must be 21 octets, got {b.Length}");
                }

                return DecodeResult<Bvlc6Message>.Ok(m with { Destination = Vmac6.FromMac(b[..3]), Address = Bip6Address.Read(b[3..]) });
            case Bvlc6Function.VirtualAddressResolution:
                return Exactly(0, () => m);
            case Bvlc6Function.ForwardedNpdu:
                if (b.Length < Bip6Address.Length)
                {
                    return DecodeResult<Bvlc6Message>.Fail(abs, "Forwarded-NPDU needs an 18-octet original source address");
                }

                return DecodeResult<Bvlc6Message>.Ok(m with { Address = Bip6Address.Read(b), Npdu = datagram[(at + Bip6Address.Length)..], NpduOffset = abs + Bip6Address.Length });
            case Bvlc6Function.RegisterForeignDevice:
                var ttl = b.Length == 2 ? BinaryPrimitives.ReadUInt16BigEndian(b) : (ushort)0;
                return Exactly(2, () => m with { TimeToLive = ttl });
            case Bvlc6Function.DeleteForeignDeviceTableEntry:
                if (b.Length != Bip6Address.Length)
                {
                    return DecodeResult<Bvlc6Message>.Fail(abs, $"Delete-FDT-Entry body must be 18 octets, got {b.Length}");
                }

                return DecodeResult<Bvlc6Message>.Ok(m with { Address = Bip6Address.Read(b) });
            default:
                return DecodeResult<Bvlc6Message>.Fail(baseOffset + 1, $"unknown BVLC6 function 0x{(byte)function:X2}");
        }
    }

    public override string ToString() => Function switch
    {
        Bvlc6Function.Result => $"BVLC-Result {ResultCode} from {Source}",
        Bvlc6Function.OriginalUnicastNpdu => $"Original-Unicast-NPDU {Source} → {Destination} ({Npdu.Length} octets)",
        Bvlc6Function.ForwardedNpdu => $"Forwarded-NPDU from {Source} at {Address} ({Npdu.Length} octets)",
        Bvlc6Function.AddressResolution or Bvlc6Function.AddressResolutionAck or Bvlc6Function.VirtualAddressResolutionAck => $"{Function} {Source} → {Destination}",
        _ when CarriesNpdu => $"{Function} from {Source} ({Npdu.Length} octets)",
        _ => $"{Function} from {Source}",
    };
}
