using System.Buffers.Binary;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;

namespace BACnetToolbox.Engine.IpAnalysis;

/// <summary>
/// One BACnet/IP datagram from a capture, decoded as far as it goes: BVLC, then NPDU, then APDU or network
/// message. <see cref="Problem"/> says where decoding stopped, if it did.
/// </summary>
public sealed record BipPacket
{
    public long Number { get; init; }

    public DateTime TimestampUtc { get; init; }

    public required IPEndPoint Source { get; init; }

    public required IPEndPoint Destination { get; init; }

    /// <summary>Ethernet source address, when the link has one (two hosts on one IP show different MACs).</summary>
    public string? SourceMac { get; init; }

    /// <summary>The UDP payload (BVLL message).</summary>
    public required byte[] Payload { get; init; }

    public BvlcMessage? Bvlc { get; init; }

    public Npdu? Npdu { get; init; }

    public Apdu? Apdu { get; init; }

    /// <summary>The datagram was rebuilt from IPv4 fragments.</summary>
    public bool Reassembled { get; init; }

    public string? Problem { get; init; }

    /// <summary>Who sent the NPDU on the IP network: the original source of a Forwarded-NPDU, else the UDP sender.</summary>
    public IPEndPoint Origin => Bvlc is { Function: BvlcFunction.ForwardedNpdu, Address: { } a } ? a.ToEndPoint() : Source;

    /// <summary>
    /// Put on the wire as a broadcast: to 255.255.255.255 or an address ending in .255 (the usual /24 directed
    /// broadcast; other masks are not known from the packet alone).
    /// </summary>
    public bool IsLocalBroadcast => Destination.Address.Equals(IPAddress.Broadcast) || Destination.Address.GetAddressBytes()[3] == 255;

    /// <summary>Sent as a broadcast: Original-Broadcast, Forwarded or Distribute-Broadcast, or to a broadcast IP.</summary>
    public bool IsBroadcast => Bvlc?.Function is BvlcFunction.OriginalBroadcastNpdu or BvlcFunction.ForwardedNpdu or BvlcFunction.DistributeBroadcastToNetwork
        || Destination.Address.Equals(IPAddress.Broadcast) || Destination.Address.GetAddressBytes()[3] == 255;

    /// <summary>Decode a BVLL message from <paramref name="source"/> to <paramref name="destination"/>.</summary>
    public static BipPacket Decode(long number, DateTime timestampUtc, IPEndPoint source, IPEndPoint destination, byte[] payload, string? sourceMac = null, bool reassembled = false)
    {
        var p = new BipPacket { Number = number, TimestampUtc = timestampUtc, Source = source, Destination = destination, Payload = payload, SourceMac = sourceMac, Reassembled = reassembled };
        if (payload.Length > 0 && payload[0] == 0x82)
        {
            return p with { Problem = "BACnet/IPv6 BVLC (not decoded)" };
        }

        var bvlc = BvlcMessage.Decode(payload);
        if (!bvlc.Success)
        {
            return p with { Problem = "BVLC: " + bvlc.Error };
        }

        p = p with { Bvlc = bvlc.Value };
        if (!bvlc.Value!.CarriesNpdu || bvlc.Value.Function == BvlcFunction.SecureBvll)
        {
            return p;
        }

        var npdu = Npdu.Decode(bvlc.Value.Npdu, bvlc.Value.NpduOffset);
        if (!npdu.Success)
        {
            return p with { Problem = "NPDU: " + npdu.Error };
        }

        p = p with { Npdu = npdu.Value };
        if (npdu.Value!.IsNetworkMessage)
        {
            return p;
        }

        var apdu = Apdu.Decode(npdu.Value.Payload, npdu.Value.PayloadOffset);
        return apdu.Success ? p with { Apdu = apdu.Value } : p with { Problem = "APDU: " + apdu.Error };
    }
}

/// <summary>
/// Pulls BACnet/IP datagrams out of captured link-layer frames: Ethernet (with 802.1Q tags), raw IPv4, Linux
/// cooked v1/v2 and null/loopback, then IPv4 (fragments reassembled) and UDP. Any UDP port counts if the
/// payload starts with a BVLC type octet (0x81, or 0x82 for IPv6).
/// </summary>
public sealed class BipPacketReader
{
    public const ushort LinkNull = 0;
    public const ushort LinkEthernet = 1;
    public const ushort LinkRaw = 101;
    public const ushort LinkLinuxSll = 113;
    public const ushort LinkIpv4 = 228;
    public const ushort LinkLinuxSll2 = 276;

    /// <summary>Fragments older than this are dropped.</summary>
    public static readonly TimeSpan FragmentTimeout = TimeSpan.FromSeconds(30);

    private readonly Dictionary<(uint Src, uint Dst, ushort Id), Fragments> _fragments = [];
    private long _number;

    /// <summary>Frames seen (BACnet or not).</summary>
    public long Frames { get; private set; }

    /// <summary>Fragments still waiting for the rest of their datagram.</summary>
    public int PendingFragments => _fragments.Count;

    private sealed class Fragments(DateTime first)
    {
        public DateTime First { get; } = first;

        public SortedDictionary<int, byte[]> Parts { get; } = [];

        public int? TotalLength { get; set; }

    }

    /// <summary>The B/IP packet in one captured frame, or null (not BACnet, or a fragment still incomplete).</summary>
    public BipPacket? Read(DateTime timestampUtc, ushort linkType, ReadOnlySpan<byte> frame)
    {
        Frames++;
        string? mac = null;
        int ip;
        switch (linkType)
        {
            case LinkEthernet:
                if (frame.Length < 14)
                {
                    return null;
                }

                var at = 12;
                var etherType = BinaryPrimitives.ReadUInt16BigEndian(frame[at..]);
                while (etherType is 0x8100 or 0x88A8 && frame.Length >= at + 6)
                {
                    at += 4;
                    etherType = BinaryPrimitives.ReadUInt16BigEndian(frame[at..]);
                }

                if (etherType != 0x0800)
                {
                    return null;
                }

                mac = Convert.ToHexString(frame[6..12]);
                ip = at + 2;
                break;
            case LinkRaw or LinkIpv4:
                ip = 0;
                break;
            case LinkNull:
                ip = 4;
                break;
            case LinkLinuxSll:
                if (frame.Length < 16 || BinaryPrimitives.ReadUInt16BigEndian(frame[14..]) != 0x0800)
                {
                    return null;
                }

                ip = 16;
                break;
            case LinkLinuxSll2:
                if (frame.Length < 20 || BinaryPrimitives.ReadUInt16BigEndian(frame) != 0x0800)
                {
                    return null;
                }

                ip = 20;
                break;
            default:
                return null;
        }

        return ReadIp(timestampUtc, frame[ip..], mac);
    }

    /// <summary>An IPv4 packet (from a raw source such as a remote sniffer).</summary>
    public BipPacket? ReadIp(DateTime timestampUtc, ReadOnlySpan<byte> packet, string? sourceMac = null)
    {
        if (packet.Length < 20 || packet[0] >> 4 != 4 || packet[9] != 17)
        {
            return null;
        }

        var ihl = (packet[0] & 0x0F) * 4;
        var total = Math.Min(BinaryPrimitives.ReadUInt16BigEndian(packet[2..]), packet.Length);
        if (ihl < 20 || total < ihl)
        {
            return null;
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(packet[6..]);
        var moreFragments = (flags & 0x2000) != 0;
        var offset = (flags & 0x1FFF) * 8;
        var src = BinaryPrimitives.ReadUInt32BigEndian(packet[12..]);
        var dst = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);
        ReadOnlySpan<byte> body = packet[ihl..total];
        var reassembled = false;
        byte[]? whole = null;
        if (moreFragments || offset > 0)
        {
            whole = Reassemble(timestampUtc, (src, dst, BinaryPrimitives.ReadUInt16BigEndian(packet[4..])), offset, moreFragments, body);
            if (whole is null)
            {
                return null;
            }

            body = whole;
            reassembled = true;
        }

        if (body.Length < 8)
        {
            return null;
        }

        var srcPort = BinaryPrimitives.ReadUInt16BigEndian(body);
        var dstPort = BinaryPrimitives.ReadUInt16BigEndian(body[2..]);
        var udpLength = Math.Min(BinaryPrimitives.ReadUInt16BigEndian(body[4..]), body.Length);
        if (udpLength < 12 || body[8] is not (0x81 or 0x82))
        {
            return null;
        }

        return BipPacket.Decode(
            ++_number,
            timestampUtc,
            new IPEndPoint(new IPAddress(packet.Slice(12, 4)), srcPort),
            new IPEndPoint(new IPAddress(packet.Slice(16, 4)), dstPort),
            body[8..udpLength].ToArray(),
            sourceMac,
            reassembled);
    }

    private byte[]? Reassemble(DateTime now, (uint, uint, ushort) key, int offset, bool more, ReadOnlySpan<byte> part)
    {
        foreach (var stale in _fragments.Where(f => now - f.Value.First > FragmentTimeout).Select(f => f.Key).ToList())
        {
            _fragments.Remove(stale);
        }

        if (!_fragments.TryGetValue(key, out var f))
        {
            _fragments[key] = f = new Fragments(now);
        }

        f.Parts[offset] = part.ToArray();
        if (!more)
        {
            f.TotalLength = offset + part.Length;
        }

        if (f.TotalLength is not { } length)
        {
            return null;
        }

        var result = new byte[length];
        var have = 0;
        foreach (var (at, bytes) in f.Parts)
        {
            if (at > have)
            {
                return null; // a gap: wait for the missing fragment
            }

            var n = Math.Min(bytes.Length, length - at);
            bytes.AsSpan(0, n).CopyTo(result.AsSpan(at));
            have = Math.Max(have, at + n);
        }

        if (have < length)
        {
            return null;
        }

        _fragments.Remove(key);
        return result;
    }
}
