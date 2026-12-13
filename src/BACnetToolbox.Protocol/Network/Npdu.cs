using System.Buffers.Binary;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Network;

/// <summary>
/// A remote network address from the NPCI: network number plus MAC address [135 §6.2.2].
/// An empty <see cref="Mac"/> means "broadcast on that network"; network 0xFFFF is the global broadcast.
/// </summary>
public sealed record NetworkAddress(ushort Network, byte[] Mac)
{
    public const ushort GlobalBroadcastNetwork = 0xFFFF;

    public bool IsBroadcast => Mac.Length == 0;

    public bool IsGlobalBroadcast => Network == GlobalBroadcastNetwork;

    public bool Equals(NetworkAddress? other) => other is not null && Network == other.Network && Mac.AsSpan().SequenceEqual(other.Mac);

    public override int GetHashCode() => HashCode.Combine(Network, Mac.Length);

    public override string ToString() => IsBroadcast ? $"{Network}:*" : $"{Network}:{Convert.ToHexString(Mac)}";
}

/// <summary>
/// BACnet network-layer PDU [135 §6.2]. <see cref="Payload"/> is the APDU, or the network message
/// data when <see cref="IsNetworkMessage"/> is set. <see cref="Warnings"/> lists header problems that
/// don't stop decoding (reserved bits set, etc.).
/// </summary>
public sealed record Npdu
{
    public const byte ProtocolVersion = 0x01;

    public byte Version { get; init; } = ProtocolVersion;

    public bool IsNetworkMessage { get; init; }

    public bool ExpectingReply { get; init; }

    public NetworkPriority Priority { get; init; }

    public NetworkAddress? Destination { get; init; }

    public NetworkAddress? Source { get; init; }

    /// <summary>Present when <see cref="Destination"/> is present. 255 when a device originates the message.</summary>
    public byte? HopCount { get; init; }

    public NetworkMessageType? MessageType { get; init; }

    /// <summary>Only for proprietary network messages (type ≥ 0x80).</summary>
    public ushort? VendorId { get; init; }

    public ReadOnlyMemory<byte> Payload { get; init; }

    /// <summary>Absolute offset of <see cref="Payload"/> within the decoded buffer.</summary>
    public int PayloadOffset { get; init; }

    public IReadOnlyList<DecodeError> Warnings { get; init; } = [];

    public static DecodeResult<Npdu> Decode(ReadOnlyMemory<byte> data, int baseOffset = 0)
    {
        var s = data.Span;
        var warnings = new List<DecodeError>();
        var i = 0;

        DecodeResult<Npdu> Fail(string reason) => DecodeResult<Npdu>.Fail(baseOffset + i, reason);

        if (s.Length < 2)
        {
            return Fail("NPDU shorter than 2 octets");
        }

        var version = s[i++];
        if (version != ProtocolVersion)
        {
            return DecodeResult<Npdu>.Fail(baseOffset, $"NPDU protocol version {version} (must be 1)");
        }

        var control = s[i++];
        if ((control & 0x40) != 0)
        {
            warnings.Add(new DecodeError(baseOffset + 1, "NPCI control bit 6 is reserved and must be 0"));
        }

        if ((control & 0x10) != 0)
        {
            warnings.Add(new DecodeError(baseOffset + 1, "NPCI control bit 4 is reserved and must be 0"));
        }

        NetworkAddress? dest = null, src = null;
        if ((control & 0x20) != 0)
        {
            if (i + 3 > s.Length)
            {
                return Fail("DNET/DLEN truncated");
            }

            var dnet = BinaryPrimitives.ReadUInt16BigEndian(s[i..]);
            var dlen = s[i + 2];
            i += 3;
            if (i + dlen > s.Length)
            {
                return Fail($"DADR truncated (DLEN={dlen})");
            }

            dest = new NetworkAddress(dnet, s.Slice(i, dlen).ToArray());
            i += dlen;
        }

        if ((control & 0x08) != 0)
        {
            if (i + 3 > s.Length)
            {
                return Fail("SNET/SLEN truncated");
            }

            var snet = BinaryPrimitives.ReadUInt16BigEndian(s[i..]);
            var slen = s[i + 2];
            if (snet == NetworkAddress.GlobalBroadcastNetwork)
            {
                warnings.Add(new DecodeError(baseOffset + i, "SNET 0xFFFF is not allowed"));
            }

            if (slen == 0)
            {
                warnings.Add(new DecodeError(baseOffset + i + 2, "SLEN 0 is not allowed"));
            }

            i += 3;
            if (i + slen > s.Length)
            {
                return Fail($"SADR truncated (SLEN={slen})");
            }

            src = new NetworkAddress(snet, s.Slice(i, slen).ToArray());
            i += slen;
        }

        byte? hop = null;
        if (dest is not null)
        {
            if (i >= s.Length)
            {
                return Fail("hop count missing");
            }

            hop = s[i++];
        }

        NetworkMessageType? type = null;
        ushort? vendor = null;
        if ((control & 0x80) != 0)
        {
            if (i >= s.Length)
            {
                return Fail("network message type missing");
            }

            type = (NetworkMessageType)s[i++];
            if ((byte)type >= 0x80)
            {
                if (i + 2 > s.Length)
                {
                    return Fail("vendor ID of proprietary network message truncated");
                }

                vendor = BinaryPrimitives.ReadUInt16BigEndian(s[i..]);
                i += 2;
            }
        }

        return DecodeResult<Npdu>.Ok(new Npdu
        {
            Version = version,
            IsNetworkMessage = (control & 0x80) != 0,
            ExpectingReply = (control & 0x04) != 0,
            Priority = (NetworkPriority)(control & 0x03),
            Destination = dest,
            Source = src,
            HopCount = hop,
            MessageType = type,
            VendorId = vendor,
            Payload = data[i..],
            PayloadOffset = baseOffset + i,
            Warnings = warnings,
        });
    }

    /// <summary>Encode the NPCI followed by <see cref="Payload"/>.</summary>
    public byte[] Encode()
    {
        var w = new BacnetWriter(16 + Payload.Length);
        var control = (byte)Priority;
        if (IsNetworkMessage)
        {
            control |= 0x80;
        }

        if (Destination is not null)
        {
            control |= 0x20;
        }

        if (Source is not null)
        {
            control |= 0x08;
        }

        if (ExpectingReply)
        {
            control |= 0x04;
        }

        w.WriteByte(Version);
        w.WriteByte(control);
        if (Destination is { } d)
        {
            w.WriteUInt16BigEndian(d.Network);
            w.WriteByte((byte)d.Mac.Length);
            w.WriteBytes(d.Mac);
        }

        if (Source is { } src)
        {
            w.WriteUInt16BigEndian(src.Network);
            w.WriteByte((byte)src.Mac.Length);
            w.WriteBytes(src.Mac);
        }

        if (Destination is not null)
        {
            w.WriteByte(HopCount ?? 255);
        }

        if (IsNetworkMessage)
        {
            var type = MessageType ?? throw new InvalidOperationException("Network message without MessageType.");
            w.WriteByte((byte)type);
            if ((byte)type >= 0x80)
            {
                w.WriteUInt16BigEndian(VendorId ?? throw new InvalidOperationException("Proprietary network message without VendorId."));
            }
        }

        w.WriteBytes(Payload.Span);
        return w.ToArray();
    }
}
