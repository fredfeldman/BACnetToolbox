using System.Buffers.Binary;
using System.Text;

namespace BACnetToolbox.Project.Capture;

/// <summary>Link types used by the tool [tcpdump.org/linktypes.html].</summary>
public static class LinkTypes
{
    /// <summary>LINKTYPE_BACNET_MS_TP: the MS/TP frame from the preamble on, CRCs included.</summary>
    public const ushort BacnetMsTp = 165;

    /// <summary>LINKTYPE_ETHERNET, for B/IP captures.</summary>
    public const ushort Ethernet = 1;
}

/// <summary>Packet flags [pcapng epb_flags]: direction and link-layer errors.</summary>
[Flags]
public enum PacketMarks : uint
{
    None = 0,
    Inbound = 1,
    Outbound = 2,
    CrcError = 1u << 24,
    PacketTooLong = 1u << 25,
    PacketTooShort = 1u << 26,
    SymbolError = 1u << 31,
}

/// <summary>One packet read from or written to a capture file.</summary>
public sealed record CapturedPacket(DateTime TimestampUtc, byte[] Data, ushort LinkType, PacketMarks Flags = PacketMarks.None, string? Comment = null, int Interface = 0);

/// <summary>
/// PCAPNG writer [draft-ietf-opsawg-pcapng]: one section, one interface, Enhanced Packet Blocks with
/// nanosecond timestamps. Each packet is flushed so Wireshark can follow a live capture through a pipe.
/// </summary>
public sealed class PcapNgWriter : IPacketWriter
{
    private const uint SectionHeaderBlock = 0x0A0D0D0A;
    private const uint InterfaceDescriptionBlock = 0x00000001;
    private const uint EnhancedPacketBlock = 0x00000006;
    private const uint ByteOrderMagic = 0x1A2B3C4D;

    private readonly Stream _stream;
    private readonly bool _leaveOpen;

    public PcapNgWriter(Stream stream, ushort linkType, string interfaceName, string? description = null, ulong? bitsPerSecond = null, bool leaveOpen = false)
    {
        _stream = stream;
        _leaveOpen = leaveOpen;
        LinkType = linkType;
        Write(SectionHeaderBlock, body =>
        {
            Put32(body, ByteOrderMagic);
            Put16(body, 1);
            Put16(body, 0);
            Put64(body, ulong.MaxValue); // section length unknown
            Option(body, 4, Encoding.UTF8.GetBytes("BACnet Tool Box")); // shb_userappl
            EndOptions(body);
        });
        Write(InterfaceDescriptionBlock, body =>
        {
            Put16(body, linkType);
            Put16(body, 0);
            Put32(body, 0); // no snap length limit
            Option(body, 2, Encoding.UTF8.GetBytes(interfaceName)); // if_name
            if (description is not null)
            {
                Option(body, 3, Encoding.UTF8.GetBytes(description)); // if_description
            }

            if (bitsPerSecond is { } speed)
            {
                var b = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(b, speed);
                Option(body, 8, b); // if_speed
            }

            Option(body, 9, [9]); // if_tsresol: 10^-9 s
            EndOptions(body);
        });
        _stream.Flush();
    }

    public ushort LinkType { get; }

    public long Packets { get; private set; }

    public static PcapNgWriter Create(string path, ushort linkType, string interfaceName, string? description = null, ulong? bitsPerSecond = null) =>
        new(new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read), linkType, interfaceName, description, bitsPerSecond);

    public void WritePacket(DateTime timestampUtc, ReadOnlySpan<byte> data, PacketMarks flags = PacketMarks.Inbound, string? comment = null)
    {
        var ns = (ulong)(timestampUtc - DateTime.UnixEpoch).Ticks * 100;
        var copy = data.ToArray();
        Write(EnhancedPacketBlock, body =>
        {
            Put32(body, 0);
            Put32(body, (uint)(ns >> 32));
            Put32(body, (uint)ns);
            Put32(body, (uint)copy.Length);
            Put32(body, (uint)copy.Length);
            body.Write(copy);
            Pad(body, copy.Length);
            if (comment is not null || flags != PacketMarks.None)
            {
                if (comment is not null)
                {
                    Option(body, 1, Encoding.UTF8.GetBytes(comment)); // opt_comment
                }

                if (flags != PacketMarks.None)
                {
                    var f = new byte[4];
                    BinaryPrimitives.WriteUInt32LittleEndian(f, (uint)flags);
                    Option(body, 2, f); // epb_flags
                }

                EndOptions(body);
            }
        });
        Packets++;
        _stream.Flush();
    }

    private void Write(uint type, Action<MemoryStream> fill)
    {
        using var body = new MemoryStream();
        fill(body);
        var total = (uint)(12 + body.Length);
        Span<byte> head = stackalloc byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(head, type);
        BinaryPrimitives.WriteUInt32LittleEndian(head[4..], total);
        _stream.Write(head);
        body.Position = 0;
        body.CopyTo(_stream);
        _stream.Write(head[4..]);
    }

    private static void Option(MemoryStream body, ushort code, byte[] value)
    {
        Put16(body, code);
        Put16(body, (ushort)value.Length);
        body.Write(value);
        Pad(body, value.Length);
    }

    private static void EndOptions(MemoryStream body) => Put32(body, 0);

    private static void Pad(MemoryStream body, int length)
    {
        for (var i = length; i % 4 != 0; i++)
        {
            body.WriteByte(0);
        }
    }

    private static void Put16(MemoryStream s, ushort v)
    {
        Span<byte> b = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(b, v);
        s.Write(b);
    }

    private static void Put32(MemoryStream s, uint v)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(b, v);
        s.Write(b);
    }

    private static void Put64(MemoryStream s, ulong v)
    {
        Span<byte> b = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(b, v);
        s.Write(b);
    }

    public void Dispose()
    {
        if (!_leaveOpen)
        {
            _stream.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (!_leaveOpen)
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
    }
}

/// <summary>Reads PCAPNG (any byte order, several interfaces) and classic libpcap files.</summary>
public static class CaptureReader
{
    /// <summary>Largest block or packet record accepted; anything bigger is treated as corruption.</summary>
    private const uint MaxBlockLength = 16 * 1024 * 1024;

    public static IEnumerable<CapturedPacket> Read(string path)
    {
        using var stream = File.OpenRead(path);
        foreach (var p in Read(stream))
        {
            yield return p;
        }
    }

    public static IEnumerable<CapturedPacket> Read(Stream stream)
    {
        var head = new byte[4];
        if (stream.ReadAtLeast(head, 4, throwOnEndOfStream: false) < 4)
        {
            yield break;
        }

        var magic = BinaryPrimitives.ReadUInt32LittleEndian(head);
        var packets = magic == 0x0A0D0D0A ? ReadPcapNg(stream, head) : ReadPcap(stream, head);
        foreach (var p in packets)
        {
            yield return p;
        }
    }

    private sealed record Interface(ushort LinkType, ulong UnitsPerSecond);

    private static IEnumerable<CapturedPacket> ReadPcapNg(Stream stream, byte[] firstType)
    {
        var bigEndian = false;
        var interfaces = new List<Interface>();
        var typeBytes = firstType;
        while (true)
        {
            var lenBytes = new byte[4];
            if (stream.ReadAtLeast(lenBytes, 4, throwOnEndOfStream: false) < 4)
            {
                yield break;
            }

            var type = BinaryPrimitives.ReadUInt32LittleEndian(typeBytes);
            if (type == 0x0A0D0D0A)
            {
                // Byte order comes from the section header's magic, which follows the length.
                var bom = new byte[4];
                stream.ReadExactly(bom);
                bigEndian = BinaryPrimitives.ReadUInt32LittleEndian(bom) != 0x1A2B3C4D;
                var sectionLength = U32(lenBytes, bigEndian);
                if (sectionLength < 28 || sectionLength > MaxBlockLength || sectionLength % 4 != 0)
                {
                    throw new InvalidDataException($"PCAPNG section header of {sectionLength} octets.");
                }

                var rest = new byte[sectionLength - 12];
                stream.ReadExactly(rest);
                interfaces.Clear();
            }
            else
            {
                if (bigEndian)
                {
                    type = BinaryPrimitives.ReadUInt32BigEndian(typeBytes);
                }

                var total = U32(lenBytes, bigEndian);
                if (total < 12 || total > MaxBlockLength || total % 4 != 0)
                {
                    throw new InvalidDataException($"PCAPNG block of {total} octets.");
                }

                var body = new byte[total - 12];
                stream.ReadExactly(body);
                stream.ReadExactly(new byte[4]);
                switch (type)
                {
                    case 1:
                        interfaces.Add(ParseInterface(body, bigEndian));
                        break;
                    case 6:
                        yield return ParseEnhanced(body, bigEndian, interfaces);
                        break;
                    case 3 when interfaces.Count > 0 && body.Length >= 4:
                        var len = (int)U32(body, bigEndian);
                        yield return new CapturedPacket(DateTime.UnixEpoch, body.AsSpan(4, Math.Min(len, body.Length - 4)).ToArray(), interfaces[0].LinkType);
                        break;
                }
            }

            typeBytes = new byte[4];
            if (stream.ReadAtLeast(typeBytes, 4, throwOnEndOfStream: false) < 4)
            {
                yield break;
            }
        }
    }

    private static Interface ParseInterface(byte[] body, bool be)
    {
        if (body.Length < 8)
        {
            throw new InvalidDataException($"PCAPNG interface block body of {body.Length} octets.");
        }

        var linkType = U16(body, be);
        ulong units = 1_000_000;
        foreach (var (code, value) in Options(body.AsSpan(8).ToArray(), be))
        {
            if (code == 9 && value.Length >= 1)
            {
                var r = value[0];
                units = (r & 0x80) != 0 ? 1UL << (r & 0x7F) : (ulong)Math.Pow(10, r);
            }
        }

        return new Interface(linkType, units);
    }

    private static CapturedPacket ParseEnhanced(byte[] body, bool be, List<Interface> interfaces)
    {
        var id = (int)U32(body, be);
        var ts = ((ulong)U32(body.AsSpan(4), be) << 32) | U32(body.AsSpan(8), be);
        if (body.Length < 20)
        {
            throw new InvalidDataException($"PCAPNG packet block body of {body.Length} octets.");
        }

        var capturedLength = U32(body.AsSpan(12), be);
        if (capturedLength > body.Length - 20)
        {
            throw new InvalidDataException($"PCAPNG packet claims {capturedLength} octets but its block holds {body.Length - 20}.");
        }

        var captured = (int)capturedLength;
        var data = body.AsSpan(20, captured).ToArray();
        var iface = id < interfaces.Count ? interfaces[id] : new Interface(0, 1_000_000);
        var flags = PacketMarks.None;
        string? comment = null;
        var optionsStart = 20 + ((captured + 3) & ~3);
        if (optionsStart < body.Length)
        {
            foreach (var (code, value) in Options(body.AsSpan(optionsStart).ToArray(), be))
            {
                if (code == 1)
                {
                    comment = Encoding.UTF8.GetString(value);
                }
                else if (code == 2 && value.Length == 4)
                {
                    flags = (PacketMarks)U32(value, be);
                }
            }
        }

        var ticks = (long)(ts / iface.UnitsPerSecond * TimeSpan.TicksPerSecond) + (long)(ts % iface.UnitsPerSecond * (double)TimeSpan.TicksPerSecond / iface.UnitsPerSecond);
        return new CapturedPacket(DateTime.UnixEpoch.AddTicks(ticks), data, iface.LinkType, flags, comment, id);
    }

    private static IEnumerable<(ushort Code, byte[] Value)> Options(byte[] options, bool be)
    {
        var i = 0;
        while (i + 4 <= options.Length)
        {
            var code = U16(options.AsSpan(i), be);
            var len = U16(options.AsSpan(i + 2), be);
            if (code == 0 || i + 4 + len > options.Length)
            {
                yield break;
            }

            yield return (code, options.AsSpan(i + 4, len).ToArray());
            i += 4 + ((len + 3) & ~3);
        }
    }

    private static IEnumerable<CapturedPacket> ReadPcap(Stream stream, byte[] magicBytes)
    {
        var magic = BinaryPrimitives.ReadUInt32LittleEndian(magicBytes);
        var (be, nanos) = magic switch
        {
            0xA1B2C3D4 => (false, false),
            0xA1B23C4D => (false, true),
            0xD4C3B2A1 => (true, false),
            0x4D3CB2A1 => (true, true),
            _ => throw new InvalidDataException($"Not a pcap or pcapng file (magic {magic:X8})."),
        };
        var header = new byte[20];
        stream.ReadExactly(header);
        var linkType = (ushort)U32(header.AsSpan(16), be);
        var record = new byte[16];
        while (stream.ReadAtLeast(record, 16, throwOnEndOfStream: false) == 16)
        {
            var seconds = U32(record, be);
            var fraction = U32(record.AsSpan(4), be);
            var length = U32(record.AsSpan(8), be);
            if (length > MaxBlockLength)
            {
                throw new InvalidDataException($"pcap record of {length} octets.");
            }

            var data = new byte[length];
            stream.ReadExactly(data);
            var ticks = (seconds * TimeSpan.TicksPerSecond) + (nanos ? fraction / 100 : fraction * 10L);
            yield return new CapturedPacket(DateTime.UnixEpoch.AddTicks(ticks), data, linkType);
        }
    }

    private static uint U32(ReadOnlySpan<byte> b, bool be) => be ? BinaryPrimitives.ReadUInt32BigEndian(b) : BinaryPrimitives.ReadUInt32LittleEndian(b);

    private static ushort U16(ReadOnlySpan<byte> b, bool be) => be ? BinaryPrimitives.ReadUInt16BigEndian(b) : BinaryPrimitives.ReadUInt16LittleEndian(b);
}
