using System.Buffers.Binary;
using System.Text;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Transport.Agent;

/// <summary>Message types between the toolbox and the remote MS/TP agent.</summary>
public enum AgentMessageType : byte
{
    /// <summary>Client → agent, first message: version, token, mode.</summary>
    Hello = 1,

    /// <summary>Agent → client: accepted; line description and clock anchor.</summary>
    Welcome = 2,

    /// <summary>Agent → client: not accepted (bad token, active mode not allowed or taken); the agent then closes.</summary>
    Refused = 3,

    /// <summary>Agent → client: line octets as read (or as sent by the agent's own node), stamped on the agent.</summary>
    Chunk = 4,

    /// <summary>Client → agent (active mode): an NPDU for the agent's node to send.</summary>
    SendNpdu = 5,

    /// <summary>Agent → client (active mode): an NPDU the agent's node received.</summary>
    Npdu = 6,

    /// <summary>Agent → client: a line of text for the user (token ring events, line trouble).</summary>
    Log = 7,

    /// <summary>Either way: keep-alive; the agent answers with its own.</summary>
    Ping = 8,
}

public enum AgentMode : byte
{
    /// <summary>Listen only: the agent never transmits for this client.</summary>
    Passive = 0,

    /// <summary>The agent's MS/TP master node joins the token ring and carries this client's NPDUs. One client at a time.</summary>
    Active = 1,
}

public sealed record AgentHello(ushort Version, string Token, AgentMode Mode);

/// <param name="AnchorUtcTicks">UTC time of the agent's clock anchor; chunk times are nanoseconds after it.</param>
public sealed record AgentWelcome(ushort Version, string Agent, string Line, int BaudRate, TimestampSource TimestampSource, long AnchorUtcTicks, bool ActiveAllowed, byte Mac, int MaxNpduLength);

/// <param name="Nanoseconds">Agent monotonic time since its anchor.</param>
/// <param name="Sent">The agent's own node put these octets on the line.</param>
public sealed record AgentChunk(long Nanoseconds, Mstp.SerialLineErrors Errors, bool Sent, byte[] Octets);

public sealed record AgentNpdu(byte Mac, bool Broadcast, long Nanoseconds, byte[] Npdu);

/// <summary>
/// The agent wire protocol, inside TLS: each message is a u32 little-endian length (type octet + body), the type
/// octet, then the body. Strings are u16 length + UTF-8. Version 1.
/// </summary>
public static class AgentProtocol
{
    public const ushort Version = 1;

    public const int DefaultPort = 47900;

    /// <summary>Largest message accepted (a chunk of 64 KiB of octets plus headers).</summary>
    public const int MaxMessage = 1 << 17;

    public static async Task WriteAsync(Stream stream, AgentMessageType type, ReadOnlyMemory<byte> body, CancellationToken ct)
    {
        var buffer = new byte[5 + body.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)(1 + body.Length));
        buffer[4] = (byte)type;
        body.Span.CopyTo(buffer.AsSpan(5));
        await stream.WriteAsync(buffer, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <summary>The next message, or null at end of stream.</summary>
    public static async Task<(AgentMessageType Type, byte[] Body)?> ReadAsync(Stream stream, CancellationToken ct)
    {
        var header = new byte[4];
        if (!await FillAsync(stream, header, ct).ConfigureAwait(false))
        {
            return null;
        }

        var length = BinaryPrimitives.ReadUInt32LittleEndian(header);
        if (length is 0 or > MaxMessage)
        {
            throw new InvalidDataException($"Agent message of {length} octets.");
        }

        var message = new byte[length];
        if (!await FillAsync(stream, message, ct).ConfigureAwait(false))
        {
            return null;
        }

        return ((AgentMessageType)message[0], message[1..]);
    }

    private static async Task<bool> FillAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        var read = 0;
        while (read < buffer.Length)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(read), ct).ConfigureAwait(false);
            if (n == 0)
            {
                if (read == 0)
                {
                    return false;
                }

                throw new EndOfStreamException("The agent connection closed mid-message.");
            }

            read += n;
        }

        return true;
    }

    // ---- bodies ---------------------------------------------------------------------------------

    public static byte[] Encode(AgentHello h)
    {
        var w = new Writer();
        w.U16(h.Version);
        w.Str(h.Token);
        w.U8((byte)h.Mode);
        return w.ToArray();
    }

    public static AgentHello DecodeHello(byte[] body)
    {
        var r = new Reader(body);
        return new AgentHello(r.U16(), r.Str(), (AgentMode)r.U8());
    }

    public static byte[] Encode(AgentWelcome m)
    {
        var w = new Writer();
        w.U16(m.Version);
        w.Str(m.Agent);
        w.Str(m.Line);
        w.I32(m.BaudRate);
        w.U8((byte)m.TimestampSource);
        w.I64(m.AnchorUtcTicks);
        w.U8(m.ActiveAllowed ? (byte)1 : (byte)0);
        w.U8(m.Mac);
        w.I32(m.MaxNpduLength);
        return w.ToArray();
    }

    public static AgentWelcome DecodeWelcome(byte[] body)
    {
        var r = new Reader(body);
        return new AgentWelcome(r.U16(), r.Str(), r.Str(), r.I32(), (TimestampSource)r.U8(), r.I64(), r.U8() != 0, r.U8(), r.I32());
    }

    public static byte[] Encode(AgentChunk c)
    {
        var body = new byte[13 + c.Octets.Length];
        BinaryPrimitives.WriteInt64LittleEndian(body, c.Nanoseconds);
        BinaryPrimitives.WriteInt32LittleEndian(body.AsSpan(8), (int)c.Errors);
        body[12] = c.Sent ? (byte)1 : (byte)0;
        c.Octets.CopyTo(body, 13);
        return body;
    }

    public static AgentChunk DecodeChunk(byte[] body)
    {
        Check(body, 13);
        return new AgentChunk(BinaryPrimitives.ReadInt64LittleEndian(body), (Mstp.SerialLineErrors)BinaryPrimitives.ReadInt32LittleEndian(body.AsSpan(8)), body[12] != 0, body[13..]);
    }

    /// <summary>SendNpdu body: u8 has-destination, u8 destination, NPDU.</summary>
    public static byte[] EncodeSend(byte? destination, ReadOnlySpan<byte> npdu)
    {
        var body = new byte[2 + npdu.Length];
        body[0] = destination is null ? (byte)0 : (byte)1;
        body[1] = destination ?? 0xFF;
        npdu.CopyTo(body.AsSpan(2));
        return body;
    }

    public static (byte? Destination, byte[] Npdu) DecodeSend(byte[] body)
    {
        Check(body, 2);
        return (body[0] != 0 ? body[1] : null, body[2..]);
    }

    public static byte[] Encode(AgentNpdu n)
    {
        var body = new byte[10 + n.Npdu.Length];
        body[0] = n.Mac;
        body[1] = n.Broadcast ? (byte)1 : (byte)0;
        BinaryPrimitives.WriteInt64LittleEndian(body.AsSpan(2), n.Nanoseconds);
        n.Npdu.CopyTo(body, 10);
        return body;
    }

    public static AgentNpdu DecodeNpdu(byte[] body)
    {
        Check(body, 10);
        return new AgentNpdu(body[0], body[1] != 0, BinaryPrimitives.ReadInt64LittleEndian(body.AsSpan(2)), body[10..]);
    }

    public static byte[] EncodeText(string text) => Encoding.UTF8.GetBytes(text);

    public static string DecodeText(byte[] body) => Encoding.UTF8.GetString(body);

    private static void Check(byte[] body, int length)
    {
        if (body.Length < length)
        {
            throw new InvalidDataException($"Agent message body of {body.Length} octets, expected at least {length}.");
        }
    }

    private sealed class Writer
    {
        private readonly List<byte> _s = [];

        public void U8(byte v) => _s.Add(v);

        public void U16(ushort v)
        {
            Span<byte> b = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16LittleEndian(b, v);
            _s.AddRange(b);
        }

        public void I32(int v)
        {
            Span<byte> b = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(b, v);
            _s.AddRange(b);
        }

        public void I64(long v)
        {
            Span<byte> b = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(b, v);
            _s.AddRange(b);
        }

        public void Str(string s)
        {
            var b = Encoding.UTF8.GetBytes(s);
            U16((ushort)b.Length);
            _s.AddRange(b);
        }

        public byte[] ToArray() => _s.ToArray();
    }

    private sealed class Reader(byte[] body)
    {
        private int _at;

        private ReadOnlySpan<byte> Take(int n)
        {
            if (_at + n > body.Length)
            {
                throw new InvalidDataException("Agent message body too short.");
            }

            var s = body.AsSpan(_at, n);
            _at += n;
            return s;
        }

        public byte U8() => Take(1)[0];

        public ushort U16() => BinaryPrimitives.ReadUInt16LittleEndian(Take(2));

        public int I32() => BinaryPrimitives.ReadInt32LittleEndian(Take(4));

        public long I64() => BinaryPrimitives.ReadInt64LittleEndian(Take(8));

        public string Str() => Encoding.UTF8.GetString(Take(U16()));
    }
}
