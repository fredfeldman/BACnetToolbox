using System.Buffers.Binary;
using System.Security.Cryptography;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Datalink.Sc;

/// <summary>BVLC-SC message functions [135 Annex AB.2].</summary>
public enum ScFunction : byte
{
    Result = 0x00,
    EncapsulatedNpdu = 0x01,
    AddressResolution = 0x02,
    AddressResolutionAck = 0x03,
    Advertisement = 0x04,
    AdvertisementSolicitation = 0x05,
    ConnectRequest = 0x06,
    ConnectAccept = 0x07,
    DisconnectRequest = 0x08,
    DisconnectAck = 0x09,
    HeartbeatRequest = 0x0A,
    HeartbeatAck = 0x0B,
    ProprietaryMessage = 0x0C,
}

/// <summary>Hub connection status in an Advertisement and in the Network Port object [135 Annex AB.2.8].</summary>
public enum ScHubConnectionStatus : byte
{
    NoHubConnection = 0,
    ConnectedToPrimary = 1,
    ConnectedToFailover = 2,
}

/// <summary>
/// A BACnet/SC virtual MAC address: 6 octets [135 Annex AB.1.5]. Random VMACs are locally administered
/// unicast addresses (first octet xxxx0010); FF-FF-FF-FF-FF-FF is the local broadcast VMAC.
/// </summary>
public readonly record struct Vmac(ulong Value)
{
    public const int Length = 6;

    public static Vmac Broadcast { get; } = new(0xFFFF_FFFF_FFFF);

    public bool IsBroadcast => Value == Broadcast.Value;

    /// <summary>A random-48 VMAC as [135 Annex AB.1.5.2] defines it.</summary>
    public static Vmac Random()
    {
        Span<byte> b = stackalloc byte[Length];
        RandomNumberGenerator.Fill(b);
        b[0] = (byte)((b[0] & 0xF0) | 0x02);
        return FromMac(b);
    }

    public static Vmac FromMac(ReadOnlySpan<byte> mac) =>
        mac.Length == Length
            ? new Vmac(((ulong)BinaryPrimitives.ReadUInt16BigEndian(mac) << 32) | BinaryPrimitives.ReadUInt32BigEndian(mac[2..]))
            : throw new ArgumentException($"A BACnet/SC VMAC needs 6 octets, got {mac.Length}.", nameof(mac));

    /// <summary>"02:12:34:56:78:9A", "02-12-…" or "0212345678 9A".</summary>
    public static Vmac Parse(string text)
    {
        var hex = text.Replace(":", "", StringComparison.Ordinal).Replace("-", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal);
        return FromMac(Convert.FromHexString(hex));
    }

    public byte[] ToMac()
    {
        var mac = new byte[Length];
        Write(mac);
        return mac;
    }

    public void Write(Span<byte> to)
    {
        BinaryPrimitives.WriteUInt16BigEndian(to, (ushort)(Value >> 32));
        BinaryPrimitives.WriteUInt32BigEndian(to[2..], (uint)Value);
    }

    public override string ToString() => IsBroadcast ? "broadcast" : string.Join(':', ToMac().Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture)));
}

/// <summary>One header option [135 Annex AB.2.3]. Type 1 is Secure Path, 31 proprietary.</summary>
public sealed record ScHeaderOption(byte Type, bool MustUnderstand, ReadOnlyMemory<byte>? Data = null)
{
    public const byte SecurePath = 1;
    public const byte Proprietary = 31;

    public override string ToString() => $"{(Type == SecurePath ? "Secure-Path" : Type == Proprietary ? "proprietary" : $"type {Type}")}{(MustUnderstand ? " (must understand)" : "")}";
}

/// <summary>Payload of Connect-Request and Connect-Accept [135 Annex AB.2.10/11].</summary>
public sealed record ScConnectPayload(Vmac Vmac, Guid DeviceUuid, ushort MaxBvlcLength, ushort MaxNpduLength);

/// <summary>Payload of an Advertisement [135 Annex AB.2.8].</summary>
public sealed record ScAdvertisement(ScHubConnectionStatus HubStatus, bool AcceptsDirectConnections, ushort MaxBvlcLength, ushort MaxNpduLength);

/// <summary>Payload of a BVLC-Result [135 Annex AB.2.4]. A NAK carries an error class, code and text.</summary>
public sealed record ScResult(ScFunction ForFunction, bool Nak, ErrorClass ErrorClass = default, ErrorCode ErrorCode = default, string Details = "", byte? ErrorHeaderMarker = null)
{
    public override string ToString() => Nak
        ? $"NAK for {ForFunction}: {BacnetNames.Of(ErrorClass)}:{BacnetNames.Of(ErrorCode)}{(Details.Length > 0 ? $" \"{Details}\"" : "")}"
        : $"ACK for {ForFunction}";
}

/// <summary>
/// One BVLC-SC message [135 Annex AB.2]: function, message ID, optional originating and destination VMACs,
/// header options and a payload whose meaning depends on the function. One WebSocket binary frame carries one message.
/// </summary>
public sealed record ScMessage(ScFunction Function, ushort MessageId)
{
    public const int MinHeaderLength = 4;

    /// <summary>Default and minimum Max-BVLC-Length (1497-octet NPDU plus 100 octets of header room) [135 Annex AB.2].</summary>
    public const ushort DefaultMaxBvlcLength = 1600;

    public const ushort DefaultMaxNpduLength = 1497;

    public Vmac? Originating { get; init; }

    public Vmac? Destination { get; init; }

    public IReadOnlyList<ScHeaderOption> DestinationOptions { get; init; } = [];

    public IReadOnlyList<ScHeaderOption> DataOptions { get; init; } = [];

    /// <summary>Raw payload (the NPDU for Encapsulated-NPDU).</summary>
    public ReadOnlyMemory<byte> Payload { get; init; }

    /// <summary>Offset of <see cref="Payload"/> in the decoded frame.</summary>
    public int PayloadOffset { get; init; }

    public ScConnectPayload? Connect { get; init; }

    public ScAdvertisement? Advertisement { get; init; }

    public ScResult? Result { get; init; }

    /// <summary>Address-Resolution-ACK: the WebSocket URIs where the node accepts direct connections.</summary>
    public IReadOnlyList<string>? Uris { get; init; }

    public ushort? VendorId { get; init; }

    public byte? ProprietaryFunction { get; init; }

    public static ScMessage Npdu(ushort id, ReadOnlyMemory<byte> npdu, Vmac? destination = null, Vmac? originating = null) =>
        new(ScFunction.EncapsulatedNpdu, id) { Payload = npdu, Destination = destination, Originating = originating };

    public static ScMessage ConnectRequest(ushort id, ScConnectPayload p) => new(ScFunction.ConnectRequest, id) { Connect = p };

    public static ScMessage ConnectAccept(ushort id, ScConnectPayload p) => new(ScFunction.ConnectAccept, id) { Connect = p };

    public static ScMessage Ack(ScFunction forFunction, ushort id) => new(ScFunction.Result, id) { Result = new ScResult(forFunction, false) };

    public static ScMessage Nak(ScFunction forFunction, ushort id, ErrorCode code, string details, ErrorClass errorClass = ErrorClass.Communication) =>
        new(ScFunction.Result, id) { Result = new ScResult(forFunction, true, errorClass, code, details) };

    public byte[] Encode()
    {
        var payload = EncodePayload();
        var size = MinHeaderLength + (Originating is null ? 0 : 6) + (Destination is null ? 0 : 6) + OptionsLength(DestinationOptions) + OptionsLength(DataOptions) + payload.Length;
        var o = new byte[size];
        o[0] = (byte)Function;
        o[1] = (byte)((Originating is null ? 0 : 0x08) | (Destination is null ? 0 : 0x04) | (DestinationOptions.Count == 0 ? 0 : 0x02) | (DataOptions.Count == 0 ? 0 : 0x01));
        BinaryPrimitives.WriteUInt16BigEndian(o.AsSpan(2), MessageId);
        var at = MinHeaderLength;
        if (Originating is { } orig)
        {
            orig.Write(o.AsSpan(at));
            at += 6;
        }

        if (Destination is { } dest)
        {
            dest.Write(o.AsSpan(at));
            at += 6;
        }

        at = WriteOptions(o, at, DestinationOptions);
        at = WriteOptions(o, at, DataOptions);
        payload.CopyTo(o.AsSpan(at));
        return o;
    }

    private static int OptionsLength(IReadOnlyList<ScHeaderOption> options) => options.Sum(x => 1 + (x.Data is { } d ? 2 + d.Length : 0));

    private static int WriteOptions(byte[] o, int at, IReadOnlyList<ScHeaderOption> options)
    {
        for (var i = 0; i < options.Count; i++)
        {
            var x = options[i];
            o[at++] = (byte)((i < options.Count - 1 ? 0x80 : 0) | (x.MustUnderstand ? 0x40 : 0) | (x.Data is null ? 0 : 0x20) | (x.Type & 0x1F));
            if (x.Data is { } d)
            {
                BinaryPrimitives.WriteUInt16BigEndian(o.AsSpan(at), (ushort)d.Length);
                d.Span.CopyTo(o.AsSpan(at + 2));
                at += 2 + d.Length;
            }
        }

        return at;
    }

    private byte[] EncodePayload()
    {
        switch (Function)
        {
            case ScFunction.Result:
            {
                var r = Result ?? throw new InvalidOperationException("BVLC-Result needs a result.");
                if (!r.Nak)
                {
                    return [(byte)r.ForFunction, 0x00];
                }

                var text = System.Text.Encoding.UTF8.GetBytes(r.Details);
                var b = new byte[7 + text.Length];
                b[0] = (byte)r.ForFunction;
                b[1] = 0x01;
                b[2] = r.ErrorHeaderMarker ?? 0;
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(3), (ushort)r.ErrorClass);
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(5), (ushort)r.ErrorCode);
                text.CopyTo(b, 7);
                return b;
            }

            case ScFunction.ConnectRequest or ScFunction.ConnectAccept:
            {
                var c = Connect ?? throw new InvalidOperationException($"{Function} needs a VMAC, UUID and lengths.");
                var b = new byte[26];
                c.Vmac.Write(b);
                c.DeviceUuid.ToByteArray(bigEndian: true).CopyTo(b, 6);
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(22), c.MaxBvlcLength);
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(24), c.MaxNpduLength);
                return b;
            }

            case ScFunction.Advertisement:
            {
                var a = Advertisement ?? throw new InvalidOperationException("Advertisement needs its fields.");
                var b = new byte[6];
                b[0] = (byte)a.HubStatus;
                b[1] = a.AcceptsDirectConnections ? (byte)1 : (byte)0;
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(2), a.MaxBvlcLength);
                BinaryPrimitives.WriteUInt16BigEndian(b.AsSpan(4), a.MaxNpduLength);
                return b;
            }

            case ScFunction.AddressResolutionAck when Uris is { } uris:
                return System.Text.Encoding.UTF8.GetBytes(string.Join(' ', uris));

            case ScFunction.ProprietaryMessage:
            {
                var b = new byte[3 + Payload.Length];
                BinaryPrimitives.WriteUInt16BigEndian(b, VendorId ?? 0);
                b[2] = ProprietaryFunction ?? 0;
                Payload.Span.CopyTo(b.AsSpan(3));
                return b;
            }

            default:
                return Payload.ToArray();
        }
    }

    /// <summary>
    /// Decode one WebSocket binary frame. A failed decode tells the receiver which NAK to send
    /// (<see cref="ScDecodeError.Code"/>), as [135 Annex AB.3.1.5] requires for confirmed-style messages.
    /// </summary>
    public static DecodeResult<ScMessage> Decode(ReadOnlyMemory<byte> frame) => TryDecode(frame, out var m, out var e)
        ? DecodeResult<ScMessage>.Ok(m!)
        : DecodeResult<ScMessage>.Fail(e!.Offset, e.Reason);

    /// <summary>As <see cref="Decode"/>, with the BACnet error code that matches the failure.</summary>
    public static bool TryDecode(ReadOnlyMemory<byte> frame, out ScMessage? message, out ScDecodeError? error)
    {
        message = null;
        error = null;
        var d = frame.Span;
        if (d.Length < MinHeaderLength)
        {
            error = new ScDecodeError(0, $"BVLC-SC header needs 4 octets, got {d.Length}", ErrorCode.MessageIncomplete);
            return false;
        }

        var function = (ScFunction)d[0];
        var control = d[1];
        var id = BinaryPrimitives.ReadUInt16BigEndian(d[2..]);
        if ((control & 0xF0) != 0)
        {
            error = new ScDecodeError(1, $"control octet 0x{control:X2} has reserved bits set", ErrorCode.HeaderEncodingError, function, id);
            return false;
        }

        var at = MinHeaderLength;
        Vmac? orig = null, dest = null;
        if ((control & 0x08) != 0)
        {
            if (d.Length < at + 6)
            {
                error = new ScDecodeError(at, "originating VMAC cut short", ErrorCode.MessageIncomplete, function, id);
                return false;
            }

            orig = Vmac.FromMac(d.Slice(at, 6));
            at += 6;
        }

        if ((control & 0x04) != 0)
        {
            if (d.Length < at + 6)
            {
                error = new ScDecodeError(at, "destination VMAC cut short", ErrorCode.MessageIncomplete, function, id);
                return false;
            }

            dest = Vmac.FromMac(d.Slice(at, 6));
            at += 6;
        }

        IReadOnlyList<ScHeaderOption> destOptions = [], dataOptions = [];
        if ((control & 0x02) != 0 && !ReadOptions(frame, ref at, function, id, out destOptions, out error))
        {
            return false;
        }

        if ((control & 0x01) != 0 && !ReadOptions(frame, ref at, function, id, out dataOptions, out error))
        {
            return false;
        }

        var payload = frame[at..];
        var p = payload.Span;
        var m = new ScMessage(function, id)
        {
            Originating = orig,
            Destination = dest,
            DestinationOptions = destOptions,
            DataOptions = dataOptions,
            Payload = payload,
            PayloadOffset = at,
        };

        var payloadLength = p.Length;
        var payloadAt = at;
        bool Need(int length, out ScDecodeError? err)
        {
            err = payloadLength == length ? null
                : payloadLength < length ? new ScDecodeError(payloadAt, $"{function} payload must be {length} octets, got {payloadLength}", ErrorCode.MessageIncomplete, function, id)
                : new ScDecodeError(payloadAt + length, $"{function} payload must be {length} octets, got {payloadLength}", ErrorCode.UnexpectedData, function, id);
            return err is null;
        }

        switch (function)
        {
            case ScFunction.Result:
                if (p.Length < 2)
                {
                    error = new ScDecodeError(at, "BVLC-Result needs at least 2 octets", ErrorCode.MessageIncomplete, function, id);
                    return false;
                }

                if (p[1] == 0)
                {
                    m = m with { Result = new ScResult((ScFunction)p[0], false) };
                }
                else if (p.Length < 7)
                {
                    error = new ScDecodeError(at, "BVLC-Result NAK needs error marker, class and code", ErrorCode.MessageIncomplete, function, id);
                    return false;
                }
                else
                {
                    m = m with
                    {
                        Result = new ScResult((ScFunction)p[0], true, (ErrorClass)BinaryPrimitives.ReadUInt16BigEndian(p[3..]),
                            (ErrorCode)BinaryPrimitives.ReadUInt16BigEndian(p[5..]), System.Text.Encoding.UTF8.GetString(p[7..]), p[2]),
                    };
                }

                break;

            case ScFunction.EncapsulatedNpdu:
                if (p.Length == 0)
                {
                    error = new ScDecodeError(at, "Encapsulated-NPDU without an NPDU", ErrorCode.PayloadExpected, function, id);
                    return false;
                }

                break;

            case ScFunction.ConnectRequest or ScFunction.ConnectAccept:
                if (!Need(26, out error))
                {
                    return false;
                }

                m = m with
                {
                    Connect = new ScConnectPayload(Vmac.FromMac(p[..6]), new Guid(p.Slice(6, 16), bigEndian: true),
                        BinaryPrimitives.ReadUInt16BigEndian(p[22..]), BinaryPrimitives.ReadUInt16BigEndian(p[24..])),
                };
                break;

            case ScFunction.Advertisement:
                if (!Need(6, out error))
                {
                    return false;
                }

                m = m with
                {
                    Advertisement = new ScAdvertisement((ScHubConnectionStatus)p[0], p[1] != 0,
                        BinaryPrimitives.ReadUInt16BigEndian(p[2..]), BinaryPrimitives.ReadUInt16BigEndian(p[4..])),
                };
                break;

            case ScFunction.AddressResolutionAck:
                m = m with { Uris = System.Text.Encoding.UTF8.GetString(p).Split(' ', StringSplitOptions.RemoveEmptyEntries) };
                break;

            case ScFunction.ProprietaryMessage:
                if (p.Length < 3)
                {
                    error = new ScDecodeError(at, "Proprietary-Message needs a vendor ID and a function", ErrorCode.MessageIncomplete, function, id);
                    return false;
                }

                m = m with { VendorId = BinaryPrimitives.ReadUInt16BigEndian(p), ProprietaryFunction = p[2], Payload = payload[3..], PayloadOffset = at + 3 };
                break;

            case ScFunction.AddressResolution or ScFunction.AdvertisementSolicitation or ScFunction.DisconnectRequest
                or ScFunction.DisconnectAck or ScFunction.HeartbeatRequest or ScFunction.HeartbeatAck:
                if (!Need(0, out error))
                {
                    return false;
                }

                break;

            default:
                error = new ScDecodeError(0, $"unknown BVLC-SC function 0x{(byte)function:X2}", ErrorCode.BvlcFunctionUnknown, function, id);
                return false;
        }

        message = m;
        return true;
    }

    private static bool ReadOptions(ReadOnlyMemory<byte> frame, ref int at, ScFunction function, ushort id, out IReadOnlyList<ScHeaderOption> options, out ScDecodeError? error)
    {
        var d = frame.Span;
        var list = new List<ScHeaderOption>();
        options = list;
        error = null;
        while (true)
        {
            if (at >= d.Length)
            {
                error = new ScDecodeError(at, "header option list cut short", ErrorCode.MessageIncomplete, function, id);
                return false;
            }

            var marker = d[at++];
            ReadOnlyMemory<byte>? data = null;
            if ((marker & 0x20) != 0)
            {
                if (at + 2 > d.Length)
                {
                    error = new ScDecodeError(at, "header option length cut short", ErrorCode.MessageIncomplete, function, id);
                    return false;
                }

                int length = BinaryPrimitives.ReadUInt16BigEndian(d[at..]);
                at += 2;
                if (at + length > d.Length)
                {
                    error = new ScDecodeError(at, $"header option of {length} octets runs past the end", ErrorCode.MessageIncomplete, function, id);
                    return false;
                }

                data = frame.Slice(at, length);
                at += length;
            }

            list.Add(new ScHeaderOption((byte)(marker & 0x1F), (marker & 0x40) != 0, data));
            if ((marker & 0x80) == 0)
            {
                return true;
            }
        }
    }

    public override string ToString()
    {
        var route = (Originating is { } o ? $" from {o}" : "") + (Destination is { } d ? $" to {d}" : "");
        var detail = Function switch
        {
            ScFunction.Result => " " + Result,
            ScFunction.EncapsulatedNpdu => $" ({Payload.Length} octets)",
            ScFunction.ConnectRequest or ScFunction.ConnectAccept => $" VMAC {Connect!.Vmac} UUID {Connect.DeviceUuid} max BVLC {Connect.MaxBvlcLength} NPDU {Connect.MaxNpduLength}",
            ScFunction.Advertisement => $" {Advertisement!.HubStatus}, direct {(Advertisement.AcceptsDirectConnections ? "yes" : "no")}",
            ScFunction.AddressResolutionAck => $" [{string.Join(' ', Uris ?? [])}]",
            _ => "",
        };
        return $"{Function} #{MessageId}{route}{detail}";
    }
}

/// <summary>A BVLC-SC decode failure: where, why, and the error code for the NAK.</summary>
public sealed record ScDecodeError(int Offset, string Reason, ErrorCode Code, ScFunction? Function = null, ushort? MessageId = null);
