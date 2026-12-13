using System.Buffers.Binary;

namespace BACnetToolbox.Datalink.Mstp;

/// <summary>MS/TP frame types [135 §9.3]. 8–31 and 35–127 are reserved; 128–255 are proprietary.</summary>
public enum MstpFrameType : byte
{
    Token = 0,
    PollForMaster = 1,
    ReplyToPollForMaster = 2,
    TestRequest = 3,
    TestResponse = 4,
    BacnetDataExpectingReply = 5,
    BacnetDataNotExpectingReply = 6,
    ReplyPostponed = 7,
    BacnetExtendedDataExpectingReply = 32,
    BacnetExtendedDataNotExpectingReply = 33,
    Ipv6Encapsulation = 34,
}

/// <summary>
/// One MS/TP frame [135 §9.3]: preamble 55 FF, frame type, destination, source, length (MSB first),
/// header CRC, then data and data CRC when the length is not zero. Types 32–127 carry COBS-encoded data
/// protected by a CRC-32K; their length field is the encoded length minus two [135 §9.10].
/// </summary>
public sealed record MstpFrame(MstpFrameType FrameType, byte Destination, byte Source, ReadOnlyMemory<byte> Data)
{
    public const byte Preamble1 = 0x55;
    public const byte Preamble2 = 0xFF;
    public const byte BroadcastAddress = 255;
    public const int HeaderLength = 8;

    /// <summary>Largest data field a non-extended frame may carry.</summary>
    public const int MaxLegacyDataLength = 501;

    /// <summary>Largest data field an extended (COBS) frame may carry before encoding.</summary>
    public const int MaxExtendedDataLength = 1497;

    public static bool IsCobsType(MstpFrameType type) => (byte)type is >= 32 and <= 127;

    public static bool IsProprietary(MstpFrameType type) => (byte)type >= 128;

    public static bool CarriesNpdu(MstpFrameType type) => type is MstpFrameType.BacnetDataExpectingReply or MstpFrameType.BacnetDataNotExpectingReply
        or MstpFrameType.BacnetExtendedDataExpectingReply or MstpFrameType.BacnetExtendedDataNotExpectingReply;

    public static bool ExpectsReply(MstpFrameType type) => type is MstpFrameType.BacnetDataExpectingReply
        or MstpFrameType.BacnetExtendedDataExpectingReply or MstpFrameType.TestRequest or MstpFrameType.PollForMaster;

    public bool IsBroadcast => Destination == BroadcastAddress;

    /// <summary>The frame on the wire, CRCs included.</summary>
    public byte[] Encode()
    {
        byte[] field;
        int lengthField;
        if (Data.IsEmpty)
        {
            field = [];
            lengthField = 0;
        }
        else if (IsCobsType(FrameType))
        {
            var encoded = MstpCobs.Encode(Data.Span);
            var crc = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(crc, MstpCrc.Crc32K(encoded));
            field = [.. encoded, .. MstpCobs.Encode(crc)];
            lengthField = field.Length - 2;
        }
        else
        {
            var crc = MstpCrc.Data(Data.Span);
            field = [.. Data.Span, (byte)crc, (byte)(crc >> 8)];
            lengthField = Data.Length;
        }

        if (lengthField > ushort.MaxValue)
        {
            throw new InvalidOperationException($"MS/TP data of {Data.Length} octets does not fit the length field.");
        }

        var frame = new byte[HeaderLength + field.Length];
        frame[0] = Preamble1;
        frame[1] = Preamble2;
        frame[2] = (byte)FrameType;
        frame[3] = Destination;
        frame[4] = Source;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(5), (ushort)lengthField);
        frame[7] = MstpCrc.Header(frame.AsSpan(2, 5));
        field.CopyTo(frame, HeaderLength);
        return frame;
    }

    public override string ToString() =>
        $"{Describe(FrameType)} {Address(Source)}→{Address(Destination)}" + (Data.IsEmpty ? "" : $" ({Data.Length} octets)");

    public static string Address(byte mac) => mac == BroadcastAddress ? "*" : mac.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public static string Describe(MstpFrameType type) => type switch
    {
        MstpFrameType.Token => "Token",
        MstpFrameType.PollForMaster => "Poll-For-Master",
        MstpFrameType.ReplyToPollForMaster => "Reply-To-PFM",
        MstpFrameType.TestRequest => "Test-Request",
        MstpFrameType.TestResponse => "Test-Response",
        MstpFrameType.BacnetDataExpectingReply => "Data-Expecting-Reply",
        MstpFrameType.BacnetDataNotExpectingReply => "Data-Not-Expecting-Reply",
        MstpFrameType.ReplyPostponed => "Reply-Postponed",
        MstpFrameType.BacnetExtendedDataExpectingReply => "Ext-Data-Expecting-Reply",
        MstpFrameType.BacnetExtendedDataNotExpectingReply => "Ext-Data-Not-Expecting-Reply",
        MstpFrameType.Ipv6Encapsulation => "IPv6-Encapsulation",
        _ when IsProprietary(type) => $"Proprietary-{(byte)type}",
        _ => $"Reserved-{(byte)type}",
    };
}
