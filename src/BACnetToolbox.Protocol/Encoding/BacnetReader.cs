using System.Buffers.Binary;

namespace BACnetToolbox.Protocol.Encoding;

/// <summary>
/// Strict, position-tracking decoder for tags and primitive values [135 §20.2]. Every failure
/// throws <see cref="BacnetDecodeException"/> with the absolute offset (<see cref="BaseOffset"/> +
/// position), never an <see cref="IndexOutOfRangeException"/>.
/// </summary>
public sealed class BacnetReader
{
    private readonly ReadOnlyMemory<byte> _data;

    public BacnetReader(ReadOnlyMemory<byte> data, int baseOffset = 0)
    {
        _data = data;
        BaseOffset = baseOffset;
    }

    /// <summary>Offset of <c>data[0]</c> within the original frame, used in error messages.</summary>
    public int BaseOffset { get; }

    public int Position { get; set; }

    public int AbsolutePosition => BaseOffset + Position;

    public int Remaining => _data.Length - Position;

    public bool EndOfData => Position >= _data.Length;

    public ReadOnlyMemory<byte> RemainingMemory => _data[Position..];

    // ---- tag headers ---------------------------------------------------------------------------

    public bool TryPeekTag(out Tag tag)
    {
        try
        {
            tag = PeekTag();
            return true;
        }
        catch (BacnetDecodeException)
        {
            tag = default;
            return false;
        }
    }

    public Tag PeekTag() => ParseTagAt(Position);

    public Tag ReadTag()
    {
        var tag = ParseTagAt(Position);
        Position += tag.HeaderLength;
        return tag;
    }

    private Tag ParseTagAt(int pos)
    {
        var span = _data.Span;
        if (pos >= span.Length)
        {
            throw Error(pos, "expected a tag, found end of data");
        }

        var first = span[pos];
        var i = pos + 1;
        var number = (byte)(first >> 4);
        var context = (first & 0x08) != 0;
        var lvt = (uint)(first & 0x07);
        if (number == 15)
        {
            if (i >= span.Length)
            {
                throw Error(pos, "extended tag number missing");
            }

            number = span[i++];
            if (number == 255)
            {
                throw Error(pos, "tag number 255 is reserved");
            }
        }

        if (lvt is 6 or 7)
        {
            if (!context)
            {
                throw Error(pos, $"application tag {number} with LVT {lvt} (opening/closing tags must be context-specific)");
            }

            return new Tag(number, true, lvt == 6 ? TagKind.Opening : TagKind.Closing, 0, i - pos);
        }

        var isAppBoolean = !context && number == (byte)ApplicationTag.Boolean;
        if (lvt == 5 && !isAppBoolean)
        {
            if (i >= span.Length)
            {
                throw Error(pos, "extended length missing");
            }

            var ext = span[i++];
            if (ext <= 253)
            {
                lvt = ext;
            }
            else if (ext == 254)
            {
                if (i + 2 > span.Length)
                {
                    throw Error(pos, "16-bit extended length truncated");
                }

                lvt = BinaryPrimitives.ReadUInt16BigEndian(span[i..]);
                i += 2;
            }
            else
            {
                if (i + 4 > span.Length)
                {
                    throw Error(pos, "32-bit extended length truncated");
                }

                lvt = BinaryPrimitives.ReadUInt32BigEndian(span[i..]);
                i += 4;
            }
        }

        if (isAppBoolean && lvt > 1)
        {
            throw Error(pos, $"application Boolean with value {lvt} (must be 0 or 1)");
        }

        var tag = new Tag(number, context, TagKind.Primitive, lvt, i - pos);
        var contentLength = isAppBoolean ? 0u : lvt;
        if ((long)i + contentLength > span.Length)
        {
            throw Error(pos, $"tag {tag} needs {contentLength} content octets, only {span.Length - i} left");
        }

        return tag;
    }

    // ---- structure helpers -----------------------------------------------------------------------

    public bool NextIsOpening(byte number) => TryPeekTag(out var t) && t.IsOpening(number);

    public bool NextIsClosing(byte number) => TryPeekTag(out var t) && t.IsClosing(number);

    public bool NextIsContext(byte number) => TryPeekTag(out var t) && t.IsContextPrimitive(number);

    public bool NextIsApplication(ApplicationTag tag) => TryPeekTag(out var t) && t.IsApplication(tag);

    public void ReadOpeningTag(byte number)
    {
        var at = Position;
        var t = ReadTag();
        if (!t.IsOpening(number))
        {
            throw Error(at, $"expected opening tag [{number}], found {t}");
        }
    }

    public void ReadClosingTag(byte number)
    {
        var at = Position;
        var t = ReadTag();
        if (!t.IsClosing(number))
        {
            throw Error(at, $"expected closing tag [{number}], found {t}");
        }
    }

    /// <summary>Read values up to (and consuming) closing tag [<paramref name="number"/>].</summary>
    public List<BacnetValue> ReadValuesUntilClosing(byte number)
    {
        var values = new List<BacnetValue>();
        while (true)
        {
            var t = PeekTag();
            if (t.IsClosing(number))
            {
                ReadTag();
                return values;
            }

            values.Add(ReadAnyValue());
        }
    }

    /// <summary>Read one value of any kind: application primitive, context primitive (raw) or constructed block.</summary>
    public BacnetValue ReadAnyValue()
    {
        var at = Position;
        var t = PeekTag();
        switch (t.Kind)
        {
            case TagKind.Opening:
                ReadTag();
                return new BacnetValue.ConstructedValue(t.Number, ReadValuesUntilClosing(t.Number));
            case TagKind.Closing:
                throw Error(at, $"unexpected {t}");
            default:
                if (t.IsContext)
                {
                    ReadTag();
                    return new BacnetValue.ContextValue(t.Number, TakeContent(t).ToArray());
                }

                return ReadApplicationValue();
        }
    }

    // ---- application primitives ------------------------------------------------------------------

    public BacnetValue ReadApplicationValue()
    {
        var at = Position;
        var t = ReadTag();
        if (t.IsContext || t.Kind != TagKind.Primitive)
        {
            throw Error(at, $"expected an application-tagged value, found {t}");
        }

        var abs = BaseOffset + at;
        var content = TakeContent(t);
        return (ApplicationTag)t.Number switch
        {
            ApplicationTag.Null => t.LengthValueType == 0 ? BacnetValue.Null : throw Error(at, "Null with non-zero length"),
            ApplicationTag.Boolean => new BacnetValue.BooleanValue(t.LengthValueType == 1),
            ApplicationTag.UnsignedInteger => new BacnetValue.UnsignedValue(DecodeUnsigned(content, abs)),
            ApplicationTag.SignedInteger => new BacnetValue.SignedValue(DecodeSigned(content, abs)),
            ApplicationTag.Real => new BacnetValue.RealValue(DecodeReal(content, abs)),
            ApplicationTag.Double => new BacnetValue.DoubleValue(DecodeDouble(content, abs)),
            ApplicationTag.OctetString => new BacnetValue.OctetStringValue(content.ToArray()),
            ApplicationTag.CharacterString => new BacnetValue.CharacterStringValue(DecodeCharacterString(content, abs)),
            ApplicationTag.BitString => new BacnetValue.BitStringValue(DecodeBitString(content, abs)),
            ApplicationTag.Enumerated => new BacnetValue.EnumeratedValue(DecodeEnumerated(content, abs)),
            ApplicationTag.Date => new BacnetValue.DateValue(DecodeDate(content, abs)),
            ApplicationTag.Time => new BacnetValue.TimeValue(DecodeTime(content, abs)),
            ApplicationTag.ObjectIdentifier => new BacnetValue.ObjectIdValue(DecodeObjectId(content, abs)),
            _ => throw Error(at, $"reserved application tag {t.Number}"),
        };
    }

    public ulong ReadUnsigned() => DecodeUnsigned(ExpectApplication(ApplicationTag.UnsignedInteger, out var at), at);

    public long ReadSigned() => DecodeSigned(ExpectApplication(ApplicationTag.SignedInteger, out var at), at);

    public uint ReadEnumerated() => DecodeEnumerated(ExpectApplication(ApplicationTag.Enumerated, out var at), at);

    public ObjectIdentifier ReadObjectId() => DecodeObjectId(ExpectApplication(ApplicationTag.ObjectIdentifier, out var at), at);

    public BacnetCharacterString ReadCharacterString() => DecodeCharacterString(ExpectApplication(ApplicationTag.CharacterString, out var at), at);

    public BacnetBitString ReadBitString() => DecodeBitString(ExpectApplication(ApplicationTag.BitString, out var at), at);

    public float ReadReal() => DecodeReal(ExpectApplication(ApplicationTag.Real, out var at), at);

    public double ReadDouble() => DecodeDouble(ExpectApplication(ApplicationTag.Double, out var at), at);

    public byte[] ReadOctetString() => ExpectApplication(ApplicationTag.OctetString, out _).ToArray();

    public BacnetDate ReadDate() => DecodeDate(ExpectApplication(ApplicationTag.Date, out var at), at);

    public BacnetTime ReadTime() => DecodeTime(ExpectApplication(ApplicationTag.Time, out var at), at);

    public bool ReadBoolean()
    {
        var at = AbsolutePosition;
        if (ReadApplicationValue() is BacnetValue.BooleanValue b)
        {
            return b.Value;
        }

        throw new BacnetDecodeException(at, "expected application Boolean");
    }

    private ReadOnlySpan<byte> ExpectApplication(ApplicationTag expected, out int at)
    {
        at = AbsolutePosition;
        var t = ReadTag();
        if (!t.IsApplication(expected))
        {
            throw new BacnetDecodeException(at, $"expected application {expected}, found {t}");
        }

        return TakeContent(t);
    }

    // ---- context primitives ----------------------------------------------------------------------

    public ulong ReadContextUnsigned(byte tag) => DecodeUnsigned(ExpectContext(tag, out var at), at);

    public long ReadContextSigned(byte tag) => DecodeSigned(ExpectContext(tag, out var at), at);

    public uint ReadContextEnumerated(byte tag) => DecodeEnumerated(ExpectContext(tag, out var at), at);

    public ObjectIdentifier ReadContextObjectId(byte tag) => DecodeObjectId(ExpectContext(tag, out var at), at);

    public BacnetCharacterString ReadContextCharacterString(byte tag) => DecodeCharacterString(ExpectContext(tag, out var at), at);

    public BacnetBitString ReadContextBitString(byte tag) => DecodeBitString(ExpectContext(tag, out var at), at);

    public float ReadContextReal(byte tag) => DecodeReal(ExpectContext(tag, out var at), at);

    public double ReadContextDouble(byte tag) => DecodeDouble(ExpectContext(tag, out var at), at);

    public byte[] ReadContextOctetString(byte tag) => ExpectContext(tag, out _).ToArray();

    public BacnetDate ReadContextDate(byte tag) => DecodeDate(ExpectContext(tag, out var at), at);

    public BacnetTime ReadContextTime(byte tag) => DecodeTime(ExpectContext(tag, out var at), at);

    public bool ReadContextBoolean(byte tag)
    {
        var content = ExpectContext(tag, out var at);
        return content.Length == 1 && content[0] <= 1
            ? content[0] == 1
            : throw new BacnetDecodeException(at, "context Boolean must be one octet of 0 or 1");
    }

    public ulong? ReadOptionalContextUnsigned(byte tag) => NextIsContext(tag) ? ReadContextUnsigned(tag) : null;

    public uint? ReadOptionalContextEnumerated(byte tag) => NextIsContext(tag) ? ReadContextEnumerated(tag) : null;

    private ReadOnlySpan<byte> ExpectContext(byte tag, out int at)
    {
        at = AbsolutePosition;
        var t = ReadTag();
        if (!t.IsContextPrimitive(tag))
        {
            throw new BacnetDecodeException(at, $"expected context tag [{tag}], found {t}");
        }

        return TakeContent(t);
    }

    private ReadOnlySpan<byte> TakeContent(Tag t)
    {
        var content = _data.Span.Slice(Position, t.ContentLength);
        Position += t.ContentLength;
        return content;
    }

    // ---- content decoders (static so the analyzer can reuse them) ----------------------------------

    public static ulong DecodeUnsigned(ReadOnlySpan<byte> c, int at = 0)
    {
        if (c.Length is < 1 or > 8)
        {
            throw new BacnetDecodeException(at, $"Unsigned with {c.Length} octets (must be 1–8)");
        }

        ulong v = 0;
        foreach (var b in c)
        {
            v = (v << 8) | b;
        }

        return v;
    }

    public static long DecodeSigned(ReadOnlySpan<byte> c, int at = 0)
    {
        if (c.Length is < 1 or > 8)
        {
            throw new BacnetDecodeException(at, $"Signed with {c.Length} octets (must be 1–8)");
        }

        long v = (sbyte)c[0];
        for (var i = 1; i < c.Length; i++)
        {
            v = (v << 8) | c[i];
        }

        return v;
    }

    public static uint DecodeEnumerated(ReadOnlySpan<byte> c, int at = 0)
    {
        if (c.Length is < 1 or > 4)
        {
            throw new BacnetDecodeException(at, $"Enumerated with {c.Length} octets (must be 1–4)");
        }

        return (uint)DecodeUnsigned(c, at);
    }

    public static float DecodeReal(ReadOnlySpan<byte> c, int at = 0) =>
        c.Length == 4 ? BinaryPrimitives.ReadSingleBigEndian(c) : throw new BacnetDecodeException(at, $"Real with {c.Length} octets (must be 4)");

    public static double DecodeDouble(ReadOnlySpan<byte> c, int at = 0) =>
        c.Length == 8 ? BinaryPrimitives.ReadDoubleBigEndian(c) : throw new BacnetDecodeException(at, $"Double with {c.Length} octets (must be 8)");

    public static ObjectIdentifier DecodeObjectId(ReadOnlySpan<byte> c, int at = 0) =>
        c.Length == 4
            ? ObjectIdentifier.FromRaw(BinaryPrimitives.ReadUInt32BigEndian(c))
            : throw new BacnetDecodeException(at, $"ObjectIdentifier with {c.Length} octets (must be 4)");

    public static BacnetDate DecodeDate(ReadOnlySpan<byte> c, int at = 0) =>
        c.Length == 4 ? new BacnetDate(c[0], c[1], c[2], c[3]) : throw new BacnetDecodeException(at, $"Date with {c.Length} octets (must be 4)");

    public static BacnetTime DecodeTime(ReadOnlySpan<byte> c, int at = 0) =>
        c.Length == 4 ? new BacnetTime(c[0], c[1], c[2], c[3]) : throw new BacnetDecodeException(at, $"Time with {c.Length} octets (must be 4)");

    public static BacnetCharacterString DecodeCharacterString(ReadOnlySpan<byte> c, int at = 0)
    {
        if (c.Length < 1)
        {
            throw new BacnetDecodeException(at, "CharacterString without a character-set octet");
        }

        var set = (CharacterSet)c[0];
        if (set == CharacterSet.IbmMicrosoftDbcs)
        {
            if (c.Length < 3)
            {
                throw new BacnetDecodeException(at, "DBCS CharacterString without a code page");
            }

            return BacnetCharacterString.FromRaw(set, c[3..], BinaryPrimitives.ReadUInt16BigEndian(c[1..]));
        }

        return BacnetCharacterString.FromRaw(set, c[1..]);
    }

    public static BacnetBitString DecodeBitString(ReadOnlySpan<byte> c, int at = 0)
    {
        if (c.Length < 1)
        {
            throw new BacnetDecodeException(at, "BitString without the unused-bits octet");
        }

        var unused = c[0];
        if (unused > 7 || (c.Length == 1 && unused != 0))
        {
            throw new BacnetDecodeException(at, $"BitString unused-bits octet {unused} is invalid");
        }

        var count = ((c.Length - 1) * 8) - unused;
        var bits = new bool[count];
        for (var i = 0; i < count; i++)
        {
            bits[i] = (c[1 + (i / 8)] & (0x80 >> (i % 8))) != 0;
        }

        return new BacnetBitString(bits);
    }

    private BacnetDecodeException Error(int pos, string reason) => new(BaseOffset + pos, reason);
}
