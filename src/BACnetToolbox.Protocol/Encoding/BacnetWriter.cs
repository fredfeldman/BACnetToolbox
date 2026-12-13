using System.Buffers.Binary;

namespace BACnetToolbox.Protocol.Encoding;

/// <summary>Encodes tags and primitive values [135 §20.2] into a growable buffer.</summary>
public sealed class BacnetWriter
{
    private byte[] _buffer;

    public BacnetWriter(int capacity = 64) => _buffer = new byte[Math.Max(capacity, 16)];

    public int Length { get; private set; }

    public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, Length);

    public byte[] ToArray() => WrittenSpan.ToArray();

    // ---- raw octets ---------------------------------------------------------------------------

    public void WriteByte(byte b)
    {
        Ensure(1);
        _buffer[Length++] = b;
    }

    public void WriteBytes(ReadOnlySpan<byte> bytes)
    {
        Ensure(bytes.Length);
        bytes.CopyTo(_buffer.AsSpan(Length));
        Length += bytes.Length;
    }

    public void WriteUInt16BigEndian(ushort v)
    {
        Ensure(2);
        BinaryPrimitives.WriteUInt16BigEndian(_buffer.AsSpan(Length), v);
        Length += 2;
    }

    // ---- tag headers --------------------------------------------------------------------------

    /// <summary>Write a tag header [135 §20.2.1] for a primitive with <paramref name="length"/> content octets.</summary>
    public void WriteTag(byte number, bool context, uint length)
    {
        if (number == 255)
        {
            throw new ArgumentOutOfRangeException(nameof(number), "Tag number 255 is reserved.");
        }

        var first = (byte)(context ? 0x08 : 0x00);
        first |= number <= 14 ? (byte)(number << 4) : (byte)0xF0;
        first |= length <= 4 ? (byte)length : (byte)5;
        WriteByte(first);
        if (number > 14)
        {
            WriteByte(number);
        }

        if (length <= 4)
        {
            return;
        }

        if (length <= 253)
        {
            WriteByte((byte)length);
        }
        else if (length <= ushort.MaxValue)
        {
            WriteByte(254);
            WriteUInt16BigEndian((ushort)length);
        }
        else
        {
            WriteByte(255);
            Ensure(4);
            BinaryPrimitives.WriteUInt32BigEndian(_buffer.AsSpan(Length), length);
            Length += 4;
        }
    }

    public void WriteOpeningTag(byte number) => WriteOpenClose(number, 6);

    public void WriteClosingTag(byte number) => WriteOpenClose(number, 7);

    private void WriteOpenClose(byte number, byte lvt)
    {
        if (number <= 14)
        {
            WriteByte((byte)((number << 4) | 0x08 | lvt));
        }
        else
        {
            WriteByte((byte)(0xF8 | lvt));
            WriteByte(number);
        }
    }

    // ---- application-tagged primitives ---------------------------------------------------------

    public void WriteNull() => WriteTag((byte)ApplicationTag.Null, false, 0);

    public void WriteBoolean(bool v) => WriteTag((byte)ApplicationTag.Boolean, false, v ? 1u : 0u);

    public void WriteUnsigned(ulong v) => WritePrimitive((byte)ApplicationTag.UnsignedInteger, false, UnsignedContent(v, out var n), n);

    public void WriteSigned(long v) => WritePrimitive((byte)ApplicationTag.SignedInteger, false, SignedContent(v, out var n), n);

    public void WriteReal(float v)
    {
        WriteTag((byte)ApplicationTag.Real, false, 4);
        WriteRealContent(v);
    }

    public void WriteDouble(double v)
    {
        WriteTag((byte)ApplicationTag.Double, false, 8);
        WriteDoubleContent(v);
    }

    public void WriteOctetString(ReadOnlySpan<byte> v)
    {
        WriteTag((byte)ApplicationTag.OctetString, false, (uint)v.Length);
        WriteBytes(v);
    }

    public void WriteCharacterString(BacnetCharacterString v) => WriteCharacterString((byte)ApplicationTag.CharacterString, false, v);

    public void WriteBitString(BacnetBitString v) => WriteBitString((byte)ApplicationTag.BitString, false, v);

    public void WriteEnumerated(uint v) => WritePrimitive((byte)ApplicationTag.Enumerated, false, UnsignedContent(v, out var n), n);

    public void WriteDate(BacnetDate v)
    {
        WriteTag((byte)ApplicationTag.Date, false, 4);
        WriteDateContent(v);
    }

    public void WriteTime(BacnetTime v)
    {
        WriteTag((byte)ApplicationTag.Time, false, 4);
        WriteTimeContent(v);
    }

    public void WriteObjectId(ObjectIdentifier v)
    {
        WriteTag((byte)ApplicationTag.ObjectIdentifier, false, 4);
        WriteObjectIdContent(v);
    }

    // ---- context-tagged primitives -------------------------------------------------------------

    public void WriteContextBoolean(byte tag, bool v)
    {
        WriteTag(tag, true, 1);
        WriteByte(v ? (byte)1 : (byte)0);
    }

    public void WriteContextUnsigned(byte tag, ulong v) => WritePrimitive(tag, true, UnsignedContent(v, out var n), n);

    public void WriteContextSigned(byte tag, long v) => WritePrimitive(tag, true, SignedContent(v, out var n), n);

    public void WriteContextEnumerated(byte tag, uint v) => WritePrimitive(tag, true, UnsignedContent(v, out var n), n);

    public void WriteContextReal(byte tag, float v)
    {
        WriteTag(tag, true, 4);
        WriteRealContent(v);
    }

    public void WriteContextDouble(byte tag, double v)
    {
        WriteTag(tag, true, 8);
        WriteDoubleContent(v);
    }

    public void WriteContextOctetString(byte tag, ReadOnlySpan<byte> v)
    {
        WriteTag(tag, true, (uint)v.Length);
        WriteBytes(v);
    }

    public void WriteContextCharacterString(byte tag, BacnetCharacterString v) => WriteCharacterString(tag, true, v);

    public void WriteContextBitString(byte tag, BacnetBitString v) => WriteBitString(tag, true, v);

    public void WriteContextObjectId(byte tag, ObjectIdentifier v)
    {
        WriteTag(tag, true, 4);
        WriteObjectIdContent(v);
    }

    public void WriteContextDate(byte tag, BacnetDate v)
    {
        WriteTag(tag, true, 4);
        WriteDateContent(v);
    }

    public void WriteContextTime(byte tag, BacnetTime v)
    {
        WriteTag(tag, true, 4);
        WriteTimeContent(v);
    }

    // ---- any value -----------------------------------------------------------------------------

    /// <summary>Encode a decoded value back to its exact tagged form.</summary>
    public void WriteValue(BacnetValue value)
    {
        switch (value)
        {
            case BacnetValue.NullValue: WriteNull(); break;
            case BacnetValue.BooleanValue b: WriteBoolean(b.Value); break;
            case BacnetValue.UnsignedValue u: WriteUnsigned(u.Value); break;
            case BacnetValue.SignedValue s: WriteSigned(s.Value); break;
            case BacnetValue.RealValue r: WriteReal(r.Value); break;
            case BacnetValue.DoubleValue d: WriteDouble(d.Value); break;
            case BacnetValue.OctetStringValue o: WriteOctetString(o.Value); break;
            case BacnetValue.CharacterStringValue c: WriteCharacterString(c.Value); break;
            case BacnetValue.BitStringValue b: WriteBitString(b.Value); break;
            case BacnetValue.EnumeratedValue e: WriteEnumerated(e.Value); break;
            case BacnetValue.DateValue d: WriteDate(d.Value); break;
            case BacnetValue.TimeValue t: WriteTime(t.Value); break;
            case BacnetValue.ObjectIdValue o: WriteObjectId(o.Value); break;
            case BacnetValue.ContextValue c: WriteContextOctetString(c.TagNumber, c.Content); break;
            case BacnetValue.ConstructedValue c:
                WriteOpeningTag(c.TagNumber);
                foreach (var item in c.Items)
                {
                    WriteValue(item);
                }

                WriteClosingTag(c.TagNumber);
                break;
            default:
                throw new ArgumentException($"Unknown value type {value.GetType().Name}", nameof(value));
        }
    }

    // ---- content helpers -----------------------------------------------------------------------

    private void WritePrimitive(byte tag, bool context, ulong content, int octets)
    {
        WriteTag(tag, context, (uint)octets);
        for (var i = octets - 1; i >= 0; i--)
        {
            WriteByte((byte)(content >> (8 * i)));
        }
    }

    /// <summary>Unsigned integers use the fewest octets, at least one [135 §20.2.4].</summary>
    private static ulong UnsignedContent(ulong v, out int octets)
    {
        octets = 1;
        while (octets < 8 && v >> (8 * octets) != 0)
        {
            octets++;
        }

        return v;
    }

    /// <summary>Signed integers use the fewest octets of two's complement [135 §20.2.5].</summary>
    private static ulong SignedContent(long v, out int octets)
    {
        octets = 1;
        while (octets < 8)
        {
            var min = -(1L << ((8 * octets) - 1));
            var max = (1L << ((8 * octets) - 1)) - 1;
            if (v >= min && v <= max)
            {
                break;
            }

            octets++;
        }

        return octets == 8 ? (ulong)v : (ulong)v & ((1UL << (8 * octets)) - 1);
    }

    private void WriteRealContent(float v)
    {
        Ensure(4);
        BinaryPrimitives.WriteSingleBigEndian(_buffer.AsSpan(Length), v);
        Length += 4;
    }

    private void WriteDoubleContent(double v)
    {
        Ensure(8);
        BinaryPrimitives.WriteDoubleBigEndian(_buffer.AsSpan(Length), v);
        Length += 8;
    }

    private void WriteCharacterString(byte tag, bool context, BacnetCharacterString v)
    {
        var extra = v.CharacterSet == CharacterSet.IbmMicrosoftDbcs ? 2 : 0;
        WriteTag(tag, context, (uint)(1 + extra + v.Raw.Count));
        WriteByte((byte)v.CharacterSet);
        if (extra == 2)
        {
            WriteUInt16BigEndian(v.CodePage);
        }

        foreach (var b in v.Raw)
        {
            WriteByte(b);
        }
    }

    private void WriteBitString(byte tag, bool context, BacnetBitString v)
    {
        var octets = (v.Count + 7) / 8;
        var unused = (octets * 8) - v.Count;
        WriteTag(tag, context, (uint)(1 + octets));
        WriteByte((byte)unused);
        for (var o = 0; o < octets; o++)
        {
            byte b = 0;
            for (var bit = 0; bit < 8; bit++)
            {
                var i = (o * 8) + bit;
                if (i < v.Count && v[i])
                {
                    b |= (byte)(0x80 >> bit);
                }
            }

            WriteByte(b);
        }
    }

    private void WriteDateContent(BacnetDate v)
    {
        WriteByte(v.YearMinus1900);
        WriteByte(v.Month);
        WriteByte(v.Day);
        WriteByte(v.DayOfWeek);
    }

    private void WriteTimeContent(BacnetTime v)
    {
        WriteByte(v.Hour);
        WriteByte(v.Minute);
        WriteByte(v.Second);
        WriteByte(v.Hundredths);
    }

    private void WriteObjectIdContent(ObjectIdentifier v)
    {
        Ensure(4);
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.AsSpan(Length), v.Raw);
        Length += 4;
    }

    private void Ensure(int extra)
    {
        if (Length + extra <= _buffer.Length)
        {
            return;
        }

        Array.Resize(ref _buffer, Math.Max(_buffer.Length * 2, Length + extra));
    }
}
