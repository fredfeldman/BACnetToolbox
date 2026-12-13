using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Tests;

/// <summary>
/// Primitive encodings. The expected bytes come from the worked examples in [135 §20.2.x]; check them
/// against the purchased edition when it arrives. Extra edge cases follow the rules in the same clauses.
/// </summary>
public class TagEncodingTests
{
    public static TheoryData<string, BacnetValue> SpecExamples => new()
    {
        { "00", BacnetValue.Null },
        { "10", BacnetValue.Of(false) },
        { "11", BacnetValue.Of(true) },
        { "21 48", BacnetValue.Unsigned(72) },
        { "31 48", BacnetValue.Signed(72) },
        { "44 42 90 00 00", BacnetValue.Real(72.0f) },
        { "55 08 40 52 00 00 00 00 00 00", BacnetValue.Double(72.0) },
        { "63 12 34 FF", new BacnetValue.OctetStringValue([0x12, 0x34, 0xFF]) },
        { "75 19 00 54 68 69 73 20 69 73 20 61 20 42 41 43 6E 65 74 20 73 74 72 69 6E 67 21", BacnetValue.String("This is a BACnet string!") },
        { "82 03 A8", new BacnetValue.BitStringValue(BacnetBitString.Parse("10101")) },
        { "91 00", BacnetValue.Enumerated(0) },
        { "A4 5B 01 18 04", new BacnetValue.DateValue(new BacnetDate(91, 1, 24, 4)) },
        { "B4 11 23 2D 11", new BacnetValue.TimeValue(new BacnetTime(17, 35, 45, 17)) },
        { "C4 00 C0 00 0F", BacnetValue.ObjectId(ObjectType.BinaryInput, 15) },
    };

    public static TheoryData<string, BacnetValue> EdgeCases => new()
    {
        { "21 00", BacnetValue.Unsigned(0) },
        { "22 01 00", BacnetValue.Unsigned(256) },
        { "25 08 FF FF FF FF FF FF FF FF", BacnetValue.Unsigned(ulong.MaxValue) },
        { "31 FF", BacnetValue.Signed(-1) },
        { "31 7F", BacnetValue.Signed(127) },
        { "32 00 80", BacnetValue.Signed(128) },
        { "31 80", BacnetValue.Signed(-128) },
        { "32 FF 7F", BacnetValue.Signed(-129) },
        { "81 00", new BacnetValue.BitStringValue(new BacnetBitString([])) },
        { "A4 FF FF FF FF", new BacnetValue.DateValue(new BacnetDate(255, 255, 255, 255)) },
        { "C4 FF FF FF FF", new BacnetValue.ObjectIdValue(ObjectIdentifier.FromRaw(uint.MaxValue)) },
        { "60", new BacnetValue.OctetStringValue([]) },
    };

    [Theory]
    [MemberData(nameof(SpecExamples))]
    [MemberData(nameof(EdgeCases))]
    public void Encodes_to_expected_octets(string hex, BacnetValue value)
    {
        var w = new BacnetWriter();
        w.WriteValue(value);
        Assert.Equal(Hex.Of(Hex.Parse(hex)), Hex.Of(w.WrittenSpan));
    }

    [Theory]
    [MemberData(nameof(SpecExamples))]
    [MemberData(nameof(EdgeCases))]
    public void Decodes_to_expected_value(string hex, BacnetValue value)
    {
        var r = new BacnetReader(Hex.Parse(hex));
        Assert.Equal(value, r.ReadApplicationValue());
        Assert.True(r.EndOfData);
    }

    [Fact]
    public void Signed_min_value_uses_signed_tag()
    {
        var w = new BacnetWriter();
        w.WriteSigned(long.MinValue);
        Assert.Equal("35088000000000000000", Hex.Of(w.WrittenSpan));
        Assert.Equal(BacnetValue.Signed(long.MinValue), new BacnetReader(w.ToArray()).ReadApplicationValue());
    }

    [Theory]
    [InlineData(0, true, 256u, "0A 01 00")]
    [InlineData(1, true, 85u, "19 55")]
    [InlineData(3, true, 0u, "39 00")]
    [InlineData(14, true, 1u, "E9 01")]
    [InlineData(15, true, 1u, "F9 0F 01")]
    [InlineData(254, true, 1u, "F9 FE 01")]
    public void Context_unsigned(byte tag, bool context, uint value, string hex)
    {
        Assert.True(context);
        var w = new BacnetWriter();
        w.WriteContextUnsigned(tag, value);
        Assert.Equal(Hex.Of(Hex.Parse(hex)), Hex.Of(w.WrittenSpan));

        var r = new BacnetReader(w.ToArray());
        Assert.Equal(value, r.ReadContextUnsigned(tag));
    }

    [Theory]
    [InlineData(0, "0E", "0F")]
    [InlineData(3, "3E", "3F")]
    [InlineData(18, "FE 12", "FF 12")]
    public void Opening_and_closing_tags(byte tag, string open, string close)
    {
        var w = new BacnetWriter();
        w.WriteOpeningTag(tag);
        w.WriteClosingTag(tag);
        Assert.Equal(Hex.Of(Hex.Parse(open + close)), Hex.Of(w.WrittenSpan));

        var r = new BacnetReader(w.ToArray());
        Assert.True(r.ReadTag().IsOpening(tag));
        Assert.True(r.ReadTag().IsClosing(tag));
    }

    [Theory]
    [InlineData(5, "65 05")]
    [InlineData(253, "65 FD")]
    [InlineData(254, "65 FE 00 FE")]
    [InlineData(300, "65 FE 01 2C")]
    [InlineData(70000, "65 FF 00 01 11 70")]
    public void Extended_lengths(int length, string header)
    {
        var data = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
        var w = new BacnetWriter();
        w.WriteOctetString(data);
        var expectedHeader = Hex.Parse(header);
        Assert.Equal(Hex.Of(expectedHeader), Hex.Of(w.WrittenSpan[..expectedHeader.Length]));

        var r = new BacnetReader(w.ToArray());
        var value = Assert.IsType<BacnetValue.OctetStringValue>(r.ReadApplicationValue());
        Assert.Equal(data, value.Value);
    }

    [Fact]
    public void Character_sets_round_trip()
    {
        foreach (var set in new[] { CharacterSet.Utf8, CharacterSet.Ucs2, CharacterSet.Ucs4, CharacterSet.Iso88591 })
        {
            var s = BacnetCharacterString.Create(set, "Zone 4 Temp °C");
            var w = new BacnetWriter();
            w.WriteCharacterString(s);
            var back = new BacnetReader(w.ToArray()).ReadCharacterString();
            Assert.Equal(set, back.CharacterSet);
            Assert.Equal("Zone 4 Temp °C", back.Value);
            Assert.True(back.IsWellFormed);
        }
    }

    [Fact]
    public void Invalid_utf8_is_kept_and_flagged()
    {
        var r = new BacnetReader(Hex.Parse("73 00 C3 28"));
        var s = r.ReadCharacterString();
        Assert.False(s.IsWellFormed);
        Assert.Equal([0xC3, 0x28], s.Raw);
    }

    [Fact]
    public void Dbcs_string_keeps_code_page_and_raw_bytes()
    {
        var bytes = Hex.Parse("75 05 01 03 A8 41 42");
        var s = new BacnetReader(bytes).ReadCharacterString();
        Assert.Equal(CharacterSet.IbmMicrosoftDbcs, s.CharacterSet);
        Assert.Equal(936, s.CodePage);
        var w = new BacnetWriter();
        w.WriteCharacterString(s);
        Assert.Equal(Hex.Of(bytes), Hex.Of(w.WrittenSpan));
    }

    [Theory]
    [InlineData("21", 0, "needs 1 content octets")]
    [InlineData("06", 0, "must be context-specific")]
    [InlineData("12", 0, "Boolean with value 2")]
    [InlineData("F9", 0, "extended tag number missing")]
    [InlineData("65 FE 01", 0, "16-bit extended length truncated")]
    [InlineData("44 42 90 00", 0, "needs 4 content octets")]
    [InlineData("43 42 90 00", 0, "Real with 3 octets")]
    [InlineData("80", 0, "BitString without")]
    [InlineData("82 08 00", 0, "unused-bits octet 8")]
    [InlineData("65 FF FF FF FF FF 00", 0, "needs 4294967295 content octets")] // found by fuzzing: 32-bit length overflowed int
    public void Malformed_input_reports_offset_and_reason(string hex, int offset, string reason)
    {
        var r = new BacnetReader(Hex.Parse(hex), baseOffset: 100);
        var ex = Assert.Throws<BacnetDecodeException>(() => r.ReadApplicationValue());
        Assert.Equal(100 + offset, ex.Offset);
        Assert.Contains(reason, ex.Reason, StringComparison.Ordinal);
    }

    [Fact]
    public void Object_identifier_limits()
    {
        Assert.Equal(0xFFFFFFFFu, new ObjectIdentifier((ObjectType)1023, ObjectIdentifier.MaxInstance).Raw);
        Assert.Throws<ArgumentOutOfRangeException>(() => new ObjectIdentifier(ObjectType.Device, ObjectIdentifier.MaxInstance + 1));
        Assert.Equal("analog-input,5", new ObjectIdentifier(ObjectType.AnalogInput, 5).ToString());
        Assert.Equal("proprietary-130,1", new ObjectIdentifier((ObjectType)130, 1).ToString());
    }

    [Fact]
    public void Date_helpers()
    {
        var d = BacnetDate.FromDate(new DateOnly(1991, 1, 24));
        Assert.Equal(new BacnetDate(91, 1, 24, 4), d);
        Assert.Equal("1991-01-24 (Thu)", d.ToString());
        Assert.Equal("*-even-last (*)", new BacnetDate(255, 14, 32, 255).ToString());
        Assert.Null(new BacnetDate(124, 2, 30, 255).ToDate());
    }
}
