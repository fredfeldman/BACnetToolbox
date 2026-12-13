using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Engine.Tools;

/// <summary>The answer of a calculator: text lines for a person, and whether the input checked out.</summary>
public sealed record CalcResult(bool Ok, string Text)
{
    public static CalcResult Good(string text) => new(true, text);

    public static CalcResult Bad(string text) => new(false, text);

    public override string ToString() => Text;
}

/// <summary>
/// Small calculators for field work [PLAN §3.10]: MS/TP checksums and COBS, the BACnet tag codec, object
/// identifiers, and dates and times with their wildcards. Each takes the text a person types and never
/// throws: bad input comes back as a <see cref="CalcResult"/> with <c>Ok = false</c> and the reason.
/// </summary>
public static class Calculators
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private static string Hex(ReadOnlySpan<byte> data) => Convert.ToHexString(data).Chunk2();

    private static string Chunk2(this string hex)
    {
        var sb = new StringBuilder(hex.Length * 3 / 2);
        for (var i = 0; i < hex.Length; i += 2)
        {
            if (i > 0)
            {
                sb.Append(' ');
            }

            sb.Append(hex, i, 2);
        }

        return sb.ToString();
    }

    private static bool TryHex(string text, out byte[] data, out CalcResult? error)
    {
        error = null;
        try
        {
            data = FrameDecoder.ParseHex(text);
            return true;
        }
        catch (FormatException)
        {
            data = [];
            error = CalcResult.Bad("Not valid hex. Type octets like 55 FF 00 10 05 00 00 (spaces, dashes and 0x are fine).");
            return false;
        }
    }

    // ---- MS/TP checksums -------------------------------------------------------------------------

    /// <summary>
    /// Header CRC-8 [135 §9.3, Annex G.1]. Give the five header octets (frame type, destination, source,
    /// length MSB, length LSB) to get the CRC to send, or six (with the CRC) to check it. A leading 55 FF
    /// preamble is skipped.
    /// </summary>
    public static CalcResult HeaderCrc(string hex)
    {
        if (!TryHex(hex, out var data, out var error))
        {
            return error!;
        }

        var h = SkipPreamble(data);
        if (h.Length is not (5 or 6))
        {
            return CalcResult.Bad($"Give 5 header octets (type, destination, source, length MSB, length LSB), or 6 with the CRC; got {h.Length}.");
        }

        var crc = MstpCrc.Header(h.AsSpan(0, 5));
        var sb = new StringBuilder();
        sb.AppendLine(Inv, $"Header: {Hex(h.AsSpan(0, 5))}  ({DescribeHeader(h)})");
        sb.AppendLine(Inv, $"Header CRC-8 to send: {crc:X2}");
        sb.AppendLine(Inv, $"Whole frame start: 55 FF {Hex(h.AsSpan(0, 5))} {crc:X2}");
        if (h.Length == 5)
        {
            return CalcResult.Good(sb.ToString());
        }

        if (h[5] == crc)
        {
            sb.AppendLine(Inv, $"Given CRC {h[5]:X2}: correct.");
            return CalcResult.Good(sb.ToString());
        }

        sb.AppendLine(Inv, $"Given CRC {h[5]:X2}: WRONG, should be {crc:X2}.");
        return CalcResult.Bad(sb.ToString());
    }

    /// <summary>
    /// Data CRC-16 [135 §9.3, Annex G.2] and CRC-32K [Annex G.3] over the given octets, with the order they
    /// are sent in (low octet first).
    /// </summary>
    public static CalcResult DataCrc(string hex)
    {
        if (!TryHex(hex, out var data, out var error))
        {
            return error!;
        }

        if (data.Length == 0)
        {
            return CalcResult.Bad("Give the data octets (the NPDU), without the header.");
        }

        var crc16 = MstpCrc.Data(data);
        var crc32 = MstpCrc.Crc32K(data);
        var c32 = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(c32, crc32);
        var sb = new StringBuilder();
        sb.AppendLine(Inv, $"{data.Length} data octets");
        sb.AppendLine(Inv, $"Data CRC-16 (frame types 0–31): 0x{crc16:X4}, sent as {(byte)crc16:X2} {(byte)(crc16 >> 8):X2}");
        sb.AppendLine(Inv, $"CRC-32K over these octets (extended frames compute it over the COBS-encoded data, so give those): 0x{crc32:X8}, sent as {Hex(c32)}");
        return CalcResult.Good(sb.ToString());
    }

    /// <summary>
    /// Check a whole MS/TP frame (55 FF …): header CRC, length, and the data CRC-16 or, for extended frames,
    /// the COBS encoding and CRC-32K. Every wrong checksum is shown with the value it should have.
    /// </summary>
    public static CalcResult CheckFrame(string hex)
    {
        if (!TryHex(hex, out var data, out var error))
        {
            return error!;
        }

        if (data.Length < 8 || data[0] != MstpFrame.Preamble1 || data[1] != MstpFrame.Preamble2)
        {
            return CalcResult.Bad("A frame starts with the preamble 55 FF and has at least 8 octets.");
        }

        var ok = true;
        var sb = new StringBuilder();
        var headerCrc = MstpCrc.Header(data.AsSpan(2, 5));
        sb.AppendLine(Inv, $"Header: {DescribeHeader(data.AsSpan(2, 5).ToArray())}");
        if (data[7] == headerCrc)
        {
            sb.AppendLine(Inv, $"Header CRC {data[7]:X2}: correct.");
        }
        else
        {
            sb.AppendLine(Inv, $"Header CRC {data[7]:X2}: WRONG, should be {headerCrc:X2}.");
            ok = false;
        }

        var type = (MstpFrameType)data[2];
        var length = (data[5] << 8) | data[6];
        var rest = data.AsSpan(8);
        if (length == 0)
        {
            if (rest.Length > 0)
            {
                sb.AppendLine(Inv, $"{rest.Length} octets after a frame with length 0 (padding, or the next frame).");
            }

            return new CalcResult(ok, sb.ToString());
        }

        if (MstpFrame.IsCobsType(type))
        {
            // The length field is the encoded data length minus two; the encoded CRC-32K (5 octets) follows.
            var encodedLength = length + 2;
            if (rest.Length < encodedLength)
            {
                sb.AppendLine(Inv, $"Truncated: the length field says {encodedLength} encoded octets (data and CRC-32K), only {rest.Length} given.");
                return CalcResult.Bad(sb.ToString());
            }

            var field = rest[..encodedLength];
            var crcStart = encodedLength - 5;
            if (crcStart < 1)
            {
                sb.AppendLine("Extended frame too short for the 5-octet encoded CRC-32K.");
                return CalcResult.Bad(sb.ToString());
            }

            var encodedData = field[..crcStart];
            var decoded = MstpCobs.Decode(encodedData);
            var decodedCrc = MstpCobs.Decode(field[crcStart..]);
            var expected = MstpCrc.Crc32K(encodedData);
            if (decoded is null || decodedCrc is not { Length: 4 })
            {
                sb.AppendLine("COBS encoding is broken (a code octet is zero or points past the end).");
                ok = false;
            }
            else
            {
                var given = BinaryPrimitives.ReadUInt32LittleEndian(decodedCrc);
                sb.AppendLine(Inv, $"Extended frame: {encodedData.Length} encoded octets → {decoded.Length} data octets: {Hex(decoded)}");
                if (given == expected)
                {
                    sb.AppendLine(Inv, $"CRC-32K 0x{given:X8}: correct.");
                }
                else
                {
                    var c32 = new byte[4];
                    BinaryPrimitives.WriteUInt32LittleEndian(c32, expected);
                    sb.AppendLine(Inv, $"CRC-32K 0x{given:X8}: WRONG, should be 0x{expected:X8} (encoded {Hex(MstpCobs.Encode(c32))}).");
                    ok = false;
                }
            }

            AppendTrailing(sb, rest.Length - encodedLength);
            return new CalcResult(ok, sb.ToString());
        }

        if (rest.Length < length + 2)
        {
            sb.AppendLine(Inv, $"Truncated: the length field says {length} data octets plus 2 CRC octets, only {rest.Length} given.");
            return CalcResult.Bad(sb.ToString());
        }

        var payload = rest[..length];
        var crc = MstpCrc.Data(payload);
        var sent = (ushort)(rest[length] | (rest[length + 1] << 8));
        sb.AppendLine(Inv, $"Data: {length} octets");
        if (sent == crc)
        {
            sb.AppendLine(Inv, $"Data CRC {rest[length]:X2} {rest[length + 1]:X2}: correct.");
        }
        else
        {
            sb.AppendLine(Inv, $"Data CRC {rest[length]:X2} {rest[length + 1]:X2}: WRONG, should be {(byte)crc:X2} {(byte)(crc >> 8):X2}.");
            ok = false;
        }

        AppendTrailing(sb, rest.Length - length - 2);
        return new CalcResult(ok, sb.ToString());

        static void AppendTrailing(StringBuilder sb, int extra)
        {
            if (extra > 0)
            {
                sb.AppendLine(Inv, $"{extra} octets after the frame (padding, or the next frame).");
            }
        }
    }

    private static byte[] SkipPreamble(byte[] data) =>
        data.Length >= 2 && data[0] == MstpFrame.Preamble1 && data[1] == MstpFrame.Preamble2 ? data[2..] : data;

    private static string DescribeHeader(byte[] h)
    {
        var type = (MstpFrameType)h[0];
        var length = (h[3] << 8) | h[4];
        return string.Create(Inv, $"{MstpFrame.Describe(type)}, {MstpFrame.Address(h[2])} → {MstpFrame.Address(h[1])}, length {length}");
    }

    /// <summary>COBS as MS/TP uses it (each octet XOR 0x55) [135 §9.10, Annex T].</summary>
    public static CalcResult Cobs(string hex, bool encode)
    {
        if (!TryHex(hex, out var data, out var error))
        {
            return error!;
        }

        if (encode)
        {
            var e = MstpCobs.Encode(data);
            return CalcResult.Good(string.Create(Inv, $"{data.Length} octets → {e.Length} encoded octets:{Environment.NewLine}{Hex(e)}{Environment.NewLine}"));
        }

        var d = MstpCobs.Decode(data);
        return d is null
            ? CalcResult.Bad("Not valid MS/TP COBS: a code octet (after XOR 0x55) is zero or points past the end.")
            : CalcResult.Good(string.Create(Inv, $"{data.Length} encoded octets → {d.Length} octets:{Environment.NewLine}{Hex(d)}{Environment.NewLine}"));
    }

    // ---- tags ------------------------------------------------------------------------------------

    /// <summary>The value types <see cref="EncodeTag"/> takes.</summary>
    public static IReadOnlyList<string> TagTypes => BacnetParse.ValueTypes;

    /// <summary>
    /// Encode one value [135 §20.2] as an application tag, or as context tag <paramref name="contextTag"/>.
    /// Dates take wildcards (2026-12-07/1, *-*-*/1); times too (14:30:00.00, *:*:*.*).
    /// </summary>
    public static CalcResult EncodeTag(string type, string value, int? contextTag = null)
    {
        BacnetValue v;
        try
        {
            v = type.ToLowerInvariant() switch
            {
                "date" => new BacnetValue.DateValue(ParseAnyDate(value)),
                "time" => new BacnetValue.TimeValue(value.Count(c => c == ':') == 2 && value.Contains('.', StringComparison.Ordinal)
                    ? ProfileValue.ParseTime(value)
                    : BacnetTime.FromTime(TimeOnly.Parse(value, Inv))),
                _ => BacnetParse.ParseValue(value, type, new ObjectIdentifier(ObjectType.AnalogValue, 0), PropertyIdentifier.PresentValue),
            };
        }
        catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException)
        {
            return CalcResult.Bad(ex.Message);
        }

        if (contextTag is < 0 or > 254)
        {
            return CalcResult.Bad("Context tag numbers are 0–254.");
        }

        var w = new BacnetWriter();
        if (contextTag is { } tag)
        {
            WriteContext(w, (byte)tag, v);
        }
        else
        {
            w.WriteValue(v);
        }

        var bytes = w.ToArray();
        var sb = new StringBuilder();
        sb.AppendLine(Hex(bytes));
        sb.AppendLine();
        sb.Append(DescribeTags(bytes));
        return CalcResult.Good(sb.ToString());
    }

    private static void WriteContext(BacnetWriter w, byte tag, BacnetValue v)
    {
        switch (v)
        {
            case BacnetValue.NullValue: w.WriteTag(tag, true, 0); break;
            case BacnetValue.BooleanValue b: w.WriteContextBoolean(tag, b.Value); break;
            case BacnetValue.UnsignedValue u: w.WriteContextUnsigned(tag, u.Value); break;
            case BacnetValue.SignedValue s: w.WriteContextSigned(tag, s.Value); break;
            case BacnetValue.RealValue r: w.WriteContextReal(tag, r.Value); break;
            case BacnetValue.DoubleValue d: w.WriteContextDouble(tag, d.Value); break;
            case BacnetValue.OctetStringValue o: w.WriteContextOctetString(tag, o.Value); break;
            case BacnetValue.CharacterStringValue c: w.WriteContextCharacterString(tag, c.Value); break;
            case BacnetValue.BitStringValue b: w.WriteContextBitString(tag, b.Value); break;
            case BacnetValue.EnumeratedValue e: w.WriteContextEnumerated(tag, e.Value); break;
            case BacnetValue.DateValue d: w.WriteContextDate(tag, d.Value); break;
            case BacnetValue.TimeValue t: w.WriteContextTime(tag, t.Value); break;
            case BacnetValue.ObjectIdValue o: w.WriteContextObjectId(tag, o.Value); break;
            default: throw new ArgumentException($"No context form for {v.GetType().Name}.");
        }
    }

    /// <summary>Decode tagged octets without knowing the production: every tag, its offset and its value.</summary>
    public static CalcResult DecodeTags(string hex)
    {
        if (!TryHex(hex, out var data, out var error))
        {
            return error!;
        }

        if (data.Length == 0)
        {
            return CalcResult.Bad("Give the tagged octets, e.g. 91 03 or 2E 44 42 28 00 00 2F.");
        }

        var result = TagTree.Decode(data);
        return new CalcResult(result.Success, DescribeTags(data, result));
    }

    private static string DescribeTags(byte[] data, TagTree.Result? result = null)
    {
        result ??= TagTree.Decode(data);
        var sb = new StringBuilder();
        Walk(result.Nodes, 0);
        foreach (var e in result.Errors)
        {
            sb.AppendLine(Inv, $"Decoding stopped at offset {e.Offset}: {e.Reason}");
        }

        return sb.ToString();

        void Walk(IReadOnlyList<TagNode> nodes, int depth)
        {
            foreach (var n in nodes)
            {
                if (n.Error is not null)
                {
                    continue;
                }

                var indent = new string(' ', depth * 2);
                var octets = Hex(data.AsSpan(n.Offset, Math.Min(n.Length, data.Length - n.Offset)));
                var head = n.Tag.Kind == TagKind.Opening ? $"opening tag [{n.Tag.Number}]" : DescribeTag(n.Tag);
                var value = n.Value is null ? "" : $" = {FormatValue(n.Value)}";
                sb.AppendLine(Inv, $"{indent}@{n.Offset,-3} {head}{value}");
                sb.AppendLine(Inv, $"{indent}     {(n.Tag.Kind == TagKind.Opening ? Hex(data.AsSpan(n.Offset, n.Tag.HeaderLength)) + " …" : octets)}");
                if (n.Tag.Kind == TagKind.Opening)
                {
                    Walk(n.Children, depth + 1);
                    var closed = n.Length > n.Tag.HeaderLength + n.Children.Sum(c => c.Length);
                    sb.AppendLine(Inv, $"{indent}     {(closed ? $"closing tag [{n.Tag.Number}]" : $"(no closing tag [{n.Tag.Number}])")}");
                }
            }
        }
    }

    private static string DescribeTag(Tag t)
    {
        if (t.IsContext)
        {
            return string.Create(Inv, $"context tag [{t.Number}], {t.LengthValueType} content octets");
        }

        if (t.IsApplicationBoolean)
        {
            return "application tag Boolean";
        }

        var name = t.Number <= 12 ? ((ApplicationTag)t.Number).ToString() : $"application tag {t.Number} (reserved)";
        return string.Create(Inv, $"application tag {name}, {t.LengthValueType} content octets");
    }

    private static string FormatValue(BacnetValue v) => v switch
    {
        BacnetValue.DateValue d => $"{ProfileValue.FormatDate(d.Value)}  {DescribeDate(d.Value)}",
        BacnetValue.TimeValue t => ProfileValue.FormatTime(t.Value),
        BacnetValue.ObjectIdValue o => $"{ProfileValue.FormatObject(o.Value)}  (raw 0x{o.Value.Raw:X8})",
        BacnetValue.ContextValue c => $"content {Hex(c.Content)}" + ContextGuesses(c.Content),
        _ => v.ToString() ?? "",
    };

    /// <summary>A context tag's content has no type; show what it would be as the common ones.</summary>
    private static string ContextGuesses(ReadOnlySpan<byte> c)
    {
        if (c.Length is 0 or > 8)
        {
            return "";
        }

        ulong u = 0;
        foreach (var b in c)
        {
            u = (u << 8) | b;
        }

        var parts = new List<string> { string.Create(Inv, $"as unsigned/enumerated {u}") };
        if (c.Length == 4)
        {
            parts.Add(string.Create(Inv, $"as real {BinaryPrimitives.ReadSingleBigEndian(c):G7}"));
            parts.Add($"as object {ProfileValue.FormatObject(ObjectIdentifier.FromRaw((uint)u))}");
            static bool In(byte b, int max) => b == 255 || b <= max;
            if ((c[1] == 255 || c[1] is >= 1 and <= 14) && (c[2] == 255 || c[2] is >= 1 and <= 34) && (c[3] == 255 || c[3] is >= 1 and <= 7))
            {
                parts.Add($"as date {ProfileValue.FormatDate(new BacnetDate(c[0], c[1], c[2], c[3]))}");
            }

            if (In(c[0], 23) && In(c[1], 59) && In(c[2], 59) && In(c[3], 99))
            {
                parts.Add($"as time {ProfileValue.FormatTime(new BacnetTime(c[0], c[1], c[2], c[3]))}");
            }
        }

        return $"  ({string.Join("; ", parts)})";
    }

    // ---- object identifiers ----------------------------------------------------------------------

    /// <summary>
    /// Convert both ways: "analog-value:3", "av:3" or "2:3" give the encoded 32-bit value; "0x00800003" or
    /// "8388611" give the type and instance.
    /// </summary>
    public static CalcResult ObjectId(string text)
    {
        text = text.Trim();
        ObjectIdentifier id;
        try
        {
            if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                id = ObjectIdentifier.FromRaw(uint.Parse(text[2..].Replace(" ", "", StringComparison.Ordinal), NumberStyles.HexNumber, Inv));
            }
            else if (uint.TryParse(text, NumberStyles.None, Inv, out var raw))
            {
                id = ObjectIdentifier.FromRaw(raw);
            }
            else if (text.Length == 11 && text.Replace(" ", "", StringComparison.Ordinal) is { Length: 8 } hex8 && uint.TryParse(hex8, NumberStyles.HexNumber, Inv, out var spaced))
            {
                id = ObjectIdentifier.FromRaw(spaced);
            }
            else
            {
                id = BacnetParse.ParseObject(text);
            }
        }
        catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException)
        {
            return CalcResult.Bad($"{ex.Message} Give analog-value:3, av:3, 2:3, 0x00800003 or 8388611.");
        }

        var name = BacnetNames.Of(id.Type);
        var raw32 = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(raw32, id.Raw);
        var w = new BacnetWriter();
        w.WriteObjectId(id);
        var sb = new StringBuilder();
        sb.AppendLine(Inv, $"Object: {name}:{id.Instance}  (type {(ushort)id.Type}{((ushort)id.Type >= 128 ? ", proprietary" : "")}, instance {id.Instance})");
        sb.AppendLine(Inv, $"Encoded: 0x{id.Raw:X8} = {id.Raw}  (octets {Hex(raw32)})");
        sb.AppendLine(Inv, $"As an application tag: {Hex(w.ToArray())}");
        if (id.Type == ObjectType.Device && id.Instance == ObjectIdentifier.MaxInstance)
        {
            sb.AppendLine("Instance 4194303 in a Device identifier is the wildcard: \"this device\" in ReadProperty requests.");
        }
        else if (id.Instance == ObjectIdentifier.MaxInstance)
        {
            sb.AppendLine("Instance 4194303 means uninitialized / not configured.");
        }

        return CalcResult.Good(sb.ToString());
    }

    // ---- dates and times -------------------------------------------------------------------------

    /// <summary>
    /// A BACnet Date [135 §20.2.12] both ways: "2026-12-07" (day of week worked out), "2026-12-07/1",
    /// "*-*-last/*", "*-even-*/6", or the four octets in hex ("7E 0C 07 01", or with the A4 tag).
    /// </summary>
    public static CalcResult Date(string text)
    {
        BacnetDate d;
        try
        {
            d = LooksLikeHex(text, 4) is { } octets ? new BacnetDate(octets[0], octets[1], octets[2], octets[3]) : ParseAnyDate(text);
        }
        catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException)
        {
            return CalcResult.Bad($"{ex.Message} Give 2026-12-07, 2026-12-07/1, *-*-last/*, or 4 octets in hex.");
        }

        var w = new BacnetWriter();
        w.WriteDate(d);
        var sb = new StringBuilder();
        sb.AppendLine(Inv, $"Date: {ProfileValue.FormatDate(d)}");
        sb.AppendLine(Inv, $"Means: {DescribeDate(d)}");
        sb.AppendLine(Inv, $"Octets: {d.YearMinus1900:X2} {d.Month:X2} {d.Day:X2} {d.DayOfWeek:X2}   as an application tag: {Hex(w.ToArray())}");
        var problems = DateProblems(d);
        foreach (var p in problems)
        {
            sb.AppendLine(Inv, $"WARN: {p}");
        }

        return new CalcResult(problems.Count == 0, sb.ToString());
    }

    /// <summary>A BACnet Time [135 §20.2.13] both ways: "14:30", "14:30:05.50", "*:*:*.*", or four octets.</summary>
    public static CalcResult Time(string text)
    {
        BacnetTime t;
        try
        {
            t = LooksLikeHex(text, 4) is { } o
                ? new BacnetTime(o[0], o[1], o[2], o[3])
                : text.Count(c => c == ':') == 2 && text.Contains('.', StringComparison.Ordinal)
                    ? ProfileValue.ParseTime(text.Trim())
                    : BacnetTime.FromTime(TimeOnly.Parse(text, Inv));
        }
        catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException)
        {
            return CalcResult.Bad($"{ex.Message} Give 14:30, 14:30:05.50, *:*:*.* or 4 octets in hex.");
        }

        var w = new BacnetWriter();
        w.WriteTime(t);
        var problems = new List<string>();
        Check(t.Hour, 23, "hour");
        Check(t.Minute, 59, "minute");
        Check(t.Second, 59, "second");
        Check(t.Hundredths, 99, "hundredths");
        var sb = new StringBuilder();
        sb.AppendLine(Inv, $"Time: {ProfileValue.FormatTime(t)}");
        var any = new[] { t.Hour, t.Minute, t.Second, t.Hundredths }.Any(b => b == BacnetTime.Unspecified);
        sb.AppendLine(any ? "Means: a pattern; * fields match any value." : "Means: one specific time.");
        sb.AppendLine(Inv, $"Octets: {t.Hour:X2} {t.Minute:X2} {t.Second:X2} {t.Hundredths:X2}   as an application tag: {Hex(w.ToArray())}");
        foreach (var p in problems)
        {
            sb.AppendLine(Inv, $"WARN: {p}");
        }

        return new CalcResult(problems.Count == 0, sb.ToString());

        void Check(byte b, int max, string what)
        {
            if (b != BacnetTime.Unspecified && b > max)
            {
                problems.Add(string.Create(Inv, $"{what} {b} is out of range (0–{max}, or 255 for any)."));
            }
        }
    }

    /// <summary>Parse a date: plain ISO (day of week filled in), or the profile form with words and wildcards.</summary>
    private static BacnetDate ParseAnyDate(string text)
    {
        text = text.Trim();
        if (!text.Contains('/', StringComparison.Ordinal) && !text.Contains('*', StringComparison.Ordinal)
            && DateOnly.TryParseExact(text, "yyyy-MM-dd", Inv, DateTimeStyles.None, out var plain))
        {
            return BacnetDate.FromDate(plain);
        }

        var words = text.Split('/');
        var p = words[0].Split('-');
        if (p.Length != 3)
        {
            throw new FormatException($"Date '{text}' should look like 2026-12-07/1.");
        }

        byte Field(string s, Dictionary<string, byte> names) =>
            s == "*" ? BacnetDate.Unspecified : names.TryGetValue(s.ToLowerInvariant(), out var n) ? n : byte.Parse(s, Inv);
        var year = p[0] == "*" ? BacnetDate.Unspecified : (byte)(int.Parse(p[0], Inv) - 1900);
        var month = Field(p[1], new() { ["odd"] = 13, ["even"] = 14 });
        var day = Field(p[2], new() { ["last"] = 32, ["odd"] = 33, ["even"] = 34 });
        var dow = words.Length > 1
            ? Field(words[1], new() { ["mon"] = 1, ["tue"] = 2, ["wed"] = 3, ["thu"] = 4, ["fri"] = 5, ["sat"] = 6, ["sun"] = 7 })
            : BacnetDate.Unspecified;
        return new BacnetDate(year, month, day, dow);
    }

    private static byte[]? LooksLikeHex(string text, int length)
    {
        var t = text.Trim();
        if (t.Contains('-', StringComparison.Ordinal) || t.Contains(':', StringComparison.Ordinal) || t.Contains('*', StringComparison.Ordinal) || t.Contains('/', StringComparison.Ordinal))
        {
            return null;
        }

        try
        {
            var b = FrameDecoder.ParseHex(t);
            if (b.Length == length + 1 && (b[0] == 0xA4 || b[0] == 0xB4))
            {
                return b[1..];
            }

            return b.Length == length ? b : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>A date in words: "Monday 7 December 2026", "the last day of every month, any day of week".</summary>
    public static string DescribeDate(BacnetDate d)
    {
        if (d.ToDate() is { } exact)
        {
            var real = BacnetDate.FromDate(exact).DayOfWeek;
            var dowText = d.DayOfWeek == BacnetDate.Unspecified || d.DayOfWeek == real
                ? exact.ToString("dddd d MMMM yyyy", Inv)
                : exact.ToString("d MMMM yyyy", Inv) + $" (but day of week {d.DayOfWeek} does not match: it is a {exact.DayOfWeek})";
            return dowText;
        }

        var dayNames = new[] { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };
        var day = d.Day switch
        {
            BacnetDate.Unspecified => "any day",
            32 => "the last day",
            33 => "odd days",
            34 => "even days",
            _ => $"day {d.Day}",
        };
        var month = d.Month switch
        {
            BacnetDate.Unspecified => "of every month",
            13 => "of odd months",
            14 => "of even months",
            >= 1 and <= 12 => "of " + CultureInfo.InvariantCulture.DateTimeFormat.GetMonthName(d.Month),
            _ => $"of month {d.Month}",
        };
        var year = d.Year is { } y ? $"in {y}" : "in every year";
        var dow = d.DayOfWeek switch
        {
            BacnetDate.Unspecified => "any day of week",
            >= 1 and <= 7 => $"only on {dayNames[d.DayOfWeek - 1]}s",
            _ => $"day of week {d.DayOfWeek}",
        };
        return $"{day} {month} {year}, {dow}";
    }

    private static List<string> DateProblems(BacnetDate d)
    {
        var p = new List<string>();
        if (d.Month != BacnetDate.Unspecified && d.Month is < 1 or > 14)
        {
            p.Add($"month {d.Month} is not valid (1–12, 13 odd, 14 even, 255 any).");
        }

        if (d.Day != BacnetDate.Unspecified && d.Day is < 1 or > 34)
        {
            p.Add($"day {d.Day} is not valid (1–31, 32 last, 33 odd, 34 even, 255 any).");
        }

        if (d.DayOfWeek != BacnetDate.Unspecified && d.DayOfWeek is < 1 or > 7)
        {
            p.Add($"day of week {d.DayOfWeek} is not valid (1 Monday … 7 Sunday, 255 any).");
        }

        if (d.Year is { } y && d.Month is >= 1 and <= 12 && d.Day is >= 1 and <= 31 && d.Day > DateTime.DaysInMonth(y, d.Month))
        {
            p.Add(string.Create(Inv, $"{y}-{d.Month:00} has only {DateTime.DaysInMonth(y, d.Month)} days."));
        }

        if (d.ToDate() is { } exact && d.DayOfWeek != BacnetDate.Unspecified && BacnetDate.FromDate(exact).DayOfWeek != d.DayOfWeek)
        {
            p.Add($"the day of week does not match the date; devices differ on whether such a date ever matches.");
        }

        return p;
    }
}
