using System.Globalization;
using System.Text.Json.Nodes;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Emulation;

/// <summary>
/// Values in a device profile. A value is written as typed JSON (<c>{"type":"real","value":21.5}</c>) only when
/// that form encodes back to exactly the same octets; anything else (constructed values, context tags,
/// proprietary data, odd encodings) is kept as raw application-encoded hex, so a clone round-trips exactly.
/// </summary>
public static class ProfileValue
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static byte[] Encode(IReadOnlyList<BacnetValue> values)
    {
        var w = new BacnetWriter();
        foreach (var v in values)
        {
            w.WriteValue(v);
        }

        return w.ToArray();
    }

    public static List<BacnetValue> Decode(byte[] data)
    {
        var r = new BacnetReader(data);
        var list = new List<BacnetValue>();
        while (!r.EndOfData)
        {
            list.Add(r.ReadAnyValue());
        }

        return list;
    }

    public static bool SameOctets(IReadOnlyList<BacnetValue>? a, IReadOnlyList<BacnetValue>? b) =>
        a is null || b is null ? a is null && b is null : Encode(a).AsSpan().SequenceEqual(Encode(b));

    /// <summary>Store <paramref name="values"/> in <paramref name="entry"/>: typed where exact, raw otherwise.</summary>
    public static void Store(ProfileProperty entry, IReadOnlyList<BacnetValue> values)
    {
        entry.Value = null;
        entry.Values = null;
        entry.Raw = null;
        if (values.Count == 1 && ToTyped(values[0]) is { } one)
        {
            entry.Value = one;
            return;
        }

        if (values.Count != 1)
        {
            var typed = values.Select(ToTyped).ToList();
            if (typed.All(t => t is not null))
            {
                entry.Values = [.. typed.Cast<JsonObject>()];
                return;
            }
        }

        entry.Raw = Convert.ToHexString(Encode(values));
    }

    /// <summary>The values an entry holds (raw, a list, or one value).</summary>
    public static IReadOnlyList<BacnetValue> Load(ProfileProperty entry) =>
        entry.Raw is { } raw ? Decode(FrameDecoder.ParseHex(raw))
        : entry.Values is { } list ? [.. list.Select(FromTyped)]
        : entry.Value is { } one ? [FromTyped(one)]
        : [];

    /// <summary>Typed form of one value, or null when no typed form encodes to the same octets.</summary>
    public static JsonObject? ToTyped(BacnetValue v)
    {
        static JsonObject Node(string type, JsonNode? value) => value is null ? new JsonObject { ["type"] = type } : new JsonObject { ["type"] = type, ["value"] = value };
        JsonObject? typed = v switch
        {
            BacnetValue.NullValue => Node("null", null),
            BacnetValue.BooleanValue b => Node("boolean", b.Value),
            BacnetValue.UnsignedValue u => Node("unsigned", u.Value),
            BacnetValue.SignedValue s => Node("signed", s.Value),
            BacnetValue.RealValue r => Node("real", float.IsFinite(r.Value) ? JsonValue.Create(r.Value) : r.Value.ToString(Inv)),
            BacnetValue.DoubleValue d => Node("double", double.IsFinite(d.Value) ? JsonValue.Create(d.Value) : d.Value.ToString(Inv)),
            BacnetValue.OctetStringValue o => Node("octets", Convert.ToHexString(o.Value)),
            BacnetValue.CharacterStringValue c when c.Value.IsWellFormed && c.Value.CharacterSet == CharacterSet.Utf8 => Node("string", c.Value.Value),
            BacnetValue.CharacterStringValue c when c.Value.IsWellFormed && c.Value.CodePage == 0 => new JsonObject { ["type"] = "string", ["value"] = c.Value.Value, ["charset"] = BacnetNames.Of(c.Value.CharacterSet) },
            BacnetValue.BitStringValue b => Node("bits", b.Value.ToString()),
            BacnetValue.EnumeratedValue e => Node("enumerated", e.Value),
            BacnetValue.DateValue d => Node("date", FormatDate(d.Value)),
            BacnetValue.TimeValue t => Node("time", FormatTime(t.Value)),
            BacnetValue.ObjectIdValue o => Node("object", FormatObject(o.Value)),
            _ => null,
        };
        if (typed is null)
        {
            return null;
        }

        try
        {
            // Through text and back, as a saved profile would be read.
            var back = FromTyped((JsonObject)JsonNode.Parse(typed.ToJsonString())!);
            return SameOctets([back], [v]) ? typed : null;
        }
        catch (Exception ex) when (ex is FormatException or InvalidOperationException or OverflowException or ArgumentException)
        {
            return null;
        }
    }

    public static BacnetValue FromTyped(JsonObject node)
    {
        var type = node["type"]?.GetValue<string>() ?? throw new FormatException("A typed value needs \"type\".");
        var value = node["value"];
        string Text() => value?.GetValueKind() == System.Text.Json.JsonValueKind.String ? value.GetValue<string>() : value?.ToJsonString() ?? throw new FormatException($"A {type} value needs \"value\".");
        return type switch
        {
            "null" => BacnetValue.Null,
            "boolean" => BacnetValue.Of(value!.GetValue<bool>()),
            "unsigned" => BacnetValue.Unsigned(ulong.Parse(Text(), Inv)),
            "signed" => BacnetValue.Signed(long.Parse(Text(), Inv)),
            "real" => BacnetValue.Real(float.Parse(Text(), NumberStyles.Float, Inv)),
            "double" => BacnetValue.Double(double.Parse(Text(), NumberStyles.Float, Inv)),
            "octets" => new BacnetValue.OctetStringValue(FrameDecoder.ParseHex(Text())),
            "string" => new BacnetValue.CharacterStringValue(node["charset"] is { } cs
                ? BacnetCharacterString.Create(BacnetParse.ParseEnum<CharacterSet>(cs.GetValue<string>()), Text())
                : BacnetCharacterString.Utf8(Text())),
            "bits" => new BacnetValue.BitStringValue(BacnetBitString.Parse(Text())),
            "enumerated" => BacnetValue.Enumerated(uint.Parse(Text(), Inv)),
            "date" => new BacnetValue.DateValue(ParseDate(Text())),
            "time" => new BacnetValue.TimeValue(ParseTime(Text())),
            "object" => new BacnetValue.ObjectIdValue(BacnetParse.ParseObject(Text())),
            _ => throw new FormatException($"Unknown value type '{type}'. Use one of: {string.Join(", ", BacnetParse.ValueTypes)}."),
        };
    }

    // ---- names and identifiers --------------------------------------------------------------------

    /// <summary>"present-value", or the number for proprietary and unknown properties.</summary>
    public static string PropertyName(PropertyIdentifier p) => BacnetNames.Of(p) is var n && (n.StartsWith("proprietary-", StringComparison.Ordinal) || n.StartsWith("unknown-", StringComparison.Ordinal))
        ? ((uint)p).ToString(Inv)
        : n;

    /// <summary>"analog-input:1", or "130:1" for proprietary object types.</summary>
    public static string FormatObject(ObjectIdentifier id) => BacnetNames.Of(id.Type) is var n && (n.StartsWith("proprietary-", StringComparison.Ordinal) || n.StartsWith("unknown-", StringComparison.Ordinal))
        ? string.Create(Inv, $"{(ushort)id.Type}:{id.Instance}")
        : string.Create(Inv, $"{n}:{id.Instance}");

    /// <summary>"error:property:unknown-property" style text of an error.</summary>
    public static string FormatError(BacnetError e) => $"{BacnetNames.Of(e.Class)}:{BacnetNames.Of(e.Code)}";

    public static BacnetError ParseError(string text)
    {
        var p = text.Split(':', 2, StringSplitOptions.TrimEntries);
        return p.Length == 2
            ? new BacnetError(BacnetParse.ParseEnum<ErrorClass>(p[0]), BacnetParse.ParseEnum<ErrorCode>(p[1]))
            : throw new FormatException($"Error '{text}' should look like property:unknown-property.");
    }

    /// <summary>Date as year-month-day/day-of-week, numbers or * for unspecified: "2026-12-05/6", "*-*-*/1".</summary>
    public static string FormatDate(BacnetDate d)
    {
        static string N(byte b) => b == BacnetDate.Unspecified ? "*" : b.ToString("00", CultureInfo.InvariantCulture);
        var year = d.YearMinus1900 == BacnetDate.Unspecified ? "*" : (1900 + d.YearMinus1900).ToString(Inv);
        return $"{year}-{N(d.Month)}-{N(d.Day)}/{(d.DayOfWeek == BacnetDate.Unspecified ? "*" : d.DayOfWeek.ToString(Inv))}";
    }

    public static BacnetDate ParseDate(string text)
    {
        var slash = text.Split('/');
        var p = slash[0].Split('-');
        if (p.Length != 3)
        {
            throw new FormatException($"Date '{text}' should look like 2026-12-05/6 (year-month-day/day-of-week, * for any).");
        }

        static byte B(string s) => s == "*" ? BacnetDate.Unspecified : byte.Parse(s, CultureInfo.InvariantCulture);
        var year = p[0] == "*" ? BacnetDate.Unspecified : (byte)(int.Parse(p[0], Inv) - 1900);
        return new BacnetDate(year, B(p[1]), B(p[2]), slash.Length > 1 ? B(slash[1]) : BacnetDate.Unspecified);
    }

    /// <summary>Time as hour:minute:second.hundredths, * for unspecified: "14:30:00.00".</summary>
    public static string FormatTime(BacnetTime t)
    {
        static string N(byte b) => b == BacnetTime.Unspecified ? "*" : b.ToString("00", CultureInfo.InvariantCulture);
        return $"{N(t.Hour)}:{N(t.Minute)}:{N(t.Second)}.{N(t.Hundredths)}";
    }

    public static BacnetTime ParseTime(string text)
    {
        var p = text.Split(':', '.');
        if (p.Length != 4)
        {
            throw new FormatException($"Time '{text}' should look like 14:30:00.00 (* for any part).");
        }

        static byte B(string s) => s == "*" ? BacnetTime.Unspecified : byte.Parse(s, CultureInfo.InvariantCulture);
        return new BacnetTime(B(p[0]), B(p[1]), B(p[2]), B(p[3]));
    }
}
