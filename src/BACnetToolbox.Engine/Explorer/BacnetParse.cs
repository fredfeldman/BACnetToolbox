using System.Globalization;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>Turns user text into BACnet identifiers and values (CLI arguments, app input boxes).</summary>
public static class BacnetParse
{
    private static readonly Dictionary<string, ObjectType> ObjectAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["ai"] = ObjectType.AnalogInput,
        ["ao"] = ObjectType.AnalogOutput,
        ["av"] = ObjectType.AnalogValue,
        ["bi"] = ObjectType.BinaryInput,
        ["bo"] = ObjectType.BinaryOutput,
        ["bv"] = ObjectType.BinaryValue,
        ["msi"] = ObjectType.MultiStateInput,
        ["mso"] = ObjectType.MultiStateOutput,
        ["msv"] = ObjectType.MultiStateValue,
        ["dev"] = ObjectType.Device,
        ["nc"] = ObjectType.NotificationClass,
        ["sch"] = ObjectType.Schedule,
        ["cal"] = ObjectType.Calendar,
        ["tl"] = ObjectType.TrendLog,
        ["al"] = ObjectType.AuditLog,
        ["file"] = ObjectType.File,
        ["ee"] = ObjectType.EventEnrollment,
    };

    private static readonly Dictionary<string, PropertyIdentifier> PropertyAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["pv"] = PropertyIdentifier.PresentValue,
        ["name"] = PropertyIdentifier.ObjectName,
        ["pa"] = PropertyIdentifier.PriorityArray,
        ["rd"] = PropertyIdentifier.RelinquishDefault,
        ["oos"] = PropertyIdentifier.OutOfService,
    };

    private static readonly Lazy<Dictionary<string, ObjectType>> ObjectNames = new(() => NamesOf<ObjectType>());
    private static readonly Lazy<Dictionary<string, PropertyIdentifier>> PropertyNames = new(() => NamesOf<PropertyIdentifier>());

    private static Dictionary<string, T> NamesOf<T>()
        where T : struct, Enum =>
        Enum.GetValues<T>().GroupBy(BacnetNames.Of).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

    /// <summary>"analog-value:1", "analog-value,1", "av:1" or "2:1".</summary>
    public static ObjectIdentifier ParseObject(string text)
    {
        var sep = text.LastIndexOfAny([':', ',']);
        if (sep <= 0 || !uint.TryParse(text[(sep + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var instance))
        {
            throw new FormatException($"Object '{text}' should look like analog-value:1, av:1 or 2:1.");
        }

        var typeText = text[..sep].Trim();
        ObjectType type;
        if (ushort.TryParse(typeText, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            type = (ObjectType)n;
        }
        else if (!ObjectAliases.TryGetValue(typeText, out type) && !ObjectNames.Value.TryGetValue(typeText, out type))
        {
            throw new FormatException($"Unknown object type '{typeText}'.");
        }

        return new ObjectIdentifier(type, instance);
    }

    /// <summary>"present-value", "pv" or "85".</summary>
    public static PropertyIdentifier ParseProperty(string text)
    {
        if (uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            return (PropertyIdentifier)n;
        }

        return PropertyAliases.TryGetValue(text, out var p) || PropertyNames.Value.TryGetValue(text, out p)
            ? p
            : throw new FormatException($"Unknown property '{text}'.");
    }

    /// <summary>Any BACnet enumeration by its standard name ("unknown-property", "read-property") or number.</summary>
    public static T ParseEnum<T>(string text)
        where T : struct, Enum
    {
        if (ulong.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var n))
        {
            return (T)Enum.ToObject(typeof(T), n);
        }

        return EnumNames<T>.Map.TryGetValue(text.Trim(), out var value)
            ? value
            : throw new FormatException($"Unknown {typeof(T).Name} '{text}'.");
    }

    private static class EnumNames<T>
        where T : struct, Enum
    {
        public static readonly Dictionary<string, T> Map = NamesOf<T>();
    }

    public static readonly string[] ValueTypes =["null", "boolean", "unsigned", "signed", "real", "double", "string", "enumerated", "date", "time", "object", "bits", "octets"];

    /// <summary>
    /// Parse a value to write. Without <paramref name="type"/> the type follows the property: Present_Value
    /// and Relinquish_Default of analog objects are Real, of binary objects Enumerated (active/inactive),
    /// of multi-state objects Unsigned. Otherwise numbers become Unsigned/Signed/Real and other text a string.
    /// </summary>
    public static BacnetValue ParseValue(string text, string? type, ObjectIdentifier target, PropertyIdentifier property)
    {
        type ??= InferType(text, target, property);
        var inv = CultureInfo.InvariantCulture;
        return type.ToLowerInvariant() switch
        {
            "null" => BacnetValue.Null,
            "boolean" or "bool" => BacnetValue.Of(text.ToLowerInvariant() switch
            {
                "true" or "1" or "on" => true,
                "false" or "0" or "off" => false,
                _ => throw new FormatException($"'{text}' is not a boolean."),
            }),
            "unsigned" => BacnetValue.Unsigned(ulong.Parse(text, inv)),
            "signed" => BacnetValue.Signed(long.Parse(text, inv)),
            "real" => BacnetValue.Real(float.Parse(text, NumberStyles.Float, inv)),
            "double" => BacnetValue.Double(double.Parse(text, NumberStyles.Float, inv)),
            "string" => BacnetValue.String(text),
            "enumerated" or "enum" => BacnetValue.Enumerated(text.ToLowerInvariant() switch
            {
                "active" => 1,
                "inactive" => 0,
                _ when property == PropertyIdentifier.Units && !uint.TryParse(text, NumberStyles.None, inv, out _) => (uint)ParseEnum<EngineeringUnits>(text),
                _ => uint.Parse(text, inv),
            }),
            "date" => new BacnetValue.DateValue(BacnetDate.FromDate(DateOnly.Parse(text, inv))),
            "time" => new BacnetValue.TimeValue(ParseTime(text)),
            "object" => new BacnetValue.ObjectIdValue(ParseObject(text)),
            "bits" => new BacnetValue.BitStringValue(BacnetBitString.Parse(text)),
            "octets" => new BacnetValue.OctetStringValue(Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal))),
            _ => throw new FormatException($"Unknown value type '{type}'. Use one of: {string.Join(", ", ValueTypes)}."),
        };
    }

    /// <summary>
    /// Initial values for CreateObject: <c>PROPERTY=VALUE</c> items separated by <c>;</c> or new lines (a value
    /// with a <c>;</c> in it cannot be given this way). Types follow the property as in <see cref="ParseValue"/>.
    /// </summary>
    public static IReadOnlyList<PropertyValue> ParsePropertyValues(string text, ObjectIdentifier target)
    {
        var values = new List<PropertyValue>();
        foreach (var raw in text.Split([';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = raw.IndexOf('=', StringComparison.Ordinal);
            if (eq <= 0)
            {
                throw new FormatException($"'{raw}': use PROPERTY=VALUE.");
            }

            var property = ParseProperty(raw[..eq].Trim());
            var value = raw[(eq + 1)..].Trim();
            if (value is ['"', .., '"'])
            {
                value = value[1..^1];
            }

            values.Add(new PropertyValue(property, null, [ParseValue(value, property == PropertyIdentifier.ObjectName ? "string" : null, target, property)]));
        }

        return values;
    }

    /// <summary>An object type alone: <c>analog-value</c>, <c>av</c> or <c>2</c> (not an object with an instance).</summary>
    public static ObjectType ParseObjectType(string text) =>
        text.Contains(':', StringComparison.Ordinal) || text.Contains(',', StringComparison.Ordinal)
            ? throw new FormatException($"'{text}' is an object; give only its type (e.g. analog-value), and the instance separately.")
            : ParseObject(text.Trim() + ":0").Type;

    private static string InferType(string text, ObjectIdentifier target, PropertyIdentifier property)
    {
        if (text.Equals("null", StringComparison.OrdinalIgnoreCase))
        {
            return "null";
        }

        if (property is PropertyIdentifier.PresentValue or PropertyIdentifier.RelinquishDefault)
        {
            switch (target.Type)
            {
                case ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue or ObjectType.Loop:
                    return "real";
                case ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue:
                    return "enumerated";
                case ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue:
                    return "unsigned";
            }
        }

        // Properties that are REAL wherever they appear [135 §12]: a bare "35" must not go out as Unsigned.
        if (property is PropertyIdentifier.HighLimit or PropertyIdentifier.LowLimit or PropertyIdentifier.Deadband or PropertyIdentifier.CovIncrement
            or PropertyIdentifier.Resolution or PropertyIdentifier.MinPresValue or PropertyIdentifier.MaxPresValue
            && target.Type is not (ObjectType.LargeAnalogValue or ObjectType.IntegerValue or ObjectType.PositiveIntegerValue))
        {
            return "real";
        }

        // Enumerated wherever they appear: a bare "62" must not go out as Unsigned.
        if (property is PropertyIdentifier.Units or PropertyIdentifier.Polarity or PropertyIdentifier.Reliability or PropertyIdentifier.NotifyType
            or PropertyIdentifier.EventState or PropertyIdentifier.ObjectType or PropertyIdentifier.SegmentationSupported)
        {
            return "enumerated";
        }

        if (property is PropertyIdentifier.OutOfService || text.Equals("true", StringComparison.OrdinalIgnoreCase) || text.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return "boolean";
        }

        var inv = CultureInfo.InvariantCulture;
        if (ulong.TryParse(text, NumberStyles.None, inv, out _))
        {
            return "unsigned";
        }

        if (long.TryParse(text, NumberStyles.AllowLeadingSign, inv, out _))
        {
            return "signed";
        }

        return double.TryParse(text, NumberStyles.Float, inv, out _) ? "real" : "string";
    }

    private static BacnetTime ParseTime(string text)
    {
        var t = TimeOnly.Parse(text, CultureInfo.InvariantCulture);
        return new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10));
    }
}
