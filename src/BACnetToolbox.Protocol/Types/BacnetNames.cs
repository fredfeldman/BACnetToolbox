using System.Collections.Concurrent;
using System.Text;

namespace BACnetToolbox.Protocol;

/// <summary>
/// Converts enum members to the hyphenated names used in the standard's ASN.1
/// (e.g. <c>ObjectType.AnalogInput</c> → <c>analog-input</c>). Values that have no member
/// (proprietary or newer than our tables) are shown as <c>proprietary-N</c> / <c>unknown-N</c>.
/// </summary>
public static class BacnetNames
{
    private static readonly ConcurrentDictionary<(Type, ulong), string> Cache = new();

    public static string Of<TEnum>(TEnum value)
        where TEnum : struct, Enum
    {
        var number = Convert.ToUInt64(value, System.Globalization.CultureInfo.InvariantCulture);
        return Cache.GetOrAdd((typeof(TEnum), number), static (key, v) => Build(v), value);
    }

    private static string Build<TEnum>(TEnum value)
        where TEnum : struct, Enum
    {
        if (!Enum.IsDefined(value))
        {
            var number = Convert.ToUInt64(value, System.Globalization.CultureInfo.InvariantCulture);
            return IsProprietary(typeof(TEnum), number) ? $"proprietary-{number}" : $"unknown-{number}";
        }

        var name = value.ToString();
        var sb = new StringBuilder(name.Length + 8);
        for (var i = 0; i < name.Length; i++)
        {
            var c = name[i];
            if (char.IsUpper(c) && i > 0 && !char.IsUpper(name[i - 1]))
            {
                sb.Append('-');
            }
            else if (char.IsDigit(c) && i > 0 && !char.IsDigit(name[i - 1]))
            {
                sb.Append('-');
            }

            sb.Append(char.ToLowerInvariant(c));
        }

        return sb.ToString();
    }

    private static bool IsProprietary(Type type, ulong n) =>
        type == typeof(ObjectType) ? n is >= 128 and <= 1023
        : type == typeof(PropertyIdentifier) ? n is >= 512 and <= 4194303
        : type == typeof(ErrorClass) || type == typeof(RejectReason) || type == typeof(AbortReason) ? n >= 64
        : type == typeof(ErrorCode) ? n >= 256
        : type == typeof(NetworkMessageType) ? n >= 0x80
        : type == typeof(EngineeringUnits) && n is >= 256 and <= 47807 or >= 50000 and <= 65535;
}
