using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Project.Export;

/// <summary>Trend Log records as CSV: one row per record, time stamps as the device recorded them (local time, ISO 8601).</summary>
public static class TrendCsv
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static void Write(TextWriter output, IEnumerable<TrendRecord> records)
    {
        output.WriteLine("timestamp,sequence,kind,value,in_alarm,fault,overridden,out_of_service");
        foreach (var r in records)
        {
            var log = r.Record;
            var flags = log.StatusFlags;
            bool? Flag(int i) => flags is { } f && f.Count > i ? f[i] : null;
            output.WriteLine(string.Join(",",
                Timestamp(log.Timestamp),
                r.Sequence?.ToString(Inv) ?? "",
                BacnetNames.Of(log.Kind),
                Escape(Value(log)),
                Bool(Flag(0)),
                Bool(Flag(1)),
                Bool(Flag(2)),
                Bool(Flag(3))));
        }
    }

    public static string Timestamp(BacnetDateTime t)
    {
        var d = t.Date;
        var tm = t.Time;
        if (d.Year is not { } year || d.Month is 0 or > 12 || d.Day is 0 or > 31 || tm.Hour > 23 || tm.Minute > 59 || tm.Second > 59)
        {
            return t.ToString();
        }

        var hundredths = tm.Hundredths > 99 ? 0 : tm.Hundredths;
        return string.Create(Inv, $"{year:0000}-{d.Month:00}-{d.Day:00}T{tm.Hour:00}:{tm.Minute:00}:{tm.Second:00}.{hundredths:00}");
    }

    /// <summary>The record's datum as text: a number for Real/Unsigned/Signed, true/false, else its description.</summary>
    public static string Value(LogRecord log) => log.Value switch
    {
        BacnetValue.RealValue v => v.Value.ToString("R", Inv),
        BacnetValue.UnsignedValue v => v.Value.ToString(Inv),
        BacnetValue.SignedValue v => v.Value.ToString(Inv),
        BacnetValue.EnumeratedValue v => v.Value.ToString(Inv),
        BacnetValue.BooleanValue v => v.Value ? "true" : "false",
        BacnetValue.NullValue => "",
        { } v => v.ToString(),
        null when log.Failure is { } f => f.ToString(),
        null when log.AnyValue is { } any => string.Join(" ", any),
        _ => "",
    };

    private static string Bool(bool? b) => b is null ? "" : b.Value ? "1" : "0";

    private static string Escape(string s) =>
        s.Contains(',', StringComparison.Ordinal) || s.Contains('"', StringComparison.Ordinal) || s.Contains('\n', StringComparison.Ordinal)
            ? "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""
            : s;
}
