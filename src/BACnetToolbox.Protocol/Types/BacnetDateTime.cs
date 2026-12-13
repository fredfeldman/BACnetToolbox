namespace BACnetToolbox.Protocol;

/// <summary>
/// BACnet Date [135 §20.2.12], kept as the four raw octets so wildcards and special values survive.
/// 255 in any field = unspecified. Month 13/14 = odd/even months; day 32 = last day of month,
/// 33/34 = odd/even days. Day of week 1 = Monday … 7 = Sunday.
/// </summary>
public readonly record struct BacnetDate(byte YearMinus1900, byte Month, byte Day, byte DayOfWeek)
{
    public const byte Unspecified = 255;

    public int? Year => YearMinus1900 == Unspecified ? null : 1900 + YearMinus1900;

    public static BacnetDate FromDate(DateOnly date)
    {
        if (date.Year is < 1900 or > 2154)
        {
            throw new ArgumentOutOfRangeException(nameof(date), "BACnet dates cover 1900–2154.");
        }

        var dow = date.DayOfWeek == System.DayOfWeek.Sunday ? 7 : (int)date.DayOfWeek;
        return new BacnetDate((byte)(date.Year - 1900), (byte)date.Month, (byte)date.Day, (byte)dow);
    }

    /// <summary>The date if every field is specific and valid, otherwise null.</summary>
    public DateOnly? ToDate()
    {
        if (Year is not { } y || Month is < 1 or > 12 || Day < 1 || Day > DateTime.DaysInMonth(y, Month))
        {
            return null;
        }

        return new DateOnly(y, Month, Day);
    }

    public override string ToString()
    {
        var year = Year?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "*";
        var month = Month switch
        {
            Unspecified => "*",
            13 => "odd",
            14 => "even",
            _ => Month.ToString("00", System.Globalization.CultureInfo.InvariantCulture),
        };
        var day = Day switch
        {
            Unspecified => "*",
            32 => "last",
            33 => "odd",
            34 => "even",
            _ => Day.ToString("00", System.Globalization.CultureInfo.InvariantCulture),
        };
        var dow = DayOfWeek switch
        {
            Unspecified => "*",
            >= 1 and <= 7 => new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" }[DayOfWeek - 1],
            _ => $"?{DayOfWeek}",
        };
        return $"{year}-{month}-{day} ({dow})";
    }
}

/// <summary>BACnet Time [135 §20.2.13]: hour, minute, second, hundredths; 255 = unspecified.</summary>
public readonly record struct BacnetTime(byte Hour, byte Minute, byte Second, byte Hundredths)
{
    public const byte Unspecified = 255;

    public static BacnetTime FromTime(TimeOnly time) =>
        new((byte)time.Hour, (byte)time.Minute, (byte)time.Second, (byte)(time.Millisecond / 10));

    public override string ToString()
    {
        static string F(byte b) => b == Unspecified ? "*" : b.ToString("00", System.Globalization.CultureInfo.InvariantCulture);
        return $"{F(Hour)}:{F(Minute)}:{F(Second)}.{F(Hundredths)}";
    }
}
