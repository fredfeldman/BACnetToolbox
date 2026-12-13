using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>
/// Date matching for Calendar and Schedule objects [135 §12.9, §12.24, §21]: BACnet date patterns with wildcards,
/// date ranges and week-n-day entries.
/// </summary>
public static class CalendarMath
{
    private const byte Any = BacnetDate.Unspecified;

    /// <summary>Monday = 1 … Sunday = 7.</summary>
    public static int DayOfWeek(DateOnly d) => d.DayOfWeek == System.DayOfWeek.Sunday ? 7 : (int)d.DayOfWeek;

    /// <summary>A date pattern: 255 = any; month 13/14 odd/even; day 32 last, 33/34 odd/even [135 §20.2.12].</summary>
    public static bool Matches(BacnetDate pattern, DateOnly d)
    {
        if (pattern.YearMinus1900 != Any && pattern.YearMinus1900 + 1900 != d.Year)
        {
            return false;
        }

        var monthOk = pattern.Month switch
        {
            Any => true,
            13 => d.Month % 2 == 1,
            14 => d.Month % 2 == 0,
            _ => pattern.Month == d.Month,
        };
        var dayOk = pattern.Day switch
        {
            Any => true,
            32 => d.Day == DateTime.DaysInMonth(d.Year, d.Month),
            33 => d.Day % 2 == 1,
            34 => d.Day % 2 == 0,
            _ => pattern.Day == d.Day,
        };
        return monthOk && dayOk && (pattern.DayOfWeek == Any || pattern.DayOfWeek == DayOfWeek(d));
    }

    /// <summary>A date range; an end that is not a full date (all wildcards) leaves that side open.</summary>
    public static bool Contains(DateRange range, DateOnly d) =>
        (range.Start.ToDate() is not { } start || d >= start) && (range.End.ToDate() is not { } end || d <= end);

    /// <summary>
    /// Week-n-day: month (13/14 odd/even), week of month (1 = days 1–7 … 5 = days 29–31, 6 = the last 7 days; 7–9 =
    /// the 7 days before those), day of week; 255 = any.
    /// </summary>
    public static bool MatchesWeekNDay(byte month, byte week, byte dayOfWeek, DateOnly d)
    {
        var monthOk = month switch
        {
            Any => true,
            13 => d.Month % 2 == 1,
            14 => d.Month % 2 == 0,
            _ => month == d.Month,
        };
        var last = DateTime.DaysInMonth(d.Year, d.Month);
        var weekOk = week switch
        {
            Any => true,
            >= 1 and <= 5 => (d.Day - 1) / 7 + 1 == week,
            >= 6 and <= 9 => d.Day > last - (7 * (week - 5)) && d.Day <= last - (7 * (week - 6)),
            _ => false,
        };
        return monthOk && weekOk && (dayOfWeek == Any || dayOfWeek == DayOfWeek(d));
    }

    public static bool Matches(CalendarEntry entry, DateOnly d) =>
        entry.Date is { } date ? Matches(date, d)
        : entry.Range is { } range ? Contains(range, d)
        : entry.WeekNDay is [var m, var w, var dow] && MatchesWeekNDay(m, w, dow, d);

    /// <summary>A Calendar object's Present_Value for <paramref name="d"/>: true if any Date_List entry matches.</summary>
    public static bool CalendarIsActive(SimObject calendar, DateOnly d) =>
        Typed<CalendarEntry>(calendar, PropertyIdentifier.DateList).Any(e => Matches(e, d));

    /// <summary>The typed items of a constructed property (empty if missing or undecodable).</summary>
    public static IReadOnlyList<T> Typed<T>(SimObject o, PropertyIdentifier p)
    {
        if (o.Get(p) is not { } values)
        {
            return [];
        }

        var decoded = PropertyDatatypes.Decode(p, null, values, o.Type);
        return decoded.Value is { } typed ? [.. typed.Items.OfType<T>()] : [];
    }
}

/// <summary>Works out a Schedule object's Present_Value for a moment [135 §12.24.4].</summary>
public static class ScheduleMath
{
    /// <summary>
    /// Outside Effective_Period: Schedule_Default. Otherwise the exception events that apply today, highest
    /// priority (1) first: the latest time-value at or before the time of day that is not NULL wins. Then today's
    /// Weekly_Schedule entry the same way, then Schedule_Default. Each day starts afresh at midnight.
    /// </summary>
    /// <param name="calendar">Finds a Calendar object of this device by its identifier (for exception events that refer to one).</param>
    public static BacnetValue Evaluate(SimObject schedule, DateTime now, Func<ObjectIdentifier, SimObject?> calendar)
    {
        var fallback = schedule.Get(PropertyIdentifier.ScheduleDefault) is [var d] ? d : BacnetValue.Null;
        var today = DateOnly.FromDateTime(now);
        var time = TimeOnly.FromDateTime(now);
        if (CalendarMath.Typed<DateRange>(schedule, PropertyIdentifier.EffectivePeriod) is [var period] && !CalendarMath.Contains(period, today))
        {
            return fallback;
        }

        var events = CalendarMath.Typed<SpecialEvent>(schedule, PropertyIdentifier.ExceptionSchedule)
            .Select((e, i) => (Event: e, Order: i))
            .Where(x => x.Event.Entry is { } entry ? CalendarMath.Matches(entry, today)
                : x.Event.CalendarReference is { } cal && calendar(cal) is { } c && CalendarMath.CalendarIsActive(c, today))
            .OrderBy(x => x.Event.Priority).ThenBy(x => x.Order);
        foreach (var (e, _) in events)
        {
            if (InEffect(e.TimeValues, time) is { } v and not BacnetValue.NullValue)
            {
                return v;
            }
        }

        var week = CalendarMath.Typed<DailySchedule>(schedule, PropertyIdentifier.WeeklySchedule);
        var day = CalendarMath.DayOfWeek(today);
        if (week.Count >= day && InEffect(week[day - 1].Entries, time) is { } w and not BacnetValue.NullValue)
        {
            return w;
        }

        return fallback;
    }

    /// <summary>The value of the latest time-value at or before <paramref name="time"/> (255 fields count as 0).</summary>
    public static BacnetValue? InEffect(IEnumerable<TimeValue> entries, TimeOnly time)
    {
        static TimeOnly At(BacnetTime t) => new(Clamp(t.Hour, 23), Clamp(t.Minute, 59), Clamp(t.Second, 59), Clamp(t.Hundredths, 99) * 10);
        static int Clamp(byte b, int max) => b == BacnetTime.Unspecified ? 0 : Math.Min((int)b, max);
        return entries.Select(e => (At: At(e.Time), e.Value)).Where(e => e.At <= time).OrderBy(e => e.At).Select(e => e.Value).LastOrDefault();
    }
}
