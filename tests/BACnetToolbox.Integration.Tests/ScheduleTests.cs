using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Simulated Schedule and Calendar objects [135 §12.9, §12.24]: date matching, evaluation, and execution on a device.</summary>
public sealed class ScheduleTests
{
    private static readonly ObjectIdentifier Bv1 = new(ObjectType.BinaryValue, 1);
    private static readonly ObjectIdentifier Sch1 = new(ObjectType.Schedule, 1);
    private static readonly ObjectIdentifier Cal1 = new(ObjectType.Calendar, 1);
    private static readonly BacnetValue On = BacnetValue.Enumerated(1);
    private static readonly BacnetValue Off = BacnetValue.Enumerated(0);

    private static DateOnly D(int y, int m, int d) => new(y, m, d);

    [Fact]
    public void Date_patterns_ranges_and_week_n_day_match()
    {
        // Odd months, last day of the month.
        Assert.True(CalendarMath.Matches(new BacnetDate(255, 13, 32, 255), D(2026, 1, 31)));
        Assert.False(CalendarMath.Matches(new BacnetDate(255, 13, 32, 255), D(2026, 2, 28)));
        Assert.False(CalendarMath.Matches(new BacnetDate(255, 13, 32, 255), D(2026, 3, 30)));

        // Any Friday in 2026; even days.
        Assert.True(CalendarMath.Matches(new BacnetDate(126, 255, 255, 5), D(2026, 12, 25)));
        Assert.False(CalendarMath.Matches(new BacnetDate(127, 255, 255, 5), D(2026, 12, 25)));
        Assert.True(CalendarMath.Matches(new BacnetDate(255, 255, 34, 255), D(2026, 12, 8)));

        // Last Monday in May (week 6 = the last 7 days); second week of any month.
        Assert.True(CalendarMath.MatchesWeekNDay(5, 6, 1, D(2026, 5, 25)));
        Assert.False(CalendarMath.MatchesWeekNDay(5, 6, 1, D(2026, 5, 18)));
        Assert.True(CalendarMath.MatchesWeekNDay(255, 2, 255, D(2026, 7, 14)));
        Assert.False(CalendarMath.MatchesWeekNDay(255, 2, 255, D(2026, 7, 15)));

        // A range open at the start.
        var range = new DateRange(new BacnetDate(255, 255, 255, 255), BacnetDate.FromDate(D(2026, 6, 30)));
        Assert.True(CalendarMath.Contains(range, D(1999, 1, 1)));
        Assert.False(CalendarMath.Contains(range, D(2026, 7, 1)));

        Assert.Equal("month 5, last 7 days, Mon", CalendarEntry.OfWeekNDay(5, 6, 1).ToString());
        Assert.Equal("*-12-25 (*)", CalendarEntry.OfDate(new BacnetDate(255, 12, 25, 255)).ToString());

        var holidays = SimObjectFactory.Create(ObjectType.Calendar, 1);
        Assert.True(CalendarMath.CalendarIsActive(holidays, D(2027, 1, 1)));
        Assert.True(CalendarMath.CalendarIsActive(holidays, D(2026, 5, 25)));
        Assert.False(CalendarMath.CalendarIsActive(holidays, D(2026, 12, 24)));
    }

    [Fact]
    public void Schedule_value_follows_exceptions_by_priority_then_the_week_then_the_default()
    {
        var sch = SimObjectFactory.Create(ObjectType.Schedule, 1);
        SimObject? NoCalendar(ObjectIdentifier _) => null;

        Assert.Equal(Off, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 7, 6, 59, 59), NoCalendar)); // Monday before 07:00
        Assert.Equal(On, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 7, 7, 0, 0), NoCalendar));
        Assert.Equal(Off, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 7, 18, 0, 0), NoCalendar));
        Assert.Equal(Off, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 12, 12, 0, 0), NoCalendar)); // Saturday: empty day → default
        Assert.Equal(On, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 24, 12, 0, 0), NoCalendar));
        Assert.Equal(Off, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 25, 12, 0, 0), NoCalendar)); // the 25 December exception

        // A calendar event at priority 5 (on at 00:00, NULL = relinquish at 12:00) above a date event at priority 10.
        var cal = SimObjectFactory.Create(ObjectType.Calendar, 1);
        var events = new List<object>
        {
            new SpecialEvent(null, Cal1, [new TimeValue(new BacnetTime(0, 0, 0, 0), On), new TimeValue(new BacnetTime(12, 0, 0, 0), BacnetValue.Null)], 5),
            new SpecialEvent(CalendarEntry.OfDate(new BacnetDate(255, 1, 1, 255)), null, [new TimeValue(new BacnetTime(13, 0, 0, 0), On)], 10),
        };
        sch.Set(PropertyIdentifier.ExceptionSchedule, PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.ExceptionSchedule, ObjectType.Schedule)!, events)));
        SimObject? Calendar(ObjectIdentifier id) => id == Cal1 ? cal : null;
        var newYear = new DateTime(2028, 1, 1); // a Saturday: the weekly schedule has nothing
        Assert.Equal(On, ScheduleMath.Evaluate(sch, newYear.AddHours(8), Calendar));
        Assert.Equal(Off, ScheduleMath.Evaluate(sch, newYear.AddHours(12.5), Calendar)); // calendar event relinquished, date event not started
        Assert.Equal(On, ScheduleMath.Evaluate(sch, newYear.AddHours(14), Calendar));
        Assert.Equal(Off, ScheduleMath.Evaluate(sch, newYear.AddHours(8), NoCalendar)); // the calendar is missing: its event never applies

        // Outside the effective period: the default, whatever the week says.
        sch.Set(PropertyIdentifier.EffectivePeriod, PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.EffectivePeriod, ObjectType.Schedule)!,
            [new DateRange(BacnetDate.FromDate(D(2027, 1, 1)), BacnetDate.FromDate(D(2027, 12, 31)))])));
        Assert.Equal(Off, ScheduleMath.Evaluate(sch, new DateTime(2026, 12, 7, 8, 0, 0), NoCalendar));
        Assert.Equal(On, ScheduleMath.Evaluate(sch, new DateTime(2027, 12, 6, 8, 0, 0), NoCalendar));
    }

    [Fact]
    public async Task Simulated_schedule_commands_its_object_and_clients_can_rewrite_it()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("bv:1,sch:1,cal:1");
        var schedules = new SchedulesAndTrends(rig.Client);
        async Task<BacnetValue> Slot16() => (await rig.ReadAsync(Bv1, PropertyIdentifier.PriorityArray, 16))[0];
        async Task Until(Func<Task<bool>> condition)
        {
            for (var i = 0; i < 60 && !await condition(); i++)
            {
                await Task.Delay(50);
            }

            Assert.True(await condition());
        }

        // Monday 08:00: occupied, written to binary-value 1 at Priority_For_Writing 16.
        rig.Sim.SetClock(new DateTime(2026, 12, 7, 8, 0, 0));
        await Until(async () => await Slot16() == On);
        Assert.Equal(On, (await rig.ReadAsync(Sch1, PropertyIdentifier.PresentValue))[0]);

        // A higher priority still wins over the schedule.
        await rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, Off, 8);
        Assert.Equal(Off, (await rig.ReadAsync(Bv1, PropertyIdentifier.PresentValue))[0]);
        Assert.Equal(On, await Slot16());
        await rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, BacnetValue.Null, 8);

        // Arrays of constructed elements are indexed by element.
        Assert.Equal(BacnetValue.Unsigned(7), (await rig.ReadAsync(Sch1, PropertyIdentifier.WeeklySchedule, 0))[0]);
        Assert.Equal(BacnetValue.Unsigned(1), (await rig.ReadAsync(Sch1, PropertyIdentifier.ExceptionSchedule, 0))[0]);
        var first = await rig.ReadAsync(Sch1, PropertyIdentifier.ExceptionSchedule, 1);
        Assert.IsType<SpecialEvent>(Assert.Single(PropertyDatatypes.Decode(PropertyIdentifier.ExceptionSchedule, 1, first, ObjectType.Schedule).Value!.Items));

        // The schedule editor's write: Monday off all day. The schedule runs again at once.
        var data = await schedules.ReadScheduleAsync(rig.Address, Sch1);
        var week = data.Weekly!.ToList();
        week[0] = new DailySchedule([new TimeValue(new BacnetTime(0, 0, 0, 0), Off)]);
        await schedules.WriteWeeklyAsync(rig.Address, Sch1, week);
        await Until(async () => await Slot16() == Off);

        // One day by array index: Monday on again from 06:00.
        var monday = PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.WeeklySchedule, ObjectType.Schedule)!,
            [new DailySchedule([new TimeValue(new BacnetTime(6, 0, 0, 0), On)])]));
        await rig.Client.WritePropertyAsync(rig.Address, Sch1, PropertyIdentifier.WeeklySchedule, monday, null, 1);
        await Until(async () => await Slot16() == On);

        // Bad writes: six days, a Real, an index past the end.
        var sixDays = PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.WeeklySchedule, ObjectType.Schedule)!, [.. week.Take(6)]));
        Assert.Equal(ErrorCode.ValueOutOfRange, (await ErrorOf(() => rig.Client.WritePropertyAsync(rig.Address, Sch1, PropertyIdentifier.WeeklySchedule, sixDays))).Code);
        Assert.Equal(ErrorCode.InvalidDataType, (await ErrorOf(() => rig.WriteAsync(Sch1, PropertyIdentifier.WeeklySchedule, BacnetValue.Real(1)))).Code);
        Assert.Equal(ErrorCode.InvalidArrayIndex, (await ErrorOf(() => rig.Client.WritePropertyAsync(rig.Address, Sch1, PropertyIdentifier.WeeklySchedule, monday, null, 8))).Code);

        // Christmas Day: the exception switches it off; the holiday calendar is true. Emptying its Date_List makes it false.
        rig.Sim.SetClock(new DateTime(2026, 12, 25, 10, 0, 0));
        await Until(async () => await Slot16() == Off);
        await Until(async () => (await rig.ReadAsync(Cal1, PropertyIdentifier.PresentValue))[0] == BacnetValue.Of(true));
        await schedules.WriteCalendarAsync(rig.Address, Cal1, []);
        Assert.Equal(BacnetValue.Of(false), (await rig.ReadAsync(Cal1, PropertyIdentifier.PresentValue))[0]);

        // Out of service: the schedule stops commanding.
        await rig.WriteAsync(Sch1, PropertyIdentifier.OutOfService, BacnetValue.Of(true));
        rig.Sim.SetClock(new DateTime(2026, 12, 28, 10, 0, 0)); // a Monday, which would be on
        await Task.Delay(300);
        Assert.Equal(Off, await Slot16());
    }

    private static async Task<BacnetError> ErrorOf(Func<Task> call)
    {
        var ex = await Assert.ThrowsAsync<BacnetServiceException>(call);
        return Assert.IsType<BacnetError>(ex.BasicError);
    }
}
