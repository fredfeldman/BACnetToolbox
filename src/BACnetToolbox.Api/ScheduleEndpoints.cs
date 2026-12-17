using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Schedules, calendars and trend logs (M14, PLAN §3.17), typed like the app's Schedule and Trend tabs. Read level:
/// a schedule's week and exceptions, a calendar's dates, a trend log's records as JSON or CSV.
/// </summary>
internal static class ScheduleEndpoints
{
    internal const int MaxTrendRecords = 100_000;

    internal static readonly string[] Days = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapGet("/devices/{instance}/schedules/{obj}", async (uint instance, string obj, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = Expect(obj, ObjectType.Schedule, "a Schedule (e.g. sch:1)");
            var schedules = new SchedulesAndTrends(session.ConnectedClient);
            var data = await server.Gate.RunAsync(instance, server.SlowLink, () => schedules.ReadScheduleAsync(device.Address, id, ctx.RequestAborted), ctx.RequestAborted);
            return Schedule(data);
        });

        api.MapGet("/devices/{instance}/calendars/{obj}", async (uint instance, string obj, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = Expect(obj, ObjectType.Calendar, "a Calendar (e.g. cal:1)");
            var client = session.ConnectedClient;
            var schedules = new SchedulesAndTrends(client);
            var (dates, present) = await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                var dates = await schedules.ReadCalendarAsync(device.Address, id, ctx.RequestAborted);
                bool? present = null;
                try
                {
                    present = await client.ReadPropertyAsync(device.Address, id, PropertyIdentifier.PresentValue, null, ctx.RequestAborted) is [BacnetValue.BooleanValue { Value: var b }] ? b : null;
                }
                catch (Engine.Application.BacnetServiceException)
                {
                }

                return (dates, present);
            }, ctx.RequestAborted);
            return new CalendarView(id.ToString(), present, [.. dates.Select(Date)]);
        });

        api.MapGet("/devices/{instance}/trend-logs/{obj}/records", async (uint instance, string obj, int? count, bool? newest, string? format, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = Expect(obj, ObjectType.TrendLog, "a Trend Log (e.g. tl:1)");
            var max = count ?? 1000;
            if (max is < 1 or > MaxTrendRecords)
            {
                throw new ArgumentException($"count is 1 … {MaxTrendRecords} (default 1000).");
            }

            var csv = (format?.Trim().ToLowerInvariant()) switch
            {
                null or "" or "json" => false,
                "csv" => true,
                _ => throw new ArgumentException("format is json (default) or csv."),
            };
            var schedules = new SchedulesAndTrends(session.ConnectedClient);
            var records = await server.Gate.RunAsync(instance, server.SlowLink,
                () => schedules.ReadTrendLogAsync(device.Address, id, max, null, newest ?? false, ctx.RequestAborted), ctx.RequestAborted);
            if (csv)
            {
                using var text = new StringWriter(CultureInfo.InvariantCulture);
                TrendCsv.Write(text, records);
                return Results.Text(text.ToString(), "text/csv; charset=utf-8");
            }

            return Results.Ok(new TrendView(id.ToString(), records.Count, [.. records.Select(r => Record(id, r))]));
        });
    }

    /// <summary>The object, which must be of <paramref name="type"/> (400 otherwise).</summary>
    internal static ObjectIdentifier Expect(string text, ObjectType type, string what)
    {
        var id = BacnetParse.ParseObject(Uri.UnescapeDataString(text));
        return id.Type == type ? id : throw new ArgumentException($"{id} is not {what}.");
    }

    internal static ScheduleView Schedule(ScheduleData data)
    {
        var id = data.Id;
        ApiValue V(BacnetValue v) => ApiJson.Value(id, PropertyIdentifier.PresentValue, v);
        return new ScheduleView(
            id.ToString(),
            data.PresentValue is { } pv ? V(pv) : null,
            data.Default is { } dv ? V(dv) : null,
            data.EffectivePeriod is { } p ? new PeriodView(DateText(p.Start), DateText(p.End)) : null,
            ValueType(data),
            data.Weekly is { } week ? [.. week.Select((d, i) => new DayView(i < 7 ? Days[i] : $"day {i + 1}", [.. d.Entries.Select(tv => new TimeValueView(TimeText(tv.Time), V(tv.Value)))]))] : null,
            data.Exceptions?.Select(e =>
            {
                var when = e.Entry is { } entry ? Date(entry) : null;
                return new ExceptionView(when?.Date, when?.From, when?.To, when?.WeekNDay, e.CalendarReference?.ToString(), e.Priority,
                    [.. e.TimeValues.Select(tv => new TimeValueView(TimeText(tv.Time), V(tv.Value)))],
                    e.CalendarReference is { } cal ? $"calendar {cal}" : e.Entry?.ToString() ?? "?");
            }).ToList());
    }

    /// <summary>The type of the schedule's values: from its entries, else its default, else its present value (as the Schedule tab).</summary>
    internal static string ValueType(ScheduleData data)
    {
        var sample = data.Weekly?.SelectMany(d => d.Entries).Select(e => e.Value).FirstOrDefault(v => v is not BacnetValue.NullValue)
            ?? data.Exceptions?.SelectMany(e => e.TimeValues).Select(e => e.Value).FirstOrDefault(v => v is not BacnetValue.NullValue)
            ?? (data.Default is BacnetValue.NullValue ? null : data.Default)
            ?? data.PresentValue;
        return sample switch
        {
            BacnetValue.EnumeratedValue => "enumerated",
            BacnetValue.UnsignedValue => "unsigned",
            BacnetValue.SignedValue => "signed",
            BacnetValue.BooleanValue => "boolean",
            BacnetValue.DoubleValue => "double",
            _ => "real",
        };
    }

    internal static DateEntryView Date(CalendarEntry e) =>
        e.Date is { } d ? new DateEntryView(DateText(d), null, null, null, e.ToString())
        : e.Range is { } r ? new DateEntryView(null, DateText(r.Start), DateText(r.End), null, e.ToString())
        : new DateEntryView(null, null, null, e.WeekNDay is [var m, var w, var day] ? new WeekNDayView(m, w, day) : null, e.ToString());

    /// <summary>A specific date as yyyy-MM-dd; a pattern (any year, odd months, last day …) as BACnet's text.</summary>
    internal static string DateText(BacnetDate d) => d.ToDate() is { } x ? x.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) : d.ToString();

    internal static string TimeText(BacnetTime t) =>
        t.Hour == BacnetTime.Unspecified ? t.ToString()
        : string.Create(CultureInfo.InvariantCulture, $"{t.Hour:00}:{t.Minute:00}") + (t.Second is 0 or BacnetTime.Unspecified ? "" : string.Create(CultureInfo.InvariantCulture, $":{t.Second:00}"));

    private static TrendRecordView Record(ObjectIdentifier log, TrendRecord r)
    {
        var flags = r.Record.StatusFlags is { } f ? string.Concat(Enumerable.Range(0, Math.Min(4, f.Count)).Select(i => f[i] ? '1' : '0')) : null;
        return new TrendRecordView(r.Sequence, TrendCsv.Timestamp(r.Record.Timestamp), BacnetNames.Of(r.Record.Kind),
            r.Record.Value is { } v ? ApiJson.Value(log, PropertyIdentifier.LogBuffer, v) : null, TrendCsv.Value(r.Record), flags);
    }
}
