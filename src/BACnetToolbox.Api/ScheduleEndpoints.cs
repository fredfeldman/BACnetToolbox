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

        MapWrites(api, server);
    }

    private static void MapWrites(Microsoft.AspNetCore.Routing.RouteGroupBuilder api, ApiServer server)
    {
        var session = server.Session;

        api.MapPut("/devices/{instance}/schedules/{obj}/weekly", async (uint instance, string obj, WeeklyRequest? body, HttpContext ctx) =>
        {
            server.RequireLevel(ctx, ApiLevel.Write, $"change a schedule in device {instance}");
            var device = ApiEndpoints.Device(session, instance);
            var id = Expect(obj, ObjectType.Schedule, "a Schedule (e.g. sch:1)");
            if (body?.Weekly is not { } days)
            {
                throw new ArgumentException("weekly: 7 days, Monday first, each { \"day\", \"entries\": [{ \"time\": \"07:00\", \"value\": … }] }.");
            }

            var schedules = new SchedulesAndTrends(session.ConnectedClient);
            var before = await server.Gate.RunAsync(instance, server.SlowLink, () => schedules.ReadScheduleAsync(device.Address, id, ctx.RequestAborted), ctx.RequestAborted);
            var type = body.ValueType ?? ValueType(before);
            var week = Week(days, type, id);
            var action = $"replace Weekly_Schedule of {id} in device {instance}: was {WeekText(id, before.Weekly)}; now {WeekText(id, week)}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await schedules.WriteWeeklyAsync(device.Address, id, week, ctx.RequestAborted);
                return Schedule(await schedules.ReadScheduleAsync(device.Address, id, ctx.RequestAborted));
            }, ctx.RequestAborted));
        });

        api.MapPut("/devices/{instance}/schedules/{obj}/exceptions", async (uint instance, string obj, ExceptionsRequest? body, HttpContext ctx) =>
        {
            server.RequireLevel(ctx, ApiLevel.Write, $"change a schedule in device {instance}");
            var device = ApiEndpoints.Device(session, instance);
            var id = Expect(obj, ObjectType.Schedule, "a Schedule (e.g. sch:1)");
            if (body?.Exceptions is not { } items)
            {
                throw new ArgumentException("exceptions: a list (empty to remove them all) of { \"date\" or \"from\"/\"to\" or \"weekNDay\" or \"calendar\", \"priority\", \"entries\" }.");
            }

            var schedules = new SchedulesAndTrends(session.ConnectedClient);
            var before = await server.Gate.RunAsync(instance, server.SlowLink, () => schedules.ReadScheduleAsync(device.Address, id, ctx.RequestAborted), ctx.RequestAborted);
            var type = body.ValueType ?? ValueType(before);
            var events = items.Select((e, i) => Exception(e, i, type, id)).ToList();
            var action = $"replace Exception_Schedule of {id} in device {instance}: was {ExceptionsText(id, before.Exceptions)}; now {ExceptionsText(id, events)}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await schedules.WriteExceptionsAsync(device.Address, id, events, ctx.RequestAborted);
                return Schedule(await schedules.ReadScheduleAsync(device.Address, id, ctx.RequestAborted));
            }, ctx.RequestAborted));
        });

        api.MapPut("/devices/{instance}/calendars/{obj}/dates", async (uint instance, string obj, DatesRequest? body, HttpContext ctx) =>
        {
            server.RequireLevel(ctx, ApiLevel.Write, $"change a calendar in device {instance}");
            var device = ApiEndpoints.Device(session, instance);
            var id = Expect(obj, ObjectType.Calendar, "a Calendar (e.g. cal:1)");
            if (body?.Dates is not { } items)
            {
                throw new ArgumentException("dates: a list (empty to clear it) of { \"date\" } or { \"from\", \"to\" } or { \"weekNDay\": { \"month\", \"week\", \"day\" } }.");
            }

            var dates = items.Select((d, i) => Entry(d.Date, d.From, d.To, d.WeekNDay, $"dates[{i}]")
                ?? throw new ArgumentException($"dates[{i}]: give date, from and to, or weekNDay.")).ToList();
            var schedules = new SchedulesAndTrends(session.ConnectedClient);
            var before = await server.Gate.RunAsync(instance, server.SlowLink, () => schedules.ReadCalendarAsync(device.Address, id, ctx.RequestAborted), ctx.RequestAborted);
            var action = $"replace Date_List of {id} in device {instance}: was {DatesText(before)}; now {DatesText(dates)}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await schedules.WriteCalendarAsync(device.Address, id, dates, ctx.RequestAborted);
                var after = await schedules.ReadCalendarAsync(device.Address, id, ctx.RequestAborted);
                return new CalendarView(id.ToString(), null, [.. after.Select(Date)]);
            }, ctx.RequestAborted));
        });
    }

    /// <summary>Seven days, Monday first: by name (each once) or in order.</summary>
    private static List<DailySchedule> Week(IReadOnlyList<DayInput> days, string type, ObjectIdentifier id)
    {
        if (days.Count != 7)
        {
            throw new ArgumentException($"weekly has {days.Count} days; it needs 7, Monday first.");
        }

        var ordered = new DayInput[7];
        for (var i = 0; i < 7; i++)
        {
            var at = days[i].Day is { } name
                ? Array.IndexOf(Days, name.Trim().ToLowerInvariant()) is >= 0 and var d ? d : throw new ArgumentException($"weekly[{i}]: '{name}' is not a day (monday … sunday).")
                : i;
            if (ordered[at] is not null)
            {
                throw new ArgumentException($"weekly: {Days[at]} is given twice.");
            }

            ordered[at] = days[i];
        }

        return [.. ordered.Select((d, i) => new DailySchedule(Times(d.Entries, type, id, Days[i])))];
    }

    private static SpecialEvent Exception(ExceptionInput e, int index, string type, ObjectIdentifier id)
    {
        var where = $"exceptions[{index}]";
        var priority = e.Priority ?? 16;
        if (priority is < 1 or > 16)
        {
            throw new ArgumentException($"{where}: priority is 1 (highest) … 16.");
        }

        var entry = Entry(e.Date, e.From, e.To, e.WeekNDay, where);
        ObjectIdentifier? calendar = null;
        if (!string.IsNullOrWhiteSpace(e.Calendar))
        {
            calendar = BacnetParse.ParseObject(e.Calendar.Trim());
            if (calendar.Value.Type != ObjectType.Calendar || entry is not null)
            {
                throw new ArgumentException($"{where}: calendar names a Calendar object (e.g. cal:1), instead of a date.");
            }
        }
        else if (entry is null)
        {
            throw new ArgumentException($"{where}: give date, from and to, weekNDay or calendar.");
        }

        return new SpecialEvent(entry, calendar, Times(e.Entries ?? [], type, id, where), (byte)priority);
    }

    private static List<TimeValue> Times(IReadOnlyList<TimeValueInput>? entries, string type, ObjectIdentifier id, string where) =>
        [.. (entries ?? []).Select(e => new TimeValue(Time(e.Time, where), Value(e.Value, type, id, where)))
            .OrderBy(tv => tv.Time.Hour).ThenBy(tv => tv.Time.Minute).ThenBy(tv => tv.Time.Second)];

    private static BacnetTime Time(string? text, string where) =>
        TimeOnly.TryParseExact(text?.Trim(), ["H:mm", "HH:mm", "H:mm:ss", "HH:mm:ss"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)
            ? BacnetTime.FromTime(t)
            : throw new ArgumentException($"{where}: '{text}' is not a time (HH:mm or HH:mm:ss).");

    /// <summary>A value: JSON null (relinquish), a number, true/false, text as the CLI takes it, or the API's own {type, value, text}.</summary>
    private static BacnetValue Value(System.Text.Json.JsonElement v, string type, ObjectIdentifier id, string where)
    {
        if (v.ValueKind == System.Text.Json.JsonValueKind.Object)
        {
            v = v.TryGetProperty("value", out var inner) ? inner : v.TryGetProperty("text", out var text) ? text : default;
        }

        var raw = v.ValueKind switch
        {
            System.Text.Json.JsonValueKind.Null or System.Text.Json.JsonValueKind.Undefined => "null",
            System.Text.Json.JsonValueKind.String => v.GetString()!.Trim(),
            System.Text.Json.JsonValueKind.True => "true",
            System.Text.Json.JsonValueKind.False => "false",
            System.Text.Json.JsonValueKind.Number => v.GetRawText(),
            _ => throw new ArgumentException($"{where}: a value is a number, true/false, text or null."),
        };
        if (raw.Equals("null", StringComparison.OrdinalIgnoreCase))
        {
            return BacnetValue.Null;
        }

        if (type == "boolean" && raw is "true" or "false")
        {
            return BacnetValue.Of(raw == "true");
        }

        try
        {
            return BacnetParse.ParseValue(type == "enumerated" && raw is "true" or "false" ? (raw == "true" ? "1" : "0") : raw, type, id, PropertyIdentifier.PresentValue);
        }
        catch (Exception ex) when (ex is FormatException or OverflowException)
        {
            throw new ArgumentException($"{where}: '{raw}' is not a {type} value ({ex.Message}).");
        }
    }

    /// <summary>A date, a range or a week-n-day pattern; null when none is given.</summary>
    internal static CalendarEntry? Entry(string? date, string? from, string? to, WeekNDayView? weekNDay, string where)
    {
        var given = (date is not null ? 1 : 0) + (from is not null || to is not null ? 1 : 0) + (weekNDay is not null ? 1 : 0);
        if (given > 1)
        {
            throw new ArgumentException($"{where}: give only one of date, from/to and weekNDay.");
        }

        if (date is not null)
        {
            return CalendarEntry.OfDate(ParseDate(date, where));
        }

        if (from is not null || to is not null)
        {
            if (from is null || to is null)
            {
                throw new ArgumentException($"{where}: a range needs both from and to.");
            }

            return CalendarEntry.OfRange(new DateRange(ParseDate(from, where), ParseDate(to, where)));
        }

        if (weekNDay is { } w)
        {
            if (w.Month is not (>= 1 and <= 14 or 255) || w.Week is not (>= 1 and <= 6 or 255) || w.Day is not (>= 1 and <= 7 or 255))
            {
                throw new ArgumentException($"{where}: weekNDay is month 1–12 (13 odd, 14 even), week 1–6 (6 = the last 7 days), day 1 (Monday)–7; 255 for any.");
            }

            return CalendarEntry.OfWeekNDay((byte)w.Month, (byte)w.Week, (byte)w.Day);
        }

        return null;
    }

    /// <summary>
    /// yyyy-MM-dd, or a pattern with * for any year, month or day, "odd"/"even" months or days, "last" day, and an
    /// optional day of the week in brackets: "*-12-25", "2027-*-01 (Mon)". The same text the API reads back.
    /// </summary>
    internal static BacnetDate ParseDate(string text, string where)
    {
        var t = text.Trim();
        byte dow = BacnetDate.Unspecified;
        var explicitDow = false;
        if (t.EndsWith(')') && t.LastIndexOf('(') is var open and > 0)
        {
            var name = t[(open + 1)..^1].Trim();
            explicitDow = true;
            dow = name == "*" ? BacnetDate.Unspecified
                : Array.FindIndex(Days, d => d.StartsWith(name.ToLowerInvariant(), StringComparison.Ordinal) && name.Length >= 3) is >= 0 and var i ? (byte)(i + 1)
                : throw new ArgumentException($"{where}: '{name}' is not a day of the week (Mon … Sun or *).");
            t = t[..open].Trim();
        }

        var parts = t.Split('-');
        if (parts.Length != 3)
        {
            throw new ArgumentException($"{where}: '{text}' is not a date: yyyy-MM-dd, with * for any year, month or day (e.g. *-12-25).");
        }

        byte Part(string p, int low, int high, int offset, params (string Name, byte Value)[] names)
        {
            if (p == "*")
            {
                return BacnetDate.Unspecified;
            }

            foreach (var (n, v) in names)
            {
                if (p.Equals(n, StringComparison.OrdinalIgnoreCase))
                {
                    return v;
                }
            }

            return int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var x) && x >= low && x <= high
                ? (byte)(x - offset)
                : throw new ArgumentException($"{where}: '{text}' is not a date: yyyy-MM-dd, with * for any year, month or day (e.g. *-12-25).");
        }

        var year = Part(parts[0], 1900, 2154, 1900);
        var month = Part(parts[1], 1, 12, 0, ("odd", 13), ("even", 14));
        var day = Part(parts[2], 1, 31, 0, ("last", 32), ("odd", 33), ("even", 34));
        var date = new BacnetDate(year, month, day, dow);
        if (date.Year is not null && month <= 12 && day <= 31 && date with { DayOfWeek = 1 } is var probe && probe.ToDate() is null)
        {
            throw new ArgumentException($"{where}: '{text}' is not a day of that month.");
        }

        if (!explicitDow && date.ToDate() is { } real)
        {
            date = BacnetDate.FromDate(real);
        }

        return date;
    }

    private static string WeekText(ObjectIdentifier id, IReadOnlyList<DailySchedule>? week) =>
        week is null ? "(none)" : string.Join("; ", week.Select((d, i) => $"{(i < 7 ? char.ToUpperInvariant(Days[i][0]) + Days[i][1..3] : $"day {i + 1}")} {TimesText(id, d.Entries)}"));

    private static string ExceptionsText(ObjectIdentifier id, IReadOnlyList<SpecialEvent>? events) =>
        events is null or { Count: 0 } ? "(none)"
        : string.Join("; ", events.Select(e => $"{(e.CalendarReference is { } cal ? $"calendar {cal}" : e.Entry?.ToString() ?? "?")} priority {e.Priority}: {TimesText(id, e.TimeValues)}"));

    private static string DatesText(IReadOnlyList<CalendarEntry> dates) => dates.Count == 0 ? "(none)" : string.Join("; ", dates);

    private static string TimesText(ObjectIdentifier id, IReadOnlyList<TimeValue> times) =>
        times.Count == 0 ? "(nothing)" : string.Join(" ", times.Select(tv => $"{TimeText(tv.Time)}={BacnetText.FormatValue(id, PropertyIdentifier.PresentValue, tv.Value)}"));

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
