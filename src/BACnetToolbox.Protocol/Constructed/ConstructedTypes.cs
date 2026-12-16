using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Constructed;

/// <summary>
/// BACnetPriorityValue [135 §21]: one Priority_Array slot. Null = relinquished. Constructed values
/// arrive as [0] and date-times as [1] (<see cref="BacnetValue.ConstructedValue"/>).
/// </summary>
public sealed record PriorityValue(BacnetValue Value) : IBacnetCodec<PriorityValue>
{
    public bool IsRelinquished => Value is BacnetValue.NullValue;

    /// <summary>The date-time when the slot holds the [1] choice.</summary>
    public BacnetDateTime? DateTime =>
        Value is BacnetValue.ConstructedValue { TagNumber: 1, Items: [BacnetValue.DateValue d, BacnetValue.TimeValue t] } ? new BacnetDateTime(d.Value, t.Value) : null;

    public void Encode(BacnetWriter w) => w.WriteValue(Value);

    public static PriorityValue Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var v = r.ReadAnyValue();
        return v switch
        {
            BacnetValue.ContextValue => throw new BacnetDecodeException(at, "priority value must be an application primitive or constructed [0]/[1]"),
            BacnetValue.ConstructedValue { TagNumber: > 1 } c => throw new BacnetDecodeException(at, $"priority value choice [{c.TagNumber}] is not defined"),
            _ => new PriorityValue(v),
        };
    }

    public override string ToString() => IsRelinquished ? "relinquished" : Value.ToString();
}

/// <summary>BACnetDeviceObjectPropertyReference [135 §21]. No device = the local device.</summary>
public sealed record DeviceObjectPropertyReference(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex = null, ObjectIdentifier? DeviceId = null) : IBacnetCodec<DeviceObjectPropertyReference>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, ObjectId);
        w.WriteContextEnumerated(1, (uint)Property);
        if (ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(2, i);
        }

        if (DeviceId is { } d)
        {
            w.WriteContextObjectId(3, d);
        }
    }

    public static DeviceObjectPropertyReference Decode(BacnetReader r)
    {
        var id = r.ReadContextObjectId(0);
        var prop = (PropertyIdentifier)r.ReadContextEnumerated(1);
        var at = r.AbsolutePosition;
        var index = r.ReadOptionalContextUnsigned(2);
        ObjectIdentifier? dev = r.NextIsContext(3) ? r.ReadContextObjectId(3) : null;
        return new DeviceObjectPropertyReference(id, prop, index is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null, dev);
    }

    public override string ToString() =>
        $"{(DeviceId is { } d ? d + " " : "")}{ObjectId} {BacnetNames.Of(Property)}{(ArrayIndex is { } i ? $"[{i}]" : "")}";
}

/// <summary>BACnetAddressBinding [135 §21]: a device and its network address (application-tagged).</summary>
public sealed record AddressBinding(ObjectIdentifier DeviceId, ushort Network, byte[] Mac) : IBacnetCodec<AddressBinding>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteObjectId(DeviceId);
        w.WriteUnsigned(Network);
        w.WriteOctetString(Mac);
    }

    public static AddressBinding Decode(BacnetReader r)
    {
        var id = r.ReadObjectId();
        var at = r.AbsolutePosition;
        var net = ServiceHelpers.ReadUInt16(r.ReadUnsigned(), at, "network number");
        return new AddressBinding(id, net, r.ReadOctetString());
    }

    public bool Equals(AddressBinding? other) => other is not null && DeviceId == other.DeviceId && Network == other.Network && Mac.AsSpan().SequenceEqual(other.Mac);

    public override int GetHashCode() => HashCode.Combine(DeviceId, Network);

    public override string ToString() => $"{DeviceId} @ {Network}:{Convert.ToHexString(Mac)}";
}

/// <summary>
/// BACnetDestination [135 §21]: one Recipient_List entry of a Notification Class. Valid days bit 0 =
/// Monday; transitions bits are to-offnormal, to-fault, to-normal.
/// </summary>
public sealed record Destination(BacnetBitString ValidDays, BacnetTime FromTime, BacnetTime ToTime, BacnetRecipient Recipient, uint ProcessId, bool IssueConfirmedNotifications, BacnetBitString Transitions) : IBacnetCodec<Destination>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteBitString(ValidDays);
        w.WriteTime(FromTime);
        w.WriteTime(ToTime);
        Recipient.Encode(w);
        w.WriteUnsigned(ProcessId);
        w.WriteBoolean(IssueConfirmedNotifications);
        w.WriteBitString(Transitions);
    }

    public static Destination Decode(BacnetReader r)
    {
        var days = r.ReadBitString();
        var from = r.ReadTime();
        var to = r.ReadTime();
        var recipient = BacnetRecipient.Decode(r);
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadUnsigned(), at, "process identifier");
        return new Destination(days, from, to, recipient, pid, r.ReadBoolean(), r.ReadBitString());
    }
}

/// <summary>BACnetCOVSubscription [135 §21]: one Active_COV_Subscriptions entry of the Device object.</summary>
public sealed record CovSubscription(RecipientProcess Recipient, ObjectPropertyReference MonitoredProperty, bool IssueConfirmedNotifications, uint TimeRemaining, float? CovIncrement) : IBacnetCodec<CovSubscription>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        Recipient.Encode(w);
        w.WriteClosingTag(0);
        w.WriteOpeningTag(1);
        MonitoredProperty.Encode(w);
        w.WriteClosingTag(1);
        w.WriteContextBoolean(2, IssueConfirmedNotifications);
        w.WriteContextUnsigned(3, TimeRemaining);
        if (CovIncrement is { } inc)
        {
            w.WriteContextReal(4, inc);
        }
    }

    public static CovSubscription Decode(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        var recipient = RecipientProcess.Decode(r);
        r.ReadClosingTag(0);
        r.ReadOpeningTag(1);
        var monitored = ObjectPropertyReference.Decode(r);
        r.ReadClosingTag(1);
        var confirmed = r.ReadContextBoolean(2);
        var at = r.AbsolutePosition;
        var remaining = ServiceCodec.ToUInt32(r.ReadContextUnsigned(3), at, "time remaining");
        float? inc = r.NextIsContext(4) ? r.ReadContextReal(4) : null;
        return new CovSubscription(recipient, monitored, confirmed, remaining, inc);
    }
}

/// <summary>BACnetTimeValue [135 §21]: a schedule switch point. The value is an application primitive.</summary>
public sealed record TimeValue(BacnetTime Time, BacnetValue Value) : IBacnetCodec<TimeValue>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteTime(Time);
        w.WriteValue(Value);
    }

    public static TimeValue Decode(BacnetReader r)
    {
        var time = r.ReadTime();
        return new TimeValue(time, r.ReadApplicationValue());
    }

    public override string ToString() => $"{Time} → {Value}";
}

/// <summary>BACnetDailySchedule [135 §21]: one day of a Weekly_Schedule (index 1 = Monday).</summary>
public sealed record DailySchedule(IReadOnlyList<TimeValue> Entries) : IBacnetCodec<DailySchedule>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        foreach (var e in Entries)
        {
            e.Encode(w);
        }

        w.WriteClosingTag(0);
    }

    public static DailySchedule Decode(BacnetReader r) => new(ReadTimeValues(r, 0));

    internal static List<TimeValue> ReadTimeValues(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        var list = new List<TimeValue>();
        while (!r.NextIsClosing(tag))
        {
            list.Add(TimeValue.Decode(r));
        }

        r.ReadClosingTag(tag);
        return list;
    }

    public bool Equals(DailySchedule? other) => other is not null && Entries.SequenceEqual(other.Entries);

    public override string ToString() => Entries.Count == 0 ? "(no switch points)" : string.Join(", ", Entries);

    public override int GetHashCode() => Entries.Count;
}

/// <summary>BACnetDateRange [135 §21]: application start and end dates (either may be all-wildcard).</summary>
public sealed record DateRange(BacnetDate Start, BacnetDate End) : IBacnetCodec<DateRange>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteDate(Start);
        w.WriteDate(End);
    }

    public static DateRange Decode(BacnetReader r) => new(r.ReadDate(), r.ReadDate());

    public override string ToString() => $"{Start} – {End}";
}

/// <summary>
/// BACnetCalendarEntry [135 §21]: a date [0], a date range [1] or a week-n-day [2] (three octets:
/// month, week of month, day of week; 255 = any). Exactly one is set.
/// </summary>
public sealed record CalendarEntry : IBacnetCodec<CalendarEntry>
{
    public BacnetDate? Date { get; private init; }

    public DateRange? Range { get; private init; }

    public byte[]? WeekNDay { get; private init; }

    public static CalendarEntry OfDate(BacnetDate d) => new() { Date = d };

    public static CalendarEntry OfRange(DateRange range) => new() { Range = range };

    public static CalendarEntry OfWeekNDay(byte month, byte weekOfMonth, byte dayOfWeek) => new() { WeekNDay = [month, weekOfMonth, dayOfWeek] };

    public void Encode(BacnetWriter w)
    {
        if (Date is { } d)
        {
            w.WriteContextDate(0, d);
        }
        else if (Range is { } range)
        {
            w.WriteOpeningTag(1);
            range.Encode(w);
            w.WriteClosingTag(1);
        }
        else
        {
            w.WriteContextOctetString(2, WeekNDay);
        }
    }

    public static CalendarEntry Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        if (r.NextIsContext(0))
        {
            return OfDate(r.ReadContextDate(0));
        }

        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            var range = DateRange.Decode(r);
            r.ReadClosingTag(1);
            return OfRange(range);
        }

        if (r.NextIsContext(2))
        {
            var octets = r.ReadContextOctetString(2);
            return octets.Length == 3 ? new CalendarEntry { WeekNDay = octets } : throw new BacnetDecodeException(at, $"week-n-day has {octets.Length} octets, expected 3");
        }

        throw new BacnetDecodeException(at, "expected calendar entry [0], [1] or [2]");
    }

    public bool Equals(CalendarEntry? other) =>
        other is not null && Date == other.Date && Range == other.Range
        && (WeekNDay is null ? other.WeekNDay is null : other.WeekNDay is not null && WeekNDay.AsSpan().SequenceEqual(other.WeekNDay));

    public override int GetHashCode() => HashCode.Combine(Date, Range);

    public override string ToString()
    {
        if (Date is { } d)
        {
            return d.ToString();
        }

        if (Range is { } r)
        {
            return r.ToString();
        }

        if (WeekNDay is not [var month, var week, var day])
        {
            return "(empty)";
        }

        var m = month switch { 255 => "any month", 13 => "odd months", 14 => "even months", _ => $"month {month}" };
        var w = week switch
        {
            255 => "any week",
            >= 1 and <= 5 => $"week {week} (days {((week - 1) * 7) + 1}–{Math.Min(week * 7, 31)})",
            6 => "last 7 days",
            >= 7 and <= 9 => $"the 7 days before the last {7 * (week - 6)}",
            _ => $"week ?{week}",
        };
        var dow = day switch { 255 => "any day", >= 1 and <= 7 => new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" }[day - 1], _ => $"day ?{day}" };
        return $"{m}, {w}, {dow}";
    }
}

/// <summary>
/// BACnetSpecialEvent [135 §21]: one Exception_Schedule entry. The period is a calendar entry [0] or
/// a Calendar object reference [1].
/// </summary>
public sealed record SpecialEvent(CalendarEntry? Entry, ObjectIdentifier? CalendarReference, IReadOnlyList<TimeValue> TimeValues, byte Priority) : IBacnetCodec<SpecialEvent>
{
    public void Encode(BacnetWriter w)
    {
        if (Entry is { } e)
        {
            w.WriteOpeningTag(0);
            e.Encode(w);
            w.WriteClosingTag(0);
        }
        else
        {
            w.WriteContextObjectId(1, CalendarReference ?? throw new InvalidOperationException("Special event needs a calendar entry or reference."));
        }

        w.WriteOpeningTag(2);
        foreach (var tv in TimeValues)
        {
            tv.Encode(w);
        }

        w.WriteClosingTag(2);
        w.WriteContextUnsigned(3, Priority);
    }

    public static SpecialEvent Decode(BacnetReader r)
    {
        CalendarEntry? entry = null;
        ObjectIdentifier? reference = null;
        if (r.NextIsOpening(0))
        {
            r.ReadOpeningTag(0);
            entry = CalendarEntry.Decode(r);
            r.ReadClosingTag(0);
        }
        else
        {
            reference = r.ReadContextObjectId(1);
        }

        var values = DailySchedule.ReadTimeValues(r, 2);
        var at = r.AbsolutePosition;
        return new SpecialEvent(entry, reference, values, ServiceHelpers.Priority(r.ReadContextUnsigned(3), at));
    }

    public bool Equals(SpecialEvent? other) =>
        other is not null && Entry == other.Entry && CalendarReference == other.CalendarReference && Priority == other.Priority && TimeValues.SequenceEqual(other.TimeValues);

    public override int GetHashCode() => HashCode.Combine(Entry, CalendarReference, Priority);

    public override string ToString() =>
        $"{(Entry is { } e ? e.ToString() : $"calendar {CalendarReference}")}: {(TimeValues.Count == 0 ? "(no switch points)" : string.Join(", ", TimeValues))}, priority {Priority}";
}

public enum LogDatumKind : byte
{
    LogStatus = 0,
    Boolean = 1,
    Real = 2,
    Enumerated = 3,
    Unsigned = 4,
    Signed = 5,
    BitString = 6,
    Null = 7,
    Failure = 8,
    TimeChange = 9,
    AnyValue = 10,
}

/// <summary>
/// BACnetLogRecord [135 §21]: one Trend Log Log_Buffer entry. Primitive data are given as the matching
/// application value; <see cref="Failure"/> and <see cref="AnyValue"/> carry the other two choices.
/// </summary>
public sealed record LogRecord(BacnetDateTime Timestamp, LogDatumKind Kind, BacnetValue? Value, BacnetError? Failure, IReadOnlyList<BacnetValue>? AnyValue, BacnetBitString? StatusFlags) : IBacnetCodec<LogRecord>
{
    /// <summary>"time  value", then "failure …", "log status …", "time change …" or "any …" as the datum is, and the status flags if any.</summary>
    public override string ToString()
    {
        var datum = Kind switch
        {
            LogDatumKind.Failure => $"failure {Failure}",
            LogDatumKind.LogStatus => $"log status {Value}",
            LogDatumKind.TimeChange => $"time change {Value}",
            LogDatumKind.AnyValue => $"any {string.Join(", ", AnyValue ?? [])}",
            LogDatumKind.Null => "null",
            _ => Value?.ToString() ?? "",
        };
        return StatusFlags is { } flags ? $"{Timestamp}  {datum}  flags {flags}" : $"{Timestamp}  {datum}";
    }

    public void Encode(BacnetWriter w)
    {
        Timestamp.EncodeContext(w, 0);
        w.WriteOpeningTag(1);
        var tag = (byte)Kind;
        switch (Kind)
        {
            case LogDatumKind.LogStatus or LogDatumKind.BitString: w.WriteContextBitString(tag, ((BacnetValue.BitStringValue)Value!).Value); break;
            case LogDatumKind.Boolean: w.WriteContextBoolean(tag, ((BacnetValue.BooleanValue)Value!).Value); break;
            case LogDatumKind.Real or LogDatumKind.TimeChange: w.WriteContextReal(tag, ((BacnetValue.RealValue)Value!).Value); break;
            case LogDatumKind.Enumerated: w.WriteContextEnumerated(tag, ((BacnetValue.EnumeratedValue)Value!).Value); break;
            case LogDatumKind.Unsigned: w.WriteContextUnsigned(tag, ((BacnetValue.UnsignedValue)Value!).Value); break;
            case LogDatumKind.Signed: w.WriteContextSigned(tag, ((BacnetValue.SignedValue)Value!).Value); break;
            case LogDatumKind.Null: w.WriteTag(tag, true, 0); break;
            case LogDatumKind.Failure: ErrorTypeCodec.Write(w, tag, Failure!); break;
            case LogDatumKind.AnyValue: ServiceHelpers.WriteAbstract(w, tag, AnyValue!); break;
            default: throw new InvalidOperationException($"log datum kind {Kind}");
        }

        w.WriteClosingTag(1);
        if (StatusFlags is { } flags)
        {
            w.WriteContextBitString(2, flags);
        }
    }

    public static LogRecord Decode(BacnetReader r)
    {
        var ts = BacnetDateTime.DecodeContext(r, 0);
        r.ReadOpeningTag(1);
        var at = r.AbsolutePosition;
        var t = r.PeekTag();
        if (!t.IsContext || t.Number > 10)
        {
            throw new BacnetDecodeException(at, $"expected log datum choice [0]–[10], found {t}");
        }

        var kind = (LogDatumKind)t.Number;
        BacnetValue? value = null;
        BacnetError? failure = null;
        List<BacnetValue>? any = null;
        switch (kind)
        {
            case LogDatumKind.LogStatus or LogDatumKind.BitString: value = new BacnetValue.BitStringValue(r.ReadContextBitString(t.Number)); break;
            case LogDatumKind.Boolean: value = BacnetValue.Of(r.ReadContextBoolean(t.Number)); break;
            case LogDatumKind.Real or LogDatumKind.TimeChange: value = BacnetValue.Real(r.ReadContextReal(t.Number)); break;
            case LogDatumKind.Enumerated: value = BacnetValue.Enumerated(r.ReadContextEnumerated(t.Number)); break;
            case LogDatumKind.Unsigned: value = BacnetValue.Unsigned(r.ReadContextUnsigned(t.Number)); break;
            case LogDatumKind.Signed: value = BacnetValue.Signed(r.ReadContextSigned(t.Number)); break;
            case LogDatumKind.Null:
                var nullTag = r.ReadTag();
                if (nullTag.Kind != TagKind.Primitive || nullTag.ContentLength != 0)
                {
                    throw new BacnetDecodeException(at, "null log datum must be an empty primitive [7]");
                }

                value = BacnetValue.Null;
                break;
            case LogDatumKind.Failure: failure = ErrorTypeCodec.Read(r, 8); break;
            default: any = ServiceHelpers.ReadAbstract(r, 10); break;
        }

        r.ReadClosingTag(1);
        var flags = r.NextIsContext(2) ? r.ReadContextBitString(2) : null;
        return new LogRecord(ts, kind, value, failure, any, flags);
    }

    public bool Equals(LogRecord? other) =>
        other is not null && Timestamp == other.Timestamp && Kind == other.Kind && Equals(Value, other.Value) && Failure == other.Failure
        && Equals(StatusFlags, other.StatusFlags) && ServiceHelpers.SameValues(AnyValue, other.AnyValue);

    public override int GetHashCode() => HashCode.Combine(Timestamp, Kind);
}

/// <summary>BACnetLightingOperation [135 §21].</summary>
public enum LightingOperation : ushort
{
    None = 0,
    FadeTo = 1,
    RampTo = 2,
    StepUp = 3,
    StepDown = 4,
    StepOn = 5,
    StepOff = 6,
    Warn = 7,
    WarnOff = 8,
    WarnRelinquish = 9,
    Stop = 10,
}

/// <summary>BACnetLightingCommand [135 §21]: the Lighting_Command property and WriteGroup lighting values.</summary>
public sealed record LightingCommand(LightingOperation Operation, float? TargetLevel = null, float? RampRate = null, float? StepIncrement = null, uint? FadeTime = null, byte? Priority = null) : IBacnetCodec<LightingCommand>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextEnumerated(0, (uint)Operation);
        if (TargetLevel is { } level)
        {
            w.WriteContextReal(1, level);
        }

        if (RampRate is { } rate)
        {
            w.WriteContextReal(2, rate);
        }

        if (StepIncrement is { } step)
        {
            w.WriteContextReal(3, step);
        }

        if (FadeTime is { } fade)
        {
            w.WriteContextUnsigned(4, fade);
        }

        if (Priority is { } p)
        {
            w.WriteContextUnsigned(5, p);
        }
    }

    public static LightingCommand Decode(BacnetReader r)
    {
        var op = (LightingOperation)r.ReadContextEnumerated(0);
        float? level = r.NextIsContext(1) ? r.ReadContextReal(1) : null;
        float? rate = r.NextIsContext(2) ? r.ReadContextReal(2) : null;
        float? step = r.NextIsContext(3) ? r.ReadContextReal(3) : null;
        var at = r.AbsolutePosition;
        var fade = r.ReadOptionalContextUnsigned(4);
        byte? priority = null;
        if (r.NextIsContext(5))
        {
            var pat = r.AbsolutePosition;
            priority = ServiceHelpers.Priority(r.ReadContextUnsigned(5), pat);
        }

        return new LightingCommand(op, level, rate, step, fade is { } f ? ServiceCodec.ToUInt32(f, at, "fade time") : null, priority);
    }
}
