using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>Builds standard objects with their required properties [135 §12] and the usual optional ones.</summary>
public static class SimObjectFactory
{
    /// <summary>Object types the simulator can create.</summary>
    public static readonly ObjectType[] Supported =
    [
        ObjectType.AnalogInput, ObjectType.AnalogOutput, ObjectType.AnalogValue,
        ObjectType.BinaryInput, ObjectType.BinaryOutput, ObjectType.BinaryValue,
        ObjectType.MultiStateInput, ObjectType.MultiStateOutput, ObjectType.MultiStateValue,
        ObjectType.TrendLog, ObjectType.Schedule, ObjectType.Calendar, ObjectType.File, ObjectType.NotificationClass,
        ObjectType.EventEnrollment, ObjectType.AuditLog,
    ];

    private static readonly BacnetValue NormalState = BacnetValue.Enumerated(0);
    private static readonly BacnetValue NoFault = BacnetValue.Enumerated(0);
    private static readonly BacnetValue NoFlags = new BacnetValue.BitStringValue(new BacnetBitString([false, false, false, false]));

    /// <param name="reference">Trend Log: the object whose Present_Value is logged (default analog-input 1). Schedule: the object
    /// whose Present_Value it commands (default binary-value 1); its values follow that object's type. Event Enrollment: the
    /// object whose Present_Value it monitors (default multi-state-value 1), with the usual algorithm for its type.</param>
    public static SimObject Create(ObjectType type, uint instance, string? name = null, ObjectIdentifier? reference = null)
    {
        var id = new ObjectIdentifier(type, instance);
        var o = new SimObject(id, name ?? DefaultName(id));
        o.Writable(PropertyIdentifier.ObjectName, PropertyIdentifier.Description);
        switch (type)
        {
            case ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue:
                Common(o, BacnetValue.Real(0));
                o.Set(PropertyIdentifier.Units, BacnetValue.Enumerated((uint)EngineeringUnits.DegreesCelsius), required: true);
                o.Set(PropertyIdentifier.CovIncrement, BacnetValue.Real(0.1f), writable: true);
                if (type != ObjectType.AnalogInput)
                {
                    o.MakeCommandable(BacnetValue.Real(0));
                }

                break;

            case ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue:
                Common(o, BacnetValue.Enumerated(0));
                if (type != ObjectType.BinaryValue)
                {
                    o.Set(PropertyIdentifier.Polarity, BacnetValue.Enumerated(0), required: true);
                }

                o.Set(PropertyIdentifier.InactiveText, BacnetValue.String("Off"));
                o.Set(PropertyIdentifier.ActiveText, BacnetValue.String("On"));
                if (type != ObjectType.BinaryInput)
                {
                    o.MakeCommandable(BacnetValue.Enumerated(0));
                }

                break;

            case ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue:
                Common(o, BacnetValue.Unsigned(1));
                o.Set(PropertyIdentifier.NumberOfStates, BacnetValue.Unsigned(3), required: true);
                o.Set(PropertyIdentifier.StateText, [BacnetValue.String("Low"), BacnetValue.String("Medium"), BacnetValue.String("High")]);
                if (type != ObjectType.MultiStateInput)
                {
                    o.MakeCommandable(BacnetValue.Unsigned(1));
                }

                break;

            case ObjectType.TrendLog:
                var source = reference ?? new ObjectIdentifier(ObjectType.AnalogInput, 1);
                o.Set(PropertyIdentifier.StatusFlags, NoFlags, required: true);
                o.Set(PropertyIdentifier.EventState, NormalState, required: true);
                o.Set(PropertyIdentifier.Enable, BacnetValue.Of(true), required: true, writable: true);
                o.Set(PropertyIdentifier.StopWhenFull, BacnetValue.Of(false), required: true);
                o.Set(PropertyIdentifier.BufferSize, BacnetValue.Unsigned(1000), required: true);
                o.Set(PropertyIdentifier.LogDeviceObjectProperty, PropertyDatatypes.Encode(new TypedPropertyValue(
                    PropertyDatatypes.Find(PropertyIdentifier.LogDeviceObjectProperty, ObjectType.TrendLog)!,
                    [new DeviceObjectPropertyReference(source, PropertyIdentifier.PresentValue)])));
                o.Set(PropertyIdentifier.LogInterval, BacnetValue.Unsigned(6000), writable: true);
                o.Set(PropertyIdentifier.LoggingType, BacnetValue.Enumerated(0), required: true);
                var trend = new SimTrendLog(source, PropertyIdentifier.PresentValue, 1000, TimeSpan.FromMinutes(1));
                o.Trend = trend;
                o.Computed(PropertyIdentifier.LogBuffer, () => [], required: true);
                o.Computed(PropertyIdentifier.RecordCount, () => [BacnetValue.Unsigned((ulong)trend.Records.Count)], required: true);
                o.Computed(PropertyIdentifier.TotalRecordCount, () => [BacnetValue.Unsigned(trend.TotalRecordCount)], required: true);
                o.Writable(PropertyIdentifier.RecordCount);
                break;

            case ObjectType.AuditLog:
                var audit = new SimAuditLog(1000);
                o.Audit = audit;
                o.Set(PropertyIdentifier.StatusFlags, NoFlags, required: true);
                o.Set(PropertyIdentifier.EventState, NormalState, required: true);
                o.Set(PropertyIdentifier.Enable, BacnetValue.Of(true), required: true, writable: true);
                o.Set(PropertyIdentifier.BufferSize, BacnetValue.Unsigned(1000), required: true);
                o.Computed(PropertyIdentifier.LogBuffer, () => [], required: true);
                o.Computed(PropertyIdentifier.RecordCount, () => [BacnetValue.Unsigned((ulong)audit.Records.Count)], required: true);
                o.Computed(PropertyIdentifier.TotalRecordCount, () => [BacnetValue.Unsigned(audit.TotalRecordCount)], required: true);
                o.Writable(PropertyIdentifier.RecordCount);
                break;

            case ObjectType.Schedule:
                Schedule(o, reference ?? new ObjectIdentifier(ObjectType.BinaryValue, 1));
                break;

            case ObjectType.Calendar:
                // New Year's Day, Christmas Day and the last Monday in May (US Memorial Day): one of each entry kind.
                o.Set(PropertyIdentifier.PresentValue, BacnetValue.Of(false), required: true);
                o.Set(PropertyIdentifier.Description, BacnetValue.String("Holidays"));
                o.Set(PropertyIdentifier.DateList, Encode(PropertyIdentifier.DateList, ObjectType.Calendar,
                    CalendarEntry.OfDate(new BacnetDate(255, 1, 1, 255)),
                    CalendarEntry.OfDate(new BacnetDate(255, 12, 25, 255)),
                    CalendarEntry.OfWeekNDay(5, 6, 1)), required: true, writable: true);
                break;

            case ObjectType.File:
                File(o, new SimFile(recordAccess: false, [SampleConfiguration(instance)]), "text/plain");
                break;

            case ObjectType.NotificationClass:
                // Alarms (to-offnormal, to-fault) at priority 100 and acknowledged; returns to normal at 200, no acknowledgement.
                o.Set(PropertyIdentifier.NotificationClass, BacnetValue.Unsigned(instance), required: true);
                o.Set(PropertyIdentifier.Priority, [BacnetValue.Unsigned(100), BacnetValue.Unsigned(100), BacnetValue.Unsigned(200)], required: true, writable: true);
                o.Set(PropertyIdentifier.AckRequired, Bits(true, true, false), required: true, writable: true);
                o.Set(PropertyIdentifier.RecipientList, [], required: true, writable: true);
                break;

            case ObjectType.EventEnrollment:
                var monitored = reference ?? new ObjectIdentifier(ObjectType.MultiStateValue, 1);
                EventEnrollment(o, new DeviceObjectPropertyReference(monitored, PropertyIdentifier.PresentValue), DefaultParameter(monitored.Type), 1);
                break;

            default:
                throw new ArgumentException($"The simulator cannot create {BacnetNames.Of(type)} objects yet.", nameof(type));
        }

        return o;
    }

    /// <summary>
    /// A Schedule that commands <paramref name="target"/>'s Present_Value at priority 16: occupied Monday to Friday
    /// 07:00–18:00, unoccupied otherwise and all day on 25 December (an exception event).
    /// </summary>
    private static void Schedule(SimObject o, ObjectIdentifier target)
    {
        var (on, off) = target.Type switch
        {
            ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue => (BacnetValue.Real(21), BacnetValue.Real(16)),
            ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue => (BacnetValue.Unsigned(2), BacnetValue.Unsigned(1)),
            _ => (BacnetValue.Enumerated(1), BacnetValue.Enumerated(0)),
        };
        var workday = new DailySchedule([new TimeValue(new BacnetTime(7, 0, 0, 0), on), new TimeValue(new BacnetTime(18, 0, 0, 0), off)]);
        var weekend = new DailySchedule([]);
        var any = new BacnetDate(255, 255, 255, 255);
        o.Set(PropertyIdentifier.PresentValue, off, required: true);
        o.Set(PropertyIdentifier.Description, BacnetValue.String(""));
        o.Set(PropertyIdentifier.EffectivePeriod, Encode(PropertyIdentifier.EffectivePeriod, ObjectType.Schedule, new DateRange(any, any)), required: true, writable: true);
        o.Set(PropertyIdentifier.WeeklySchedule, Encode(PropertyIdentifier.WeeklySchedule, ObjectType.Schedule, workday, workday, workday, workday, workday, weekend, weekend), writable: true);
        o.Set(PropertyIdentifier.ExceptionSchedule, Encode(PropertyIdentifier.ExceptionSchedule, ObjectType.Schedule,
            new SpecialEvent(CalendarEntry.OfDate(new BacnetDate(255, 12, 25, 255)), null, [new TimeValue(new BacnetTime(0, 0, 0, 0), off)], 10)), writable: true);
        o.Set(PropertyIdentifier.ScheduleDefault, off, required: true, writable: true);
        o.Set(PropertyIdentifier.ListOfObjectPropertyReferences, Encode(PropertyIdentifier.ListOfObjectPropertyReferences, ObjectType.Schedule,
            new DeviceObjectPropertyReference(target, PropertyIdentifier.PresentValue)), required: true, writable: true);
        o.Set(PropertyIdentifier.PriorityForWriting, BacnetValue.Unsigned(16), required: true, writable: true);
        o.Set(PropertyIdentifier.StatusFlags, NoFlags, required: true);
        o.Set(PropertyIdentifier.Reliability, NoFault, required: true);
        o.Set(PropertyIdentifier.OutOfService, BacnetValue.Of(false), required: true, writable: true);
    }

    /// <summary>
    /// Make <paramref name="o"/> a File object holding <paramref name="file"/>. File_Size (stream files), Record_Count
    /// (record files) and Modification_Date follow the contents. Read_Only files take writes only during a restore.
    /// </summary>
    public static void File(SimObject o, SimFile file, string fileType, bool readOnly = false)
    {
        o.File = file;
        o.Set(PropertyIdentifier.Description, BacnetValue.String(""));
        o.Set(PropertyIdentifier.FileType, BacnetValue.String(fileType), required: true);
        o.Computed(PropertyIdentifier.FileSize, () => [BacnetValue.Unsigned((ulong)file.Size)], required: true);
        o.Computed(PropertyIdentifier.ModificationDate, () =>
        [
            new BacnetValue.DateValue(BacnetDate.FromDate(DateOnly.FromDateTime(file.Modified))),
            new BacnetValue.TimeValue(BacnetTime.FromTime(TimeOnly.FromDateTime(file.Modified))),
        ], required: true);
        o.Set(PropertyIdentifier.Archive, BacnetValue.Of(false), required: true, writable: true);
        o.Set(PropertyIdentifier.ReadOnly, BacnetValue.Of(readOnly), required: true);
        o.Set(PropertyIdentifier.FileAccessMethod, BacnetValue.Enumerated(file.RecordAccess ? 0u : 1u), required: true);
        if (file.RecordAccess)
        {
            o.Computed(PropertyIdentifier.RecordCount, () => [BacnetValue.Unsigned((ulong)file.RecordCount)]);
            o.Writable(PropertyIdentifier.RecordCount);
        }
        else
        {
            o.Writable(PropertyIdentifier.FileSize);
        }
    }

    /// <summary>About 1.6 kB of text, so a transfer takes several chunks at MS/TP sizes.</summary>
    private static byte[] SampleConfiguration(uint instance) => System.Text.Encoding.ASCII.GetBytes(
        $"# Simulated configuration file {instance} (BACnet Tool Box)\n"
        + string.Concat(Enumerable.Range(1, 48).Select(i => $"setting.{i:000} = {(i * 7) % 100}  # sample value\n")));

    /// <summary>
    /// Intrinsic reporting [135 §13.3]: OUT_OF_RANGE for analog objects (<paramref name="high"/>/<paramref name="low"/> limits,
    /// <paramref name="deadband"/>), CHANGE_OF_STATE for binary objects (Alarm_Value active), reported through
    /// <paramref name="notificationClass"/>. All transitions enabled, Notify_Type alarm, no time delay.
    /// </summary>
    public static void IntrinsicReporting(SimObject o, uint notificationClass, float high = 0, float low = 0, float deadband = 0.5f)
    {
        var analog = o.Type is ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue;
        if (!analog && o.Type is not (ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue))
        {
            throw new ArgumentException($"Intrinsic reporting is simulated for analog and binary objects, not {BacnetNames.Of(o.Type)}.", nameof(o));
        }

        o.Set(PropertyIdentifier.TimeDelay, BacnetValue.Unsigned(0), writable: true);
        o.Set(PropertyIdentifier.NotificationClass, BacnetValue.Unsigned(notificationClass), writable: true);
        if (analog)
        {
            o.Set(PropertyIdentifier.HighLimit, BacnetValue.Real(high), writable: true);
            o.Set(PropertyIdentifier.LowLimit, BacnetValue.Real(low), writable: true);
            o.Set(PropertyIdentifier.Deadband, BacnetValue.Real(deadband), writable: true);
            o.Set(PropertyIdentifier.LimitEnable, Bits(true, true), writable: true);
        }
        else
        {
            o.Set(PropertyIdentifier.AlarmValue, BacnetValue.Enumerated(1), writable: true);
        }

        o.Set(PropertyIdentifier.EventEnable, Bits(true, true, true), writable: true);
        o.Set(PropertyIdentifier.AckedTransitions, Bits(true, true, true));
        o.Set(PropertyIdentifier.NotifyType, BacnetValue.Enumerated((uint)NotifyType.Alarm), writable: true);
        o.Set(PropertyIdentifier.EventTimeStamps, Encode(PropertyIdentifier.EventTimeStamps, o.Type, Unspecified, Unspecified, Unspecified));
        o.Set(PropertyIdentifier.EventDetectionEnable, BacnetValue.Of(true), writable: true);
        o.Writable(PropertyIdentifier.Reliability);
    }

    /// <summary>
    /// Make <paramref name="o"/> an Event Enrollment [135 §12.12]: algorithmic reporting on <paramref name="monitored"/>
    /// with <paramref name="parameter"/>, notifying through <paramref name="notificationClass"/>. Event_Type follows
    /// Event_Parameters; Notify_Type, Event_Parameters, the reference, Event_Enable and the class can be written.
    /// </summary>
    public static void EventEnrollment(SimObject o, DeviceObjectPropertyReference monitored, EventParameter parameter, uint notificationClass)
    {
        o.Set(PropertyIdentifier.Description, BacnetValue.String(""));
        o.Computed(PropertyIdentifier.EventType, () => o.Get(PropertyIdentifier.EventParameters) is { } v
            && PropertyDatatypes.Decode(PropertyIdentifier.EventParameters, null, v, ObjectType.EventEnrollment).Value?.Items is [EventParameter p]
            ? [BacnetValue.Enumerated((uint)p.EventType)]
            : [BacnetValue.Enumerated(0)], required: true);
        o.Set(PropertyIdentifier.NotifyType, BacnetValue.Enumerated((uint)NotifyType.Alarm), required: true, writable: true);
        o.Set(PropertyIdentifier.EventParameters, Encode(PropertyIdentifier.EventParameters, ObjectType.EventEnrollment, parameter), required: true, writable: true);
        o.Set(PropertyIdentifier.ObjectPropertyReference, Encode(PropertyIdentifier.ObjectPropertyReference, ObjectType.EventEnrollment, monitored), required: true, writable: true);
        o.Set(PropertyIdentifier.EventState, NormalState, required: true);
        o.Set(PropertyIdentifier.EventEnable, Bits(true, true, true), required: true, writable: true);
        o.Set(PropertyIdentifier.AckedTransitions, Bits(true, true, true), required: true);
        o.Set(PropertyIdentifier.NotificationClass, BacnetValue.Unsigned(notificationClass), required: true, writable: true);
        o.Set(PropertyIdentifier.EventTimeStamps, Encode(PropertyIdentifier.EventTimeStamps, o.Type, Unspecified, Unspecified, Unspecified), required: true);
        o.Set(PropertyIdentifier.EventDetectionEnable, BacnetValue.Of(true), required: true, writable: true);
        o.Set(PropertyIdentifier.StatusFlags, NoFlags, required: true);
        o.Set(PropertyIdentifier.Reliability, NoFault, required: true);
    }

    /// <summary>
    /// The usual algorithm for a monitored type: OUT_OF_RANGE 0…100 (deadband 0.5) for analog objects, CHANGE_OF_STATE
    /// on active for binary objects and on state 3 for multi-state objects.
    /// </summary>
    public static EventParameter DefaultParameter(ObjectType monitored) => monitored switch
    {
        ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue => new EventParameter.OutOfRange(0, 0, 100, 0.5f),
        ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => new EventParameter.ChangeOfState(0, [EventParameter.StateOf(BacnetValue.Enumerated(1))]),
        _ => new EventParameter.ChangeOfState(0, [EventParameter.StateOf(BacnetValue.Unsigned(3))]),
    };

    /// <summary>The time stamp of a transition that has not happened: every date and time field unspecified.</summary>
    public static BacnetTimeStamp Unspecified { get; } = BacnetTimeStamp.OfDateTime(new BacnetDateTime(new BacnetDate(255, 255, 255, 255), new BacnetTime(255, 255, 255, 255)));

    private static BacnetValue.BitStringValue Bits(params bool[] bits) => new(new BacnetBitString(bits));

    private static List<BacnetValue> Encode(PropertyIdentifier p, ObjectType type, params object[] items) =>
        PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(p, type)!, items));

    private static void Common(SimObject o, BacnetValue presentValue)
    {
        o.Set(PropertyIdentifier.PresentValue, presentValue, required: true);
        o.Set(PropertyIdentifier.Description, BacnetValue.String(""));
        o.Set(PropertyIdentifier.StatusFlags, NoFlags, required: true);
        o.Set(PropertyIdentifier.EventState, NormalState, required: true);
        o.Set(PropertyIdentifier.Reliability, NoFault);
        o.Set(PropertyIdentifier.OutOfService, BacnetValue.Of(false), required: true, writable: true);
    }

    private static string DefaultName(ObjectIdentifier id) => id.Type switch
    {
        ObjectType.AnalogInput => $"AI-{id.Instance}",
        ObjectType.AnalogOutput => $"AO-{id.Instance}",
        ObjectType.AnalogValue => $"AV-{id.Instance}",
        ObjectType.BinaryInput => $"BI-{id.Instance}",
        ObjectType.BinaryOutput => $"BO-{id.Instance}",
        ObjectType.BinaryValue => $"BV-{id.Instance}",
        ObjectType.MultiStateInput => $"MSI-{id.Instance}",
        ObjectType.MultiStateOutput => $"MSO-{id.Instance}",
        ObjectType.MultiStateValue => $"MSV-{id.Instance}",
        ObjectType.TrendLog => $"TL-{id.Instance}",
        ObjectType.AuditLog => $"AL-{id.Instance}",
        ObjectType.Schedule => $"SCH-{id.Instance}",
        ObjectType.Calendar => $"CAL-{id.Instance}",
        ObjectType.File => $"FILE-{id.Instance}",
        ObjectType.NotificationClass => $"NC-{id.Instance}",
        ObjectType.EventEnrollment => $"EE-{id.Instance}",
        _ => $"{BacnetNames.Of(id.Type)}-{id.Instance}",
    };
}
