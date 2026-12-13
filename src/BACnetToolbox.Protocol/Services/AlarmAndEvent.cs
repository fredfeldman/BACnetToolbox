using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>AcknowledgeAlarm-Request [135 §13.5].</summary>
public sealed record AcknowledgeAlarmRequest(uint ProcessId, ObjectIdentifier EventObject, EventState StateAcknowledged, BacnetTimeStamp TimeStamp, BacnetCharacterString Source, BacnetTimeStamp TimeOfAcknowledgment) : IBacnetService<AcknowledgeAlarmRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, ProcessId);
        w.WriteContextObjectId(1, EventObject);
        w.WriteContextEnumerated(2, (uint)StateAcknowledged);
        TimeStamp.EncodeContext(w, 3);
        w.WriteContextCharacterString(4, Source);
        TimeOfAcknowledgment.EncodeContext(w, 5);
    }

    public static AcknowledgeAlarmRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "process identifier");
        var obj = r.ReadContextObjectId(1);
        var state = (EventState)r.ReadContextEnumerated(2);
        var ts = BacnetTimeStamp.DecodeContext(r, 3);
        var source = r.ReadContextCharacterString(4);
        return new AcknowledgeAlarmRequest(pid, obj, state, ts, source, BacnetTimeStamp.DecodeContext(r, 5));
    }
}

/// <summary>
/// (Un)ConfirmedEventNotification-Request [135 §13.8–13.9]. <see cref="EventValues"/> holds the
/// BACnetNotificationParameters choice as decoded tags; typed parameters per event type come later.
/// </summary>
public sealed record EventNotification(
    uint ProcessId,
    ObjectIdentifier InitiatingDevice,
    ObjectIdentifier EventObject,
    BacnetTimeStamp TimeStamp,
    uint NotificationClass,
    byte Priority,
    EventType EventType,
    BacnetCharacterString? MessageText,
    NotifyType NotifyType,
    bool? AckRequired,
    EventState? FromState,
    EventState ToState,
    IReadOnlyList<BacnetValue>? EventValues) : IBacnetService<EventNotification>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, ProcessId);
        w.WriteContextObjectId(1, InitiatingDevice);
        w.WriteContextObjectId(2, EventObject);
        TimeStamp.EncodeContext(w, 3);
        w.WriteContextUnsigned(4, NotificationClass);
        w.WriteContextUnsigned(5, Priority);
        w.WriteContextEnumerated(6, (uint)EventType);
        if (MessageText is { } text)
        {
            w.WriteContextCharacterString(7, text);
        }

        w.WriteContextEnumerated(8, (uint)NotifyType);
        if (AckRequired is { } ack)
        {
            w.WriteContextBoolean(9, ack);
        }

        if (FromState is { } from)
        {
            w.WriteContextEnumerated(10, (uint)from);
        }

        w.WriteContextEnumerated(11, (uint)ToState);
        if (EventValues is { } values)
        {
            ServiceHelpers.WriteAbstract(w, 12, values);
        }
    }

    public static EventNotification Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "process identifier");
        var dev = r.ReadContextObjectId(1);
        var obj = r.ReadContextObjectId(2);
        var ts = BacnetTimeStamp.DecodeContext(r, 3);
        at = r.AbsolutePosition;
        var nc = ServiceCodec.ToUInt32(r.ReadContextUnsigned(4), at, "notification class");
        at = r.AbsolutePosition;
        var priority = ServiceHelpers.ReadByte(r.ReadContextUnsigned(5), at, "priority");
        var type = (EventType)r.ReadContextEnumerated(6);
        var text = r.NextIsContext(7) ? r.ReadContextCharacterString(7) : null;
        var notify = (NotifyType)r.ReadContextEnumerated(8);
        bool? ack = r.NextIsContext(9) ? r.ReadContextBoolean(9) : null;
        var from = (EventState?)r.ReadOptionalContextEnumerated(10);
        var to = (EventState)r.ReadContextEnumerated(11);
        var values = r.NextIsOpening(12) ? ServiceHelpers.ReadAbstract(r, 12) : null;
        return new EventNotification(pid, dev, obj, ts, nc, priority, type, text, notify, ack, from, to, values);
    }

    public bool Equals(EventNotification? other) =>
        other is not null && ProcessId == other.ProcessId && InitiatingDevice == other.InitiatingDevice && EventObject == other.EventObject
        && TimeStamp == other.TimeStamp && NotificationClass == other.NotificationClass && Priority == other.Priority && EventType == other.EventType
        && MessageText == other.MessageText && NotifyType == other.NotifyType && AckRequired == other.AckRequired && FromState == other.FromState
        && ToState == other.ToState && ServiceHelpers.SameValues(EventValues, other.EventValues);

    public override int GetHashCode() => HashCode.Combine(ProcessId, InitiatingDevice, EventObject, EventType, ToState);
}

/// <summary>A body with no parameters: GetAlarmSummary-Request [135 §13.10].</summary>
public sealed record EmptyBody : IBacnetService<EmptyBody>
{
    public void Encode(BacnetWriter w)
    {
    }

    public static EmptyBody Decode(BacnetReader r) => new();
}

/// <summary>One entry of a GetAlarmSummary-ACK.</summary>
public sealed record AlarmSummary(ObjectIdentifier ObjectId, EventState AlarmState, BacnetBitString AcknowledgedTransitions);

/// <summary>GetAlarmSummary-ACK [135 §13.10]. Every field is application-tagged.</summary>
public sealed record GetAlarmSummaryAck(IReadOnlyList<AlarmSummary> Summaries) : IBacnetService<GetAlarmSummaryAck>
{
    public void Encode(BacnetWriter w)
    {
        foreach (var s in Summaries)
        {
            w.WriteObjectId(s.ObjectId);
            w.WriteEnumerated((uint)s.AlarmState);
            w.WriteBitString(s.AcknowledgedTransitions);
        }
    }

    public static GetAlarmSummaryAck Decode(BacnetReader r)
    {
        var list = new List<AlarmSummary>();
        while (!r.EndOfData)
        {
            list.Add(new AlarmSummary(r.ReadObjectId(), (EventState)r.ReadEnumerated(), r.ReadBitString()));
        }

        return new GetAlarmSummaryAck(list);
    }

    public bool Equals(GetAlarmSummaryAck? other) => other is not null && Summaries.SequenceEqual(other.Summaries);

    public override int GetHashCode() => Summaries.Count;
}

public enum AcknowledgmentFilter : byte
{
    All = 0,
    Acked = 1,
    NotAcked = 2,
}

public enum EventStateFilter : byte
{
    Offnormal = 0,
    Fault = 1,
    Normal = 2,
    All = 3,
    Active = 4,
}

/// <summary>GetEnrollmentSummary-Request [135 §13.11].</summary>
public sealed record GetEnrollmentSummaryRequest(
    AcknowledgmentFilter AcknowledgmentFilter,
    RecipientProcess? EnrollmentFilter = null,
    EventStateFilter? EventStateFilter = null,
    EventType? EventTypeFilter = null,
    (byte Min, byte Max)? PriorityFilter = null,
    uint? NotificationClassFilter = null) : IBacnetService<GetEnrollmentSummaryRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextEnumerated(0, (uint)AcknowledgmentFilter);
        if (EnrollmentFilter is { } ef)
        {
            w.WriteOpeningTag(1);
            ef.Encode(w);
            w.WriteClosingTag(1);
        }

        if (EventStateFilter is { } esf)
        {
            w.WriteContextEnumerated(2, (uint)esf);
        }

        if (EventTypeFilter is { } etf)
        {
            w.WriteContextEnumerated(3, (uint)etf);
        }

        if (PriorityFilter is { } pf)
        {
            w.WriteOpeningTag(4);
            w.WriteContextUnsigned(0, pf.Min);
            w.WriteContextUnsigned(1, pf.Max);
            w.WriteClosingTag(4);
        }

        if (NotificationClassFilter is { } nc)
        {
            w.WriteContextUnsigned(5, nc);
        }
    }

    public static GetEnrollmentSummaryRequest Decode(BacnetReader r)
    {
        var ack = (AcknowledgmentFilter)r.ReadContextEnumerated(0);
        RecipientProcess? ef = null;
        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            ef = RecipientProcess.Decode(r);
            r.ReadClosingTag(1);
        }

        var esf = (EventStateFilter?)r.ReadOptionalContextEnumerated(2);
        var etf = (EventType?)r.ReadOptionalContextEnumerated(3);
        (byte, byte)? pf = null;
        if (r.NextIsOpening(4))
        {
            r.ReadOpeningTag(4);
            var at = r.AbsolutePosition;
            var min = ServiceHelpers.ReadByte(r.ReadContextUnsigned(0), at, "min priority");
            at = r.AbsolutePosition;
            var max = ServiceHelpers.ReadByte(r.ReadContextUnsigned(1), at, "max priority");
            r.ReadClosingTag(4);
            pf = (min, max);
        }

        var nat = r.AbsolutePosition;
        var nc = r.ReadOptionalContextUnsigned(5);
        return new GetEnrollmentSummaryRequest(ack, ef, esf, etf, pf, nc is { } v ? ServiceCodec.ToUInt32(v, nat, "notification class") : null);
    }
}

/// <summary>One entry of a GetEnrollmentSummary-ACK.</summary>
public sealed record EnrollmentSummary(ObjectIdentifier ObjectId, EventType EventType, EventState EventState, byte Priority, uint? NotificationClass);

/// <summary>GetEnrollmentSummary-ACK [135 §13.11]. Every field is application-tagged.</summary>
public sealed record GetEnrollmentSummaryAck(IReadOnlyList<EnrollmentSummary> Summaries) : IBacnetService<GetEnrollmentSummaryAck>
{
    public void Encode(BacnetWriter w)
    {
        foreach (var s in Summaries)
        {
            w.WriteObjectId(s.ObjectId);
            w.WriteEnumerated((uint)s.EventType);
            w.WriteEnumerated((uint)s.EventState);
            w.WriteUnsigned(s.Priority);
            if (s.NotificationClass is { } nc)
            {
                w.WriteUnsigned(nc);
            }
        }
    }

    public static GetEnrollmentSummaryAck Decode(BacnetReader r)
    {
        var list = new List<EnrollmentSummary>();
        while (!r.EndOfData)
        {
            var id = r.ReadObjectId();
            var type = (EventType)r.ReadEnumerated();
            var state = (EventState)r.ReadEnumerated();
            var at = r.AbsolutePosition;
            var priority = ServiceHelpers.ReadByte(r.ReadUnsigned(), at, "priority");
            uint? nc = null;
            if (r.NextIsApplication(ApplicationTag.UnsignedInteger))
            {
                at = r.AbsolutePosition;
                nc = ServiceCodec.ToUInt32(r.ReadUnsigned(), at, "notification class");
            }

            list.Add(new EnrollmentSummary(id, type, state, priority, nc));
        }

        return new GetEnrollmentSummaryAck(list);
    }

    public bool Equals(GetEnrollmentSummaryAck? other) => other is not null && Summaries.SequenceEqual(other.Summaries);

    public override int GetHashCode() => Summaries.Count;
}

/// <summary>GetEventInformation-Request [135 §13.12]. Pass the last object of the previous page to continue.</summary>
public sealed record GetEventInformationRequest(ObjectIdentifier? LastReceivedObject = null) : IBacnetService<GetEventInformationRequest>
{
    public void Encode(BacnetWriter w)
    {
        if (LastReceivedObject is { } id)
        {
            w.WriteContextObjectId(0, id);
        }
    }

    public static GetEventInformationRequest Decode(BacnetReader r) =>
        new(r.NextIsContext(0) ? r.ReadContextObjectId(0) : null);
}

/// <summary>
/// One entry of a GetEventInformation-ACK. The time stamps and priorities are for the
/// to-offnormal, to-fault and to-normal transitions, in that order.
/// </summary>
public sealed record EventSummary(
    ObjectIdentifier ObjectId,
    EventState EventState,
    BacnetBitString AcknowledgedTransitions,
    IReadOnlyList<BacnetTimeStamp> EventTimeStamps,
    NotifyType NotifyType,
    BacnetBitString EventEnable,
    IReadOnlyList<uint> EventPriorities)
{
    public bool Equals(EventSummary? other) =>
        other is not null && ObjectId == other.ObjectId && EventState == other.EventState && AcknowledgedTransitions.Equals(other.AcknowledgedTransitions)
        && EventTimeStamps.SequenceEqual(other.EventTimeStamps) && NotifyType == other.NotifyType && EventEnable.Equals(other.EventEnable)
        && EventPriorities.SequenceEqual(other.EventPriorities);

    public override int GetHashCode() => HashCode.Combine(ObjectId, EventState);
}

/// <summary>GetEventInformation-ACK [135 §13.12].</summary>
public sealed record GetEventInformationAck(IReadOnlyList<EventSummary> Summaries, bool MoreEvents) : IBacnetService<GetEventInformationAck>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        foreach (var s in Summaries)
        {
            w.WriteContextObjectId(0, s.ObjectId);
            w.WriteContextEnumerated(1, (uint)s.EventState);
            w.WriteContextBitString(2, s.AcknowledgedTransitions);
            w.WriteOpeningTag(3);
            foreach (var ts in s.EventTimeStamps)
            {
                ts.Encode(w);
            }

            w.WriteClosingTag(3);
            w.WriteContextEnumerated(4, (uint)s.NotifyType);
            w.WriteContextBitString(5, s.EventEnable);
            w.WriteOpeningTag(6);
            foreach (var p in s.EventPriorities)
            {
                w.WriteUnsigned(p);
            }

            w.WriteClosingTag(6);
        }

        w.WriteClosingTag(0);
        w.WriteContextBoolean(1, MoreEvents);
    }

    public static GetEventInformationAck Decode(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        var list = new List<EventSummary>();
        while (!r.NextIsClosing(0))
        {
            var id = r.ReadContextObjectId(0);
            var state = (EventState)r.ReadContextEnumerated(1);
            var acked = r.ReadContextBitString(2);
            r.ReadOpeningTag(3);
            var stamps = new List<BacnetTimeStamp>();
            while (!r.NextIsClosing(3))
            {
                stamps.Add(BacnetTimeStamp.Decode(r));
            }

            r.ReadClosingTag(3);
            var notify = (NotifyType)r.ReadContextEnumerated(4);
            var enable = r.ReadContextBitString(5);
            r.ReadOpeningTag(6);
            var priorities = new List<uint>();
            while (!r.NextIsClosing(6))
            {
                var at = r.AbsolutePosition;
                priorities.Add(ServiceCodec.ToUInt32(r.ReadUnsigned(), at, "event priority"));
            }

            r.ReadClosingTag(6);
            list.Add(new EventSummary(id, state, acked, stamps, notify, enable, priorities));
        }

        r.ReadClosingTag(0);
        return new GetEventInformationAck(list, r.ReadContextBoolean(1));
    }

    public bool Equals(GetEventInformationAck? other) => other is not null && MoreEvents == other.MoreEvents && Summaries.SequenceEqual(other.Summaries);

    public override int GetHashCode() => HashCode.Combine(Summaries.Count, MoreEvents);
}

/// <summary>LifeSafetyOperation-Request [135 §13.13]. No object = every life-safety object in the device.</summary>
public sealed record LifeSafetyOperationRequest(uint ProcessId, BacnetCharacterString Source, LifeSafetyOperation Request, ObjectIdentifier? ObjectId) : IBacnetService<LifeSafetyOperationRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, ProcessId);
        w.WriteContextCharacterString(1, Source);
        w.WriteContextEnumerated(2, (uint)Request);
        if (ObjectId is { } id)
        {
            w.WriteContextObjectId(3, id);
        }
    }

    public static LifeSafetyOperationRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "process identifier");
        var source = r.ReadContextCharacterString(1);
        var op = (LifeSafetyOperation)r.ReadContextEnumerated(2);
        return new LifeSafetyOperationRequest(pid, source, op, r.NextIsContext(3) ? r.ReadContextObjectId(3) : null);
    }
}
