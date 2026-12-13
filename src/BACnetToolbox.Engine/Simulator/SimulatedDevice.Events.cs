using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>
/// Intrinsic reporting [135 §13.3]: OUT_OF_RANGE on analog objects, CHANGE_OF_STATE on binary objects, FAULT from
/// Reliability; event notifications to the Notification Class's Recipient_List; AcknowledgeAlarm, GetAlarmSummary and
/// GetEventInformation [135 §13.5, §13.10, §13.12].
/// </summary>
public sealed partial class SimulatedDevice
{
    private const int EventsPerPage = 10;
    private readonly Dictionary<ObjectIdentifier, (EventState Target, DateTime Since, object? Mark)> _pendingEvents = [];

    /// <summary>
    /// Per Event Enrollment, what its last transition reported: the alarm value (CHANGE_OF_STATE, CHANGE_OF_BITSTRING),
    /// so a move to another alarm value is an OFFNORMAL to OFFNORMAL transition, or the value (CHANGE_OF_VALUE).
    /// </summary>
    private readonly Dictionary<ObjectIdentifier, object> _enrollmentMarks = [];
    private readonly Dictionary<uint, BacnetAddress> _heardDevices = [];
    private long _eventNotificationsSent;

    /// <summary>Event notifications sent (transitions and acknowledgements, one per recipient).</summary>
    public long EventNotificationsSent => Interlocked.Read(ref _eventNotificationsSent);

    /// <summary>Raised (outside the lock) for each event transition and acknowledgement, after its notifications are queued.</summary>
    public event Action<EventNotification>? EventRaised;

    private static bool Reports(SimObject o) => o.Has(PropertyIdentifier.EventEnable) && o.Has(PropertyIdentifier.NotificationClass) && o.Type != ObjectType.NotificationClass;

    private static EventState StateOf(SimObject o) => o.Get(PropertyIdentifier.EventState) is [BacnetValue.EnumeratedValue e] ? (EventState)e.Value : EventState.Normal;

    /// <summary>Index into Event_Time_Stamps, Acked_Transitions, Event_Enable and the priorities: to-offnormal, to-fault, to-normal.</summary>
    private static int TransitionIndex(EventState to) => to switch
    {
        EventState.Normal => 2,
        EventState.Fault => 1,
        _ => 0,
    };

    private static bool Bit(SimObject o, PropertyIdentifier p, int index) =>
        o.Get(p) is [BacnetValue.BitStringValue b] && index < b.Value.Count && b.Value[index];

    private static float Real(SimObject o, PropertyIdentifier p) => o.Get(p) is [BacnetValue.RealValue r] ? r.Value : 0;

    private static uint Unsigned(SimObject o, PropertyIdentifier p) => o.Get(p) is [BacnetValue.UnsignedValue u] ? (uint)u.Value : 0;

    private static List<BacnetTimeStamp> Stamps(SimObject o) =>
        PropertyDatatypes.Decode(PropertyIdentifier.EventTimeStamps, null, o.Get(PropertyIdentifier.EventTimeStamps) ?? [], o.Type).Value?.Items.OfType<BacnetTimeStamp>().ToList()
        is { Count: 3 } list ? list : [SimObjectFactory.Unspecified, SimObjectFactory.Unspecified, SimObjectFactory.Unspecified];

    private SimObject? NotificationClassOf(SimObject o)
    {
        var number = Unsigned(o, PropertyIdentifier.NotificationClass);
        return _objects.FirstOrDefault(x => x.Type == ObjectType.NotificationClass && Unsigned(x, PropertyIdentifier.NotificationClass) == number);
    }

    private static uint PriorityOf(SimObject? nc, int index) =>
        nc?.Get(PropertyIdentifier.Priority) is { Count: 3 } p && p[index] is BacnetValue.UnsignedValue u ? (uint)u.Value : 255;

    /// <summary>The state the object's algorithm calls for now [135 §13.3.6 OUT_OF_RANGE, §13.3.2 CHANGE_OF_STATE].</summary>
    private static EventState Target(SimObject o, EventState current)
    {
        if (o.Get(PropertyIdentifier.Reliability) is [BacnetValue.EnumeratedValue { Value: not 0 }])
        {
            return EventState.Fault;
        }

        // Out of fault, an object goes back to normal first and is evaluated afresh on the next tick.
        if (current == EventState.Fault)
        {
            return EventState.Normal;
        }

        if (o.Has(PropertyIdentifier.AlarmValue))
        {
            return o.Get(PropertyIdentifier.PresentValue) is [var pv] && o.Get(PropertyIdentifier.AlarmValue) is [var alarm] && Equals(pv, alarm)
                ? EventState.Offnormal
                : EventState.Normal;
        }

        if (o.PresentNumber is not { } value)
        {
            return current;
        }

        var high = Real(o, PropertyIdentifier.HighLimit);
        var low = Real(o, PropertyIdentifier.LowLimit);
        var deadband = Real(o, PropertyIdentifier.Deadband);
        var lowEnabled = Bit(o, PropertyIdentifier.LimitEnable, 0);
        var highEnabled = Bit(o, PropertyIdentifier.LimitEnable, 1);
        return current switch
        {
            EventState.HighLimit when highEnabled && value >= high - deadband => EventState.HighLimit,
            EventState.LowLimit when lowEnabled && value <= low + deadband => EventState.LowLimit,
            _ when highEnabled && value > high => EventState.HighLimit,
            _ when lowEnabled && value < low => EventState.LowLimit,
            _ => EventState.Normal,
        };
    }

    /// <summary>Run every reporting object's algorithm (under the lock); returns the notifications to send.</summary>
    private List<(EventNotification Notification, List<Destination> To)> EvaluateEvents()
    {
        var raised = new List<(EventNotification, List<Destination>)>();
        var now = Now;
        foreach (var o in _objects.Where(Reports))
        {
            if (o.Get(PropertyIdentifier.EventDetectionEnable) is [BacnetValue.BooleanValue { Value: false }])
            {
                continue;
            }

            var current = StateOf(o);
            var enrollment = o.Type == ObjectType.EventEnrollment;
            var (target, mark, again) = enrollment ? EnrollmentTarget(o, current) : (Target(o, current), null, false);
            if (target == current && !again)
            {
                _pendingEvents.Remove(o.Id);
                continue;
            }

            // Time_Delay: the condition must hold that long (faults and the return from fault are immediate).
            // A CHANGE_OF_VALUE mark is the value itself, which may keep moving while the delay runs.
            var delay = TimeSpan.FromSeconds(enrollment ? ParameterOf(o)?.Delay ?? 0 : Unsigned(o, PropertyIdentifier.TimeDelay));
            var pendingMark = enrollment && ParameterOf(o) is EventParameter.ChangeOfValue ? null : mark;
            if (target != EventState.Fault && current != EventState.Fault && delay > TimeSpan.Zero)
            {
                if (!_pendingEvents.TryGetValue(o.Id, out var pending) || pending.Target != target || !Equals(pending.Mark, pendingMark))
                {
                    _pendingEvents[o.Id] = (target, now, pendingMark);
                    continue;
                }

                if (now - pending.Since < delay)
                {
                    continue;
                }
            }

            _pendingEvents.Remove(o.Id);
            var n = Transition(o, current, target, now);
            if (enrollment)
            {
                if (mark is null)
                {
                    _enrollmentMarks.Remove(o.Id);
                }
                else
                {
                    _enrollmentMarks[o.Id] = mark;
                }
            }

            if (n is { } sent)
            {
                raised.Add(sent);
            }
        }

        return raised;
    }

    private (EventNotification, List<Destination>)? Transition(SimObject o, EventState from, EventState to, DateTime now)
    {
        var index = TransitionIndex(to);
        var nc = NotificationClassOf(o);
        var stamp = BacnetTimeStamp.OfDateTime(new BacnetDateTime(BacnetDate.FromDate(DateOnly.FromDateTime(now)), BacnetTime.FromTime(TimeOnly.FromDateTime(now))));
        var stamps = Stamps(o);
        stamps[index] = stamp;
        o.Set(PropertyIdentifier.EventState, BacnetValue.Enumerated((uint)to));
        o.Set(PropertyIdentifier.EventTimeStamps, PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.EventTimeStamps, o.Type)!, [.. stamps.Cast<object>()])));
        var ackRequired = nc is not null && Bit(nc, PropertyIdentifier.AckRequired, index);
        SetAcked(o, index, !ackRequired);
        Log?.Invoke($"Event: {o.Id} \"{o.Name}\" {BacnetNames.Of(from)} → {BacnetNames.Of(to)}");
        if (!Bit(o, PropertyIdentifier.EventEnable, index))
        {
            return null;
        }

        var flags = o.Get(PropertyIdentifier.StatusFlags) is [BacnetValue.BitStringValue f] ? f.Value : new BacnetBitString([false, false, false, false]);
        NotificationParameters values;
        EventType type;
        if (o.Type == ObjectType.EventEnrollment)
        {
            (type, values) = EnrollmentValues(o, from, to);
        }
        else if (o.Has(PropertyIdentifier.AlarmValue))
        {
            type = EventType.ChangeOfState;
            var pv = o.Get(PropertyIdentifier.PresentValue) is [BacnetValue.EnumeratedValue e] ? e.Value : 0;
            values = new NotificationParameters.ChangeOfState(new BacnetValue.ContextValue(1, [(byte)pv]), flags);
        }
        else
        {
            type = EventType.OutOfRange;
            var limit = to == EventState.LowLimit || from == EventState.LowLimit ? Real(o, PropertyIdentifier.LowLimit) : Real(o, PropertyIdentifier.HighLimit);
            values = new NotificationParameters.OutOfRange((float)(o.PresentNumber ?? 0), flags, Real(o, PropertyIdentifier.Deadband), limit);
        }

        var notification = new EventNotification(0, Id, o.Id, stamp, Unsigned(o, PropertyIdentifier.NotificationClass), (byte)Math.Min(255, PriorityOf(nc, index)), type,
            BacnetCharacterString.Utf8($"{o.Name} {BacnetNames.Of(to)}"), (NotifyType)(o.Get(PropertyIdentifier.NotifyType) is [BacnetValue.EnumeratedValue nt] ? nt.Value : 0),
            ackRequired, from, to, values.ToEventValues());
        return (notification, Recipients(nc, index, now));
    }

    private static void SetAcked(SimObject o, int index, bool acked)
    {
        var bits = Enumerable.Range(0, 3).Select(i => i == index ? acked : Bit(o, PropertyIdentifier.AckedTransitions, i)).ToArray();
        o.Set(PropertyIdentifier.AckedTransitions, new BacnetValue.BitStringValue(new BacnetBitString(bits)));
    }

    /// <summary>The Recipient_List entries that want this transition today, at this time [135 §12.21.8].</summary>
    private static List<Destination> Recipients(SimObject? nc, int index, DateTime now)
    {
        if (nc is null)
        {
            return [];
        }

        var list = Destinations(nc);
        var day = ((int)now.DayOfWeek + 6) % 7; // Monday is bit 0
        var time = TimeOnly.FromDateTime(now);
        return [.. list.Where(d => index < d.Transitions.Count && d.Transitions[index]
            && day < d.ValidDays.Count && d.ValidDays[day]
            && time >= ToTime(d.FromTime, TimeOnly.MinValue) && time <= ToTime(d.ToTime, TimeOnly.MaxValue))];
    }

    private static TimeOnly ToTime(BacnetTime t, TimeOnly ifUnspecified) =>
        t.Hour > 23 ? ifUnspecified : new TimeOnly(t.Hour, Math.Min((int)t.Minute, 59), Math.Min((int)t.Second, 59), Math.Min(t.Hundredths * 10, 999));

    /// <summary>Send one notification to each destination (outside the lock).</summary>
    private void Send(EventNotification notification, List<Destination> destinations)
    {
        EventRaised?.Invoke(notification);
        if (Communication != EnableDisable.Enable || IsOffline)
        {
            return;
        }

        foreach (var d in destinations)
        {
            var body = ServiceCodec.Encode(notification with { ProcessId = d.ProcessId });
            BacnetAddress? to;
            if (d.Recipient.Device is { } device)
            {
                lock (_gate)
                {
                    to = _heardDevices.GetValueOrDefault(device.Instance);
                }

                if (to is null)
                {
                    Log?.Invoke($"Event for device {device.Instance}: its address is not known yet; asking Who-Is");
                    _ = SendUnconfirmedAsync(BacnetAddress.GlobalBroadcast, UnconfirmedService.WhoIs, ServiceCodec.Encode(new WhoIs(device.Instance, device.Instance)));
                    continue;
                }
            }
            else
            {
                var mac = d.Recipient.Mac ?? [];
                to = d.Recipient.Network is null or 0 ? new BacnetAddress(mac) : new BacnetAddress(null, new NetworkAddress(d.Recipient.Network.Value, mac));
            }

            Interlocked.Increment(ref _eventNotificationsSent);
            if (d.IssueConfirmedNotifications)
            {
                byte id;
                lock (_gate)
                {
                    id = unchecked(_nextInvokeId++);
                }

                // No retries, as for COV: the simulator only checks that the recipient gets a confirmed notification.
                _ = _network.SendApduAsync(to, ConfirmedRequestPdu.Create(id, ConfirmedService.ConfirmedEventNotification, body, _server.Options.MaxApduAccepted), true).AsTask();
            }
            else
            {
                _ = SendUnconfirmedAsync(to, UnconfirmedService.UnconfirmedEventNotification, body);
            }
        }
    }

    /// <summary>Remember where devices are, for Recipient_List entries that name a device.</summary>
    private void HeardIAm(BacnetAddress source, IAm iam)
    {
        lock (_gate)
        {
            _heardDevices[iam.Device.Instance] = source;
        }
    }

    // ---- services -------------------------------------------------------------------------------

    private ServerReply AcknowledgeAlarm(AcknowledgeAlarmRequest req)
    {
        (EventNotification, List<Destination>)? ack;
        lock (_gate)
        {
            if (_byId.GetValueOrDefault(req.EventObject) is not { } o)
            {
                return Error(Behaviour.UnknownObject.Class, Behaviour.UnknownObject.Code);
            }

            if (!Reports(o))
            {
                return Error(ErrorClass.Object, ErrorCode.NoAlarmConfigured);
            }

            var index = TransitionIndex(req.StateAcknowledged);
            var stamp = Stamps(o)[index];
            if (stamp == SimObjectFactory.Unspecified)
            {
                return Error(ErrorClass.Services, ErrorCode.InvalidEventState);
            }

            if (stamp != req.TimeStamp)
            {
                return Error(ErrorClass.Services, ErrorCode.InvalidTimeStamp);
            }

            SetAcked(o, index, true);
            Log?.Invoke($"Alarm acknowledged: {o.Id} {BacnetNames.Of(req.StateAcknowledged)} by \"{req.Source.Value}\"");
            var nc = NotificationClassOf(o);
            var now = Now;
            ack = Bit(o, PropertyIdentifier.EventEnable, index)
                ? (new EventNotification(0, Id, o.Id, req.TimeOfAcknowledgment, Unsigned(o, PropertyIdentifier.NotificationClass), (byte)Math.Min(255, PriorityOf(nc, index)),
                    EventTypeOf(o), BacnetCharacterString.Utf8($"{o.Name} acknowledged by {req.Source.Value}"),
                    NotifyType.AckNotification, null, null, req.StateAcknowledged, null), Recipients(nc, index, now))
                : null;
        }

        if (ack is var (n, to))
        {
            _ = Task.Run(() => Send(n, to), CancellationToken.None);
        }

        return new ServerReply.Simple();
    }

    private ServerReply GetAlarmSummary(EmptyBody _)
    {
        lock (_gate)
        {
            var list = _objects.Where(o => Reports(o) && StateOf(o) != EventState.Normal
                    && o.Get(PropertyIdentifier.NotifyType) is [BacnetValue.EnumeratedValue { Value: (uint)NotifyType.Alarm }])
                .Select(o => new AlarmSummary(o.Id, StateOf(o), Acked(o)))
                .ToList();
            return new ServerReply.Complex(ServiceCodec.Encode(new GetAlarmSummaryAck(list)));
        }
    }

    private ServerReply GetEventInformation(GetEventInformationRequest req)
    {
        lock (_gate)
        {
            var active = _objects.Where(o => Reports(o) && (StateOf(o) != EventState.Normal || !Enumerable.Range(0, 3).All(i => Bit(o, PropertyIdentifier.AckedTransitions, i)))).ToList();
            var start = req.LastReceivedObject is { } last ? active.FindIndex(o => o.Id == last) + 1 : 0;
            var page = active.Skip(start).Take(EventsPerPage).Select(o =>
            {
                var nc = NotificationClassOf(o);
                return new EventSummary(o.Id, StateOf(o), Acked(o), Stamps(o),
                    (NotifyType)(o.Get(PropertyIdentifier.NotifyType) is [BacnetValue.EnumeratedValue nt] ? nt.Value : 0),
                    o.Get(PropertyIdentifier.EventEnable) is [BacnetValue.BitStringValue en] ? en.Value : new BacnetBitString([true, true, true]),
                    [PriorityOf(nc, 0), PriorityOf(nc, 1), PriorityOf(nc, 2)]);
            }).ToList();
            return new ServerReply.Complex(ServiceCodec.Encode(new GetEventInformationAck(page, start + page.Count < active.Count)));
        }
    }

    /// <summary>The algorithm an object reports with: an Event Enrollment's Event_Type, else the intrinsic one.</summary>
    private static EventType EventTypeOf(SimObject o) =>
        o.Type == ObjectType.EventEnrollment ? ParameterOf(o)?.EventType ?? EventType.ChangeOfState
        : o.Has(PropertyIdentifier.AlarmValue) ? EventType.ChangeOfState : EventType.OutOfRange;

    private static EventParameter? ParameterOf(SimObject o) =>
        PropertyDatatypes.Decode(PropertyIdentifier.EventParameters, null, o.Get(PropertyIdentifier.EventParameters) ?? [], ObjectType.EventEnrollment).Value?.Items is [EventParameter p] ? p : null;

    private static DeviceObjectPropertyReference? ReferenceOf(SimObject o) =>
        PropertyDatatypes.Decode(PropertyIdentifier.ObjectPropertyReference, null, o.Get(PropertyIdentifier.ObjectPropertyReference) ?? [], o.Type).Value?.Items is [DeviceObjectPropertyReference r] ? r : null;

    private const uint ConfigurationError = 10;
    private const uint MonitoredObjectFault = 14;

    /// <summary>A property of an object in this device (none for another device, an unknown object or property, or an index out of range).</summary>
    private (SimObject? Object, BacnetValue? Value) Resolve(DeviceObjectPropertyReference reference)
    {
        if ((reference.DeviceId is { } dev && dev != Id) || _byId.GetValueOrDefault(reference.ObjectId) is not { } obj)
        {
            return (null, null);
        }

        var values = obj.Get(reference.Property);
        var value = values is null ? null
            : reference.ArrayIndex is { } i ? (i >= 1 && i <= values.Count ? values[(int)i - 1] : null)
            : values.Count == 1 ? values[0] : null;
        return (obj, value);
    }

    private static double? NumberOf(BacnetValue? value) => value switch
    {
        BacnetValue.RealValue r => r.Value,
        BacnetValue.DoubleValue d => d.Value,
        BacnetValue.UnsignedValue u => u.Value,
        BacnetValue.SignedValue s => s.Value,
        _ => null,
    };

    /// <summary>The bits of a value under a mask, as "0100" over the mask's length (bits past the value's end count as 0).</summary>
    private static string Masked(BacnetBitString value, BacnetBitString mask) =>
        new([.. Enumerable.Range(0, mask.Count).Select(i => mask[i] && i < value.Count && value[i] ? '1' : '0')]);

    /// <summary>
    /// The monitored object and value of an Event Enrollment, and the Reliability that follows: configuration-error when
    /// the reference or parameters cannot be used (another device, an unknown object or property, an algorithm the
    /// simulator does not run), monitored-object-fault when the monitored object is unreliable.
    /// </summary>
    private (SimObject? Monitored, BacnetValue? Value, uint Reliability) Monitor(SimObject o)
    {
        if (ParameterOf(o) is null or EventParameter.Other || ReferenceOf(o) is not { } reference)
        {
            return (null, null, ConfigurationError);
        }

        var (monitored, value) = Resolve(reference);
        if (monitored is null || value is null)
        {
            return (monitored, null, ConfigurationError);
        }

        return (monitored, value, monitored.Get(PropertyIdentifier.Reliability) is [BacnetValue.EnumeratedValue { Value: not 0 }] ? MonitoredObjectFault : 0);
    }

    /// <summary>
    /// Algorithmic reporting [135 §13.2, §13.3]: the state an Event Enrollment's algorithm calls for, with its Reliability
    /// brought up to date. Mark is what a transition to that state reports (the alarm value, or the value for
    /// CHANGE_OF_VALUE); Again asks for a transition within the same state (OFFNORMAL to OFFNORMAL when the value moves
    /// to another alarm value, NORMAL to NORMAL when CHANGE_OF_VALUE sees a change).
    /// </summary>
    private (EventState Target, object? Mark, bool Again) EnrollmentTarget(SimObject o, EventState current)
    {
        var (_, value, reliability) = Monitor(o);
        var number = NumberOf(value);
        var parameter = ParameterOf(o);
        var setpoint = parameter is EventParameter.FloatingLimit fl ? NumberOf(Resolve(fl.Setpoint).Value) : null;
        if (reliability == 0)
        {
            var usable = parameter switch
            {
                EventParameter.OutOfRange => number is not null,
                EventParameter.ChangeOfState => value is BacnetValue.BooleanValue or BacnetValue.EnumeratedValue or BacnetValue.UnsignedValue,
                EventParameter.ChangeOfBitstring => value is BacnetValue.BitStringValue,
                EventParameter.ChangeOfValue { Bitmask: not null } => value is BacnetValue.BitStringValue,
                EventParameter.ChangeOfValue => number is not null,
                EventParameter.FloatingLimit => number is not null && setpoint is not null,
                _ => false,
            };
            if (!usable)
            {
                reliability = ConfigurationError;
            }
        }

        // A Reliability forced from outside (the Simulator tab) stays; the ones found here follow the monitored object.
        var was = o.Get(PropertyIdentifier.Reliability) is [BacnetValue.EnumeratedValue e] ? e.Value : 0;
        if (was is not (0 or ConfigurationError or MonitoredObjectFault))
        {
            reliability = was;
        }
        else if (was != reliability)
        {
            o.Set(PropertyIdentifier.Reliability, BacnetValue.Enumerated(reliability));
        }

        if (reliability != 0)
        {
            return (EventState.Fault, null, false);
        }

        if (current == EventState.Fault)
        {
            return (EventState.Normal, CovMark(parameter, value, number), false);
        }

        var last = _enrollmentMarks.GetValueOrDefault(o.Id);
        switch (parameter)
        {
            case EventParameter.ChangeOfState c:
                var state = EventParameter.StateOf(value!);
                return c.AlarmValues.Contains(state)
                    ? (EventState.Offnormal, EventParameter.DescribeState(state), current == EventState.Offnormal && !Equals(last, EventParameter.DescribeState(state)))
                    : (EventState.Normal, null, false);
            case EventParameter.ChangeOfBitstring b:
                var key = Masked(((BacnetValue.BitStringValue)value!).Value, b.Bitmask);
                return b.AlarmValues.Any(a => Masked(a, b.Bitmask) == key)
                    ? (EventState.Offnormal, key, current == EventState.Offnormal && !Equals(last, key))
                    : (EventState.Normal, null, false);
            case EventParameter.ChangeOfValue cov:
                var mark = CovMark(cov, value, number)!;
                if (last is null || last.GetType() != mark.GetType())
                {
                    // The first look (or a new algorithm) sets the base to compare against, without a notification.
                    _enrollmentMarks[o.Id] = mark;
                    return (EventState.Normal, mark, false);
                }

                var changed = mark is string bits ? bits != (string)last : Math.Abs((double)mark - (double)last) >= cov.Increment;
                return (EventState.Normal, mark, changed);
            case EventParameter.OutOfRange r:
                return (Limits(current, number!.Value, r.LowLimit, r.HighLimit, r.Deadband), null, false);
            case EventParameter.FloatingLimit f:
                return (Limits(current, number!.Value, setpoint!.Value - f.LowDiffLimit, setpoint.Value + f.HighDiffLimit, f.Deadband), null, false);
            default:
                return (current, null, false);
        }
    }

    /// <summary>CHANGE_OF_VALUE's mark: the masked bits, or the number.</summary>
    private static object? CovMark(EventParameter? parameter, BacnetValue? value, double? number) => parameter switch
    {
        EventParameter.ChangeOfValue { Bitmask: { } mask } when value is BacnetValue.BitStringValue b => Masked(b.Value, mask),
        EventParameter.ChangeOfValue when number is { } n => n,
        _ => null,
    };

    /// <summary>OUT_OF_RANGE [135 §13.3.6], both limits enabled; FLOATING_LIMIT [135 §13.3.5] with limits around the setpoint.</summary>
    private static EventState Limits(EventState current, double v, double low, double high, double deadband) => current switch
    {
        EventState.HighLimit when v >= high - deadband => EventState.HighLimit,
        EventState.LowLimit when v <= low + deadband => EventState.LowLimit,
        _ when v > high => EventState.HighLimit,
        _ when v < low => EventState.LowLimit,
        _ => EventState.Normal,
    };

    /// <summary>
    /// The event values of an Event Enrollment's transition, with the monitored object's Status_Flags. Transitions to
    /// and from fault are CHANGE_OF_RELIABILITY [135 §13.2.5].
    /// </summary>
    private (EventType, NotificationParameters) EnrollmentValues(SimObject o, EventState from, EventState to)
    {
        var (monitored, value, reliability) = Monitor(o);
        var flags = monitored?.Get(PropertyIdentifier.StatusFlags) is [BacnetValue.BitStringValue f] ? f.Value : new BacnetBitString([false, false, false, false]);
        if (to == EventState.Fault || from == EventState.Fault || value is null)
        {
            var own = o.Get(PropertyIdentifier.StatusFlags) is [BacnetValue.BitStringValue s] ? s.Value : flags;
            return (EventType.ChangeOfReliability, new NotificationParameters.ChangeOfReliability(reliability, own, []));
        }

        var number = (float)(NumberOf(value) ?? 0);
        switch (ParameterOf(o))
        {
            case EventParameter.OutOfRange r:
                var limit = to == EventState.LowLimit || from == EventState.LowLimit ? r.LowLimit : r.HighLimit;
                return (EventType.OutOfRange, new NotificationParameters.OutOfRange(number, flags, r.Deadband, limit));
            case EventParameter.FloatingLimit fl:
                var setpoint = (float)(NumberOf(Resolve(fl.Setpoint).Value) ?? 0);
                var error = to == EventState.LowLimit || from == EventState.LowLimit ? fl.LowDiffLimit : fl.HighDiffLimit;
                return (EventType.FloatingLimit, new NotificationParameters.FloatingLimit(number, flags, setpoint, error));
            case EventParameter.ChangeOfBitstring when value is BacnetValue.BitStringValue b:
                return (EventType.ChangeOfBitstring, new NotificationParameters.ChangeOfBitstring(b.Value, flags));
            case EventParameter.ChangeOfValue when value is BacnetValue.BitStringValue b:
                return (EventType.ChangeOfValue, new NotificationParameters.ChangeOfValue(b.Value, null, flags));
            case EventParameter.ChangeOfValue:
                return (EventType.ChangeOfValue, new NotificationParameters.ChangeOfValue(null, number, flags));
            default:
                return (EventType.ChangeOfState, new NotificationParameters.ChangeOfState(EventParameter.StateOf(value), flags));
        }
    }

    /// <summary>Event_Parameters must be an algorithm the simulator runs, with sane limits; the reference must decode.</summary>
    private static BacnetError? CheckEnrollmentWrite(PropertyIdentifier p, IReadOnlyList<BacnetValue> value)
    {
        var decoded = PropertyDatatypes.Decode(p, null, value, ObjectType.EventEnrollment);
        if (decoded.Value?.Items is not [var item])
        {
            return new BacnetError(ErrorClass.Property, ErrorCode.InvalidDataType);
        }

        static bool Bad(float x) => float.IsNaN(x) || x < 0;
        return item switch
        {
            EventParameter.OutOfRange r when float.IsNaN(r.LowLimit) || float.IsNaN(r.HighLimit) || Bad(r.Deadband) || r.LowLimit > r.HighLimit
                => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            EventParameter.FloatingLimit f when Bad(f.LowDiffLimit) || Bad(f.HighDiffLimit) || Bad(f.Deadband)
                => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            EventParameter.ChangeOfState { AlarmValues.Count: 0 } => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            EventParameter.ChangeOfBitstring { AlarmValues.Count: 0 } => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            EventParameter.ChangeOfValue { Bitmask: { } mask } when !mask.SetBits().Any() => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            EventParameter.ChangeOfValue { Bitmask: null, Increment: var inc } when inc is not > 0 || float.IsInfinity(inc.Value)
                => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            EventParameter.Other => new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange),
            _ => null,
        };
    }

    /// <summary>
    /// GetEnrollmentSummary [135 §13.11]: every object that reports events (intrinsic reporting), filtered by
    /// acknowledgement, recipient (the Notification Class's Recipient_List), event state, event type, priority and
    /// notification class. The priority is the one for the object's present state.
    /// </summary>
    private ServerReply GetEnrollmentSummary(GetEnrollmentSummaryRequest req)
    {
        lock (_gate)
        {
            var list = new List<EnrollmentSummary>();
            foreach (var o in _objects.Where(Reports))
            {
                var state = StateOf(o);
                var allAcked = Enumerable.Range(0, 3).All(i => Bit(o, PropertyIdentifier.AckedTransitions, i));
                var nc = NotificationClassOf(o);
                var type = EventTypeOf(o);
                var priority = (byte)Math.Min(255, PriorityOf(nc, state switch { EventState.Normal => 2, EventState.Fault => 1, _ => 0 }));
                var number = Unsigned(o, PropertyIdentifier.NotificationClass);
                var keep = req.AcknowledgmentFilter switch
                {
                    AcknowledgmentFilter.Acked => allAcked,
                    AcknowledgmentFilter.NotAcked => !allAcked,
                    _ => true,
                }
                && req.EventStateFilter switch
                {
                    EventStateFilter.Offnormal => state is not (EventState.Normal or EventState.Fault),
                    EventStateFilter.Fault => state == EventState.Fault,
                    EventStateFilter.Normal => state == EventState.Normal,
                    EventStateFilter.Active => state != EventState.Normal,
                    _ => true,
                }
                && (req.EventTypeFilter is not { } t || t == type)
                && (req.PriorityFilter is not { } pf || (priority >= pf.Min && priority <= pf.Max))
                && (req.NotificationClassFilter is not { } c || c == number)
                && (req.EnrollmentFilter is not { } ef || Destinations(nc).Any(d => d.ProcessId == ef.ProcessId && d.Recipient.Equals(ef.Recipient)));
                if (keep)
                {
                    list.Add(new EnrollmentSummary(o.Id, type, state, priority, number));
                }
            }

            return new ServerReply.Complex(ServiceCodec.Encode(new GetEnrollmentSummaryAck(list)));
        }
    }

    private static IEnumerable<Destination> Destinations(SimObject? nc) => nc is null ? [] :
        PropertyDatatypes.Decode(PropertyIdentifier.RecipientList, null, nc.Get(PropertyIdentifier.RecipientList) ?? [], ObjectType.NotificationClass).Value?.Items.OfType<Destination>() ?? [];

    private static BacnetBitString Acked(SimObject o) => new([.. Enumerable.Range(0, 3).Select(i => Bit(o, PropertyIdentifier.AckedTransitions, i))]);

    /// <summary>
    /// Check a write to an event property (limits, enables, Notification Class settings). Returns null to let the
    /// generic write go ahead, or the error.
    /// </summary>
    private static BacnetError? CheckEventWrite(SimObject o, PropertyIdentifier p, BacnetValue v)
    {
        BacnetError Bad(ErrorCode code) => new(ErrorClass.Property, code);
        switch (p)
        {
            case PropertyIdentifier.HighLimit or PropertyIdentifier.LowLimit or PropertyIdentifier.Deadband:
                return v is not BacnetValue.RealValue r ? Bad(ErrorCode.InvalidDataType)
                    : float.IsNaN(r.Value) || (p == PropertyIdentifier.Deadband && r.Value < 0) ? Bad(ErrorCode.ValueOutOfRange) : null;
            case PropertyIdentifier.TimeDelay or PropertyIdentifier.NotificationClass:
                return v is BacnetValue.UnsignedValue ? null : Bad(ErrorCode.InvalidDataType);
            case PropertyIdentifier.LimitEnable:
                return v is BacnetValue.BitStringValue { Value.Count: 2 } ? null : Bad(ErrorCode.InvalidDataType);
            case PropertyIdentifier.EventEnable or PropertyIdentifier.AckRequired:
                return v is BacnetValue.BitStringValue { Value.Count: 3 } ? null : Bad(ErrorCode.InvalidDataType);
            case PropertyIdentifier.NotifyType:
                return v is not BacnetValue.EnumeratedValue nt ? Bad(ErrorCode.InvalidDataType) : nt.Value > 1 ? Bad(ErrorCode.ValueOutOfRange) : null;
            case PropertyIdentifier.AlarmValue:
                return v is not BacnetValue.EnumeratedValue av ? Bad(ErrorCode.InvalidDataType) : av.Value > 1 ? Bad(ErrorCode.ValueOutOfRange) : null;
            case PropertyIdentifier.EventDetectionEnable:
                return v is BacnetValue.BooleanValue ? null : Bad(ErrorCode.InvalidDataType);
            case PropertyIdentifier.Reliability when Reports(o):
                return v is BacnetValue.EnumeratedValue ? null : Bad(ErrorCode.InvalidDataType);
            default:
                return null;
        }
    }

    /// <summary>Notification Class Priority: three Unsigned, the whole array or one element.</summary>
    private BacnetError? WritePriority(SimObject o, uint? index, IReadOnlyList<BacnetValue> value)
    {
        var current = o.Get(PropertyIdentifier.Priority)?.ToList() ?? [];
        if (index is 0)
        {
            return Behaviour.WriteDenied;
        }

        if (value.Any(v => v is not BacnetValue.UnsignedValue))
        {
            return new BacnetError(ErrorClass.Property, ErrorCode.InvalidDataType);
        }

        if (value.Any(v => v is BacnetValue.UnsignedValue { Value: > 255 }))
        {
            return new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange);
        }

        if (index is { } i)
        {
            if (i > current.Count)
            {
                return Behaviour.InvalidArrayIndex;
            }

            if (value.Count != 1)
            {
                return new BacnetError(ErrorClass.Property, ErrorCode.InvalidDataType);
            }

            current[(int)i - 1] = value[0];
        }
        else if (value.Count != 3)
        {
            return new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange);
        }
        else
        {
            current = [.. value];
        }

        o.Set(PropertyIdentifier.Priority, current);
        return null;
    }
}
