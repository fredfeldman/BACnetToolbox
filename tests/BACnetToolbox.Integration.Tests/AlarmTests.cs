using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Intrinsic reporting, event notifications and the alarm services [135 §13] against the simulator.</summary>
public sealed class AlarmTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Bv1 = new(ObjectType.BinaryValue, 1);
    private static readonly ObjectIdentifier Nc1 = new(ObjectType.NotificationClass, 1);
    private static readonly ObjectIdentifier Msv1 = new(ObjectType.MultiStateValue, 1);

    private static Task<SimulatorTests.Rig> StartAsync() => SimulatorTests.Rig.StartAsync("av:1,bv:1,msv:1,nc:1");

    private static async Task<T> Until<T>(Func<T?> get, string what, int ms = 3000)
        where T : class
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < end)
        {
            if (get() is { } v)
            {
                return v;
            }

            await Task.Delay(25);
        }

        throw new TimeoutException($"Waited {ms} ms for {what}.");
    }

    private static async Task<EventState> StateAsync(SimulatorTests.Rig rig, ObjectIdentifier o) =>
        (EventState)((BacnetValue.EnumeratedValue)(await rig.ReadAsync(o, PropertyIdentifier.EventState))[0]).Value;

    private static async Task<BacnetError> ErrorOf(Func<Task> call) =>
        Assert.IsType<BacnetError>((await Assert.ThrowsAsync<BacnetServiceException>(call)).BasicError);

    /// <summary>A bit string as "1"/"0" characters, first bit first.</summary>
    private static string Bits(IReadOnlyList<BacnetValue> v) => ((BacnetValue.BitStringValue)v[0]).Value is var b ? string.Concat(Enumerable.Range(0, b.Count).Select(i => b[i] ? '1' : '0')) : "";

    [Fact]
    public async Task Enrollment_summary_lists_every_reporting_object_and_filters()
    {
        await using var rig = await StartAsync();
        var alarms = new DeviceAlarms(rig.Client);
        Task<IReadOnlyList<EnrollmentSummary>> Get(GetEnrollmentSummaryRequest r) => alarms.EnrollmentsAsync(rig.Address, r);
        static ObjectIdentifier[] Ids(IEnumerable<EnrollmentSummary> l) => [.. l.Select(e => e.ObjectId)];

        // In any state, unlike GetEventInformation: both reporting objects (not MSV-1, which has no intrinsic reporting here) are normal, with the normal priority (200).
        var all = await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All));
        Assert.Equal([Av1, Bv1], Ids(all));
        Assert.All(all, e => Assert.Equal((EventState.Normal, (byte)200, (uint?)1), (e.EventState, e.Priority, e.NotificationClass)));
        Assert.Equal(EventType.OutOfRange, all[0].EventType);
        Assert.Equal(EventType.ChangeOfState, all[1].EventType);
        Assert.Empty(await alarms.EventsAsync(rig.Address));

        // AV-1 into high-limit: offnormal/active, priority 100, an unacknowledged transition.
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(35), 8);
        await Until(async () => await StateAsync(rig, Av1) == EventState.HighLimit ? "" : null, "high-limit");
        Assert.Equal([Av1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, EventStateFilter: EventStateFilter.Offnormal))));
        Assert.Equal([Av1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, EventStateFilter: EventStateFilter.Active))));
        Assert.Equal([Bv1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, EventStateFilter: EventStateFilter.Normal))));
        Assert.Empty(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, EventStateFilter: EventStateFilter.Fault)));
        Assert.Equal([Av1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.NotAcked))));
        Assert.Equal([Bv1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.Acked))));
        var hot = Assert.Single(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, PriorityFilter: (0, 150))));
        Assert.Equal((Av1, EventState.HighLimit, (byte)100), (hot.ObjectId, hot.EventState, hot.Priority));
        Assert.Equal([Bv1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, EventTypeFilter: EventType.ChangeOfState))));
        Assert.Empty(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, NotificationClassFilter: 2)));

        // The enrollment filter: objects whose notification class sends to that recipient and process.
        var me = new RecipientProcess(alarms.Me, 77);
        Assert.Empty(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, me)));
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 77, confirmed: false));
        Assert.Equal([Av1, Bv1], Ids(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, me))));
        Assert.Empty(await Get(new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All, me with { ProcessId = 78 })));

        var services = (BacnetValue.BitStringValue)(await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4001), PropertyIdentifier.ProtocolServicesSupported))[0];
        Assert.True(services.Value[(int)ConfirmedService.GetEnrollmentSummary]);
    }

    [Fact]
    public async Task Out_of_range_alarm_notification_acknowledgement_and_return_to_normal()
    {
        await using var rig = await StartAsync();
        var alarms = new DeviceAlarms(rig.Client);
        using var listener = new EventListener(rig.Client);
        var received = new ConcurrentQueue<EventReceived>();
        listener.Received += received.Enqueue;
        var me = DeviceAlarms.Everything(alarms.Me, 77, confirmed: false);
        await alarms.EnrolAsync(rig.Address, Nc1, me);
        Assert.Equal(77u, Assert.Single(await alarms.RecipientsAsync(rig.Address, Nc1)).ProcessId);
        Assert.Empty(await alarms.EventsAsync(rig.Address));

        // Above High_Limit 30: high-limit, in alarm, an alarm notification at priority 100 that needs acknowledging.
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(35), 8);
        var alarm = await Until(() => received.FirstOrDefault(r => r.Notification.ToState == EventState.HighLimit), "the high-limit notification");
        var n = alarm.Notification;
        Assert.Equal((Av1, EventState.Normal, EventType.OutOfRange, NotifyType.Alarm, (byte)100, true, 77u, 1u), (n.EventObject, n.FromState!.Value, n.EventType, n.NotifyType, n.Priority, n.AckRequired!.Value, n.ProcessId, n.NotificationClass));
        Assert.Equal(new ObjectIdentifier(ObjectType.Device, 4001), n.InitiatingDevice);
        var oor = Assert.IsType<NotificationParameters.OutOfRange>(NotificationParameters.Decode(n.EventValues!).Value);
        Assert.Equal((35f, 30f, 0.5f), (oor.ExceedingValue, oor.ExceededLimit, oor.Deadband));
        Assert.True(oor.StatusFlags[0]);
        Assert.Equal(EventState.HighLimit, await StateAsync(rig, Av1));
        Assert.Equal("1000", Bits(await rig.ReadAsync(Av1, PropertyIdentifier.StatusFlags)));
        Assert.Equal("011", Bits(await rig.ReadAsync(Av1, PropertyIdentifier.AckedTransitions)));
        Assert.Equal([n.TimeStamp], PropertyDatatypes.Decode(PropertyIdentifier.EventTimeStamps, 1, await rig.ReadAsync(Av1, PropertyIdentifier.EventTimeStamps, 1), ObjectType.AnalogValue).Value!.Items);

        var events = await alarms.EventsAsync(rig.Address);
        var e = Assert.Single(events);
        Assert.Equal((Av1, EventState.HighLimit, n.TimeStamp), (e.ObjectId, e.EventState, e.EventTimeStamps[0]));
        Assert.Equal([100u, 100u, 200u], e.EventPriorities);
        Assert.Equal(Av1, Assert.Single(await alarms.AlarmSummaryAsync(rig.Address)).ObjectId);

        // A wrong time stamp is refused; the right one acknowledges and sends an acknowledgement notification.
        Assert.Equal(ErrorCode.InvalidTimeStamp, (await ErrorOf(() => alarms.AcknowledgeAsync(rig.Address, Av1, EventState.HighLimit, SimObjectFactory.Unspecified, "test"))).Code);
        Assert.Equal(ErrorCode.InvalidEventState, (await ErrorOf(() => alarms.AcknowledgeAsync(rig.Address, Av1, EventState.Fault, n.TimeStamp, "test"))).Code);
        Assert.Equal(ErrorCode.NoAlarmConfigured, (await ErrorOf(() => alarms.AcknowledgeAsync(rig.Address, Msv1, EventState.Offnormal, n.TimeStamp, "test"))).Code);
        await alarms.AcknowledgeAsync(rig.Address, Av1, EventState.HighLimit, n.TimeStamp, "bench tech");
        var ack = await Until(() => received.FirstOrDefault(r => r.Notification.NotifyType == NotifyType.AckNotification), "the acknowledgement notification");
        Assert.Contains("bench tech", ack.Notification.MessageText!.Value, StringComparison.Ordinal);
        Assert.Equal("111", Bits(await rig.ReadAsync(Av1, PropertyIdentifier.AckedTransitions)));

        // Inside the deadband it stays high; below High_Limit − Deadband it returns to normal (no acknowledgement needed).
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(29.8f), 8);
        await Task.Delay(300);
        Assert.Equal(EventState.HighLimit, await StateAsync(rig, Av1));
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(29), 8);
        var normal = await Until(() => received.FirstOrDefault(r => r.Notification.ToState == EventState.Normal && r.Notification.NotifyType != NotifyType.AckNotification), "the to-normal notification");
        Assert.Equal(((byte)200, false, EventState.HighLimit), (normal.Notification.Priority, normal.Notification.AckRequired!.Value, normal.Notification.FromState!.Value));
        Assert.Empty(await alarms.EventsAsync(rig.Address));
        Assert.Empty(await alarms.AlarmSummaryAsync(rig.Address));

        // Time_Delay: the condition has to hold that long.
        await rig.WriteAsync(Av1, PropertyIdentifier.TimeDelay, BacnetValue.Unsigned(1));
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(5), 8);
        await Task.Delay(400);
        Assert.Equal(EventState.Normal, await StateAsync(rig, Av1));
        await Until(() => received.FirstOrDefault(r => r.Notification.ToState == EventState.LowLimit), "the low-limit notification after the delay");

        // Leaving: the entry is removed again.
        Assert.Equal(1, await alarms.UnenrolAsync(rig.Address, Nc1, me));
        Assert.Empty(await alarms.RecipientsAsync(rig.Address, Nc1));

        // A listener killed before it could leave: its entries (another process, another port) are found and removed;
        // an entry for some other recipient stays.
        var mac = alarms.Me.Mac!;
        var otherPort = mac.ToArray();
        otherPort[5] ^= 1;
        var other = DeviceAlarms.Everything(BacnetRecipient.OfAddress(0, [10, 9, 8, 7, 0xBA, 0xC0]), 3, confirmed: false);
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(BacnetRecipient.OfAddress(0, otherPort), 1234, confirmed: false));
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 99, confirmed: false));
        await alarms.EnrolAsync(rig.Address, Nc1, other);
        var gone = await alarms.RemoveAddressedToAsync(rig.Address, Nc1, mac);
        Assert.Equal([1234u, 99u], gone.Select(d => d.ProcessId));
        Assert.Equal([3u], (await alarms.RecipientsAsync(rig.Address, Nc1)).Select(d => d.ProcessId));
    }

    [Fact]
    public async Task Change_of_state_and_fault_with_confirmed_notifications()
    {
        await using var rig = await StartAsync();
        var alarms = new DeviceAlarms(rig.Client);
        using var listener = new EventListener(rig.Client);
        var received = new ConcurrentQueue<EventReceived>();
        listener.Received += received.Enqueue;
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 5, confirmed: true));

        await rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, BacnetValue.Enumerated(1), 8);
        var offnormal = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Bv1 && r.Notification.ToState == EventState.Offnormal), "the change-of-state notification");
        Assert.True(offnormal.Confirmed);
        Assert.Equal(EventType.ChangeOfState, offnormal.Notification.EventType);
        var cos = Assert.IsType<NotificationParameters.ChangeOfState>(NotificationParameters.Decode(offnormal.Notification.EventValues!).Value);
        Assert.Equal(new BacnetValue.ContextValue(1, [1]), cos.NewState);

        // Reliability goes bad: fault at once (to-fault priority 100); restored: back to normal, then offnormal again.
        await rig.WriteAsync(Bv1, PropertyIdentifier.Reliability, BacnetValue.Enumerated(7));
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Bv1 && r.Notification.ToState == EventState.Fault), "the fault notification");
        Assert.Equal("1100", Bits(await rig.ReadAsync(Bv1, PropertyIdentifier.StatusFlags)));
        await rig.WriteAsync(Bv1, PropertyIdentifier.Reliability, BacnetValue.Enumerated(0));
        await Until(() => received.Count(r => r.Notification.EventObject == Bv1 && r.Notification.ToState == EventState.Offnormal) >= 2 ? "again" : null, "offnormal again after the fault");
        Assert.Contains(received, r => r.Notification.EventObject == Bv1 && r.Notification.FromState == EventState.Fault && r.Notification.ToState == EventState.Normal);
        Assert.True(rig.Sim.EventNotificationsSent >= 4);

        // With to-offnormal disabled in Event_Enable the transition still happens, silently.
        await rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, BacnetValue.Enumerated(0), 8);
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Bv1 && r.Notification.ToState == EventState.Normal && r.Notification.FromState == EventState.Offnormal), "to-normal");
        await rig.WriteAsync(Bv1, PropertyIdentifier.EventEnable, new BacnetValue.BitStringValue(new BacnetBitString([false, true, true])));
        var before = received.Count;
        await rig.WriteAsync(Bv1, PropertyIdentifier.PresentValue, BacnetValue.Enumerated(1), 8);
        await Task.Delay(300);
        Assert.Equal(EventState.Offnormal, await StateAsync(rig, Bv1));
        Assert.Equal(before, received.Count);
    }

    [Fact]
    public async Task Event_property_writes_are_checked()
    {
        await using var rig = await StartAsync();
        BacnetError Bad(Func<Task> call) => ErrorOf(call).GetAwaiter().GetResult();

        Assert.Equal(ErrorCode.ValueOutOfRange, Bad(() => rig.Client.WritePropertyAsync(rig.Address, Nc1, PropertyIdentifier.Priority, [BacnetValue.Unsigned(1), BacnetValue.Unsigned(2)])).Code);
        Assert.Equal(ErrorCode.ValueOutOfRange, Bad(() => rig.Client.WritePropertyAsync(rig.Address, Nc1, PropertyIdentifier.Priority, [BacnetValue.Unsigned(300)], arrayIndex: 1)).Code);
        Assert.Equal(ErrorCode.InvalidArrayIndex, Bad(() => rig.Client.WritePropertyAsync(rig.Address, Nc1, PropertyIdentifier.Priority, [BacnetValue.Unsigned(3)], arrayIndex: 4)).Code);
        await rig.Client.WritePropertyAsync(rig.Address, Nc1, PropertyIdentifier.Priority, [BacnetValue.Unsigned(50)], arrayIndex: 2);
        Assert.Equal([BacnetValue.Unsigned(100), BacnetValue.Unsigned(50), BacnetValue.Unsigned(200)], await rig.ReadAsync(Nc1, PropertyIdentifier.Priority));
        Assert.Equal([BacnetValue.Unsigned(3)], await rig.ReadAsync(Nc1, PropertyIdentifier.Priority, 0));

        Assert.Equal(ErrorCode.InvalidDataType, Bad(() => rig.WriteAsync(Av1, PropertyIdentifier.HighLimit, BacnetValue.String("high"))).Code);
        Assert.Equal(ErrorCode.ValueOutOfRange, Bad(() => rig.WriteAsync(Av1, PropertyIdentifier.Deadband, BacnetValue.Real(-1))).Code);
        Assert.Equal(ErrorCode.InvalidDataType, Bad(() => rig.WriteAsync(Av1, PropertyIdentifier.EventEnable, new BacnetValue.BitStringValue(new BacnetBitString([true])))).Code);
        Assert.Equal(ErrorCode.ValueOutOfRange, Bad(() => rig.WriteAsync(Av1, PropertyIdentifier.NotifyType, BacnetValue.Enumerated(2))).Code);
        Assert.Equal(ErrorCode.InvalidDataType, Bad(() => rig.WriteAsync(Nc1, PropertyIdentifier.RecipientList, BacnetValue.Unsigned(1))).Code);
        Assert.Equal(ErrorCode.WriteAccessDenied, Bad(() => rig.WriteAsync(Av1, PropertyIdentifier.AckedTransitions, new BacnetValue.BitStringValue(new BacnetBitString([true, true, true])))).Code);
        Assert.Equal(ErrorCode.PropertyIsNotAnArray, Bad(() => rig.ReadAsync(Av1, PropertyIdentifier.AckedTransitions, 1)).Code);

        // Lowering High_Limit below the value raises the alarm with nobody enrolled: no notification, but the state and GetEventInformation follow.
        await rig.WriteAsync(Av1, PropertyIdentifier.HighLimit, BacnetValue.Real(15));
        await Until(async () => await StateAsync(rig, Av1) == EventState.HighLimit ? "yes" : null, "high-limit");
        Assert.Equal(0, rig.Sim.EventNotificationsSent);
        Assert.Single(await new DeviceAlarms(rig.Client).EventsAsync(rig.Address));

        // Event_Detection_Enable false stops the algorithm.
        await rig.WriteAsync(Av1, PropertyIdentifier.EventDetectionEnable, BacnetValue.Of(false));
        await rig.WriteAsync(Av1, PropertyIdentifier.HighLimit, BacnetValue.Real(100));
        await Task.Delay(300);
        Assert.Equal(EventState.HighLimit, await StateAsync(rig, Av1));
    }

    [Fact]
    public void Counts_with_a_notification_class_turn_on_intrinsic_reporting()
    {
        var objects = SimProfile.FromCounts("ai:2,av:1,bi:1,bv:1,msv:1,nc:1", new SimDeviceOptions()).Build().Objects;
        Assert.All(objects.Where(o => o.Type is ObjectType.AnalogInput or ObjectType.AnalogValue or ObjectType.BinaryInput or ObjectType.BinaryValue),
            o => Assert.Equal([BacnetValue.Unsigned(1)], o.Get(PropertyIdentifier.NotificationClass)));
        Assert.Equal([BacnetValue.Real(23.5f)], objects.Single(o => o.Id == new ObjectIdentifier(ObjectType.AnalogInput, 2)).Get(PropertyIdentifier.HighLimit));
        Assert.Equal([BacnetValue.Enumerated(1)], objects.Single(o => o.Type == ObjectType.BinaryInput).Get(PropertyIdentifier.AlarmValue));
        Assert.False(objects.Single(o => o.Type == ObjectType.MultiStateValue).Has(PropertyIdentifier.NotificationClass));
        Assert.DoesNotContain(SimProfile.FromCounts("ai:1", new SimDeviceOptions()).Build().Objects, o => o.Has(PropertyIdentifier.EventEnable));
    }

    private static async Task<T> Until<T>(Func<Task<T?>> get, string what, int ms = 3000)
        where T : class
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < end)
        {
            if (await get() is { } v)
            {
                return v;
            }

            await Task.Delay(25);
        }

        throw new TimeoutException($"Waited {ms} ms for {what}.");
    }
}
