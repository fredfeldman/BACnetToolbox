using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Event Enrollment objects: algorithmic reporting [135 §12.12, §13.2] against the simulator.</summary>
public sealed class EventEnrollmentTests
{
    private static readonly ObjectIdentifier Ee1 = new(ObjectType.EventEnrollment, 1);
    private static readonly ObjectIdentifier Ee2 = new(ObjectType.EventEnrollment, 2);
    private static readonly ObjectIdentifier Msv1 = new(ObjectType.MultiStateValue, 1);
    private static readonly ObjectIdentifier Ao1 = new(ObjectType.AnalogOutput, 1);
    private static readonly ObjectIdentifier Nc1 = new(ObjectType.NotificationClass, 1);

    private static async Task<T> Until<T>(Func<T?> get, string what, int ms = 4000)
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

    private static async Task<(EventState State, uint Reliability)> StateAsync(SimulatorTests.Rig rig, ObjectIdentifier o) =>
        ((EventState)((BacnetValue.EnumeratedValue)(await rig.ReadAsync(o, PropertyIdentifier.EventState))[0]).Value,
            ((BacnetValue.EnumeratedValue)(await rig.ReadAsync(o, PropertyIdentifier.Reliability))[0]).Value);

    [Fact]
    public async Task Change_of_state_on_a_multi_state_value_faults_and_out_of_range_after_reconfiguring()
    {
        // ee:1 watches msv:1 for state 3; ee:2 watches msv:2, which does not exist.
        await using var rig = await SimulatorTests.Rig.StartAsync("msv:1,ao:1,ee:2,nc:1");
        var alarms = new DeviceAlarms(rig.Client);
        using var listener = new EventListener(rig.Client);
        var received = new ConcurrentQueue<EventReceived>();
        listener.Received += received.Enqueue;
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 5, confirmed: false));

        // The object as read: Event_Type follows Event_Parameters; the reference names msv:1's Present_Value.
        var (parameter, monitored) = await alarms.EnrollmentAsync(rig.Address, Ee1);
        var cos = Assert.IsType<EventParameter.ChangeOfState>(parameter);
        Assert.Equal([EventParameter.StateOf(BacnetValue.Unsigned(3))], cos.AlarmValues);
        Assert.Equal(new DeviceObjectPropertyReference(Msv1, PropertyIdentifier.PresentValue), monitored);
        Assert.Equal([BacnetValue.Enumerated((uint)EventType.ChangeOfState)], await rig.ReadAsync(Ee1, PropertyIdentifier.EventType));
        var all = await rig.Client.ReadPropertyMultipleAsync(rig.Address, [new ReadAccessSpecification(Ee1, [new PropertyReference(PropertyIdentifier.Required)])]);
        Assert.DoesNotContain(all.Results[0].Results, r => r.Error is not null);
        Assert.Contains(all.Results[0].Results, r => r.Property == PropertyIdentifier.EventParameters);

        // ee:2's object is missing: configuration-error and fault, notified as CHANGE_OF_RELIABILITY.
        var fault = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee2 && r.Notification.ToState == EventState.Fault), "ee:2 to fault");
        Assert.Equal(EventType.ChangeOfReliability, fault.Notification.EventType);
        Assert.Equal((EventState.Fault, 10u), await StateAsync(rig, Ee2));
        Assert.Equal((EventState.Normal, 0u), await StateAsync(rig, Ee1));

        // msv:1 to state 3: ee:1 goes offnormal with a CHANGE_OF_STATE notification carrying unsigned-value 3.
        await rig.WriteAsync(Msv1, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(3), 8);
        var off = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.ToState == EventState.Offnormal), "ee:1 offnormal");
        var n = off.Notification;
        Assert.Equal((EventType.ChangeOfState, NotifyType.Alarm, (byte)100, true), (n.EventType, n.NotifyType, n.Priority, n.AckRequired!.Value));
        var values = Assert.IsType<NotificationParameters.ChangeOfState>(NotificationParameters.Decode(n.EventValues!).Value);
        Assert.Equal(EventParameter.StateOf(BacnetValue.Unsigned(3)), values.NewState);
        Assert.Contains(await alarms.EventsAsync(rig.Address), e => e.ObjectId == Ee1 && e.EventState == EventState.Offnormal);
        Assert.Contains(await alarms.EnrollmentsAsync(rig.Address, new GetEnrollmentSummaryRequest(AcknowledgmentFilter.All)), e => e.ObjectId == Ee1 && e.EventType == EventType.ChangeOfState);

        // Acknowledge it like any alarm; back to state 1 returns it to normal.
        await alarms.AcknowledgeAsync(rig.Address, Ee1, EventState.Offnormal, n.TimeStamp, "test");
        await rig.WriteAsync(Msv1, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(1), 8);
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.ToState == EventState.Normal), "ee:1 normal");

        // Point ee:2 at ao:1 with OUT_OF_RANGE 0…50: out of fault to normal, then high-limit at 60.
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee2, new DeviceObjectPropertyReference(Ao1, PropertyIdentifier.PresentValue), new EventParameter.OutOfRange(0, 0, 50, 1));
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee2 && r.Notification.FromState == EventState.Fault), "ee:2 out of fault");
        Assert.Equal((EventState.Normal, 0u), await StateAsync(rig, Ee2));
        Assert.Equal([BacnetValue.Enumerated((uint)EventType.OutOfRange)], await rig.ReadAsync(Ee2, PropertyIdentifier.EventType));
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(60), 8);
        var high = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee2 && r.Notification.ToState == EventState.HighLimit), "ee:2 high-limit");
        var oor = Assert.IsType<NotificationParameters.OutOfRange>(NotificationParameters.Decode(high.Notification.EventValues!).Value);
        Assert.Equal((60f, 50f, 1f), (oor.ExceedingValue, oor.ExceededLimit, oor.Deadband));

        // The monitored object turning unreliable faults the enrollment (monitored-object-fault).
        rig.Sim.SetProperty(Ao1, PropertyIdentifier.Reliability, [BacnetValue.Enumerated(7)]);
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee2 && r.Notification.ToState == EventState.Fault && r.Notification.FromState == EventState.HighLimit), "ee:2 monitored fault");
        Assert.Equal((EventState.Fault, 14u), await StateAsync(rig, Ee2));

        // A Reliability forced on the enrollment itself (the Simulator tab) is kept, not recomputed.
        rig.Sim.SetProperty(Ao1, PropertyIdentifier.Reliability, [BacnetValue.Enumerated(0)]);
        await Until(async () => (await StateAsync(rig, Ee2)).Reliability == 0 ? "" : null, "ee:2 healthy again", 4000);
        rig.Sim.SetProperty(Ee2, PropertyIdentifier.Reliability, [BacnetValue.Enumerated(7)]);
        await Task.Delay(1500);
        Assert.Equal((EventState.Fault, 7u), await StateAsync(rig, Ee2));
    }

    [Fact]
    public async Task Bad_parameters_are_refused_and_time_delay_holds_the_transition()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("msv:1,ee:1,nc:1");
        var alarms = new DeviceAlarms(rig.Client);
        async Task<ErrorCode> Refused(EventParameter p) =>
            Assert.IsType<BacnetError>((await Assert.ThrowsAsync<BacnetServiceException>(() => alarms.ConfigureEnrollmentAsync(rig.Address, Ee1, null, p))).BasicError).Code;

        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.OutOfRange(0, 50, 10, 1)));
        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.ChangeOfState(0, [])));
        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.Other(9, [])));
        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.ChangeOfValue(0, null, 0)));
        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.ChangeOfValue(0, BacnetBitString.Parse("0000"), null)));
        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.ChangeOfBitstring(0, BacnetBitString.Parse("0100"), [])));
        Assert.Equal(ErrorCode.ValueOutOfRange, await Refused(new EventParameter.FloatingLimit(0, new DeviceObjectPropertyReference(Msv1, PropertyIdentifier.PresentValue), -1, 2, 0)));
        var write = await Assert.ThrowsAsync<BacnetServiceException>(() => rig.WriteAsync(Ee1, PropertyIdentifier.EventType, BacnetValue.Enumerated(5)));
        Assert.Equal(ErrorCode.WriteAccessDenied, write.BasicError!.Code);

        // States 2 and 3, held 2 s: state 2 for under 2 s does nothing; for longer it goes offnormal.
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee1, null, new EventParameter.ChangeOfState(2, [EventParameter.StateOf(BacnetValue.Unsigned(2)), EventParameter.StateOf(BacnetValue.Unsigned(3))]));
        Assert.Equal("change-of-state: alarm values unsigned-value 2, unsigned-value 3, time delay 2 s", (await alarms.EnrollmentAsync(rig.Address, Ee1)).Parameter!.ToString());
        await rig.WriteAsync(Msv1, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(2), 8);
        await Task.Delay(1200);
        await rig.WriteAsync(Msv1, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(1), 8);
        await Task.Delay(1500);
        Assert.Equal((EventState.Normal, 0u), await StateAsync(rig, Ee1));
        await rig.WriteAsync(Msv1, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(3), 8);
        await Task.Delay(1000);
        Assert.Equal((EventState.Normal, 0u), await StateAsync(rig, Ee1));
        await Until(async () => (await StateAsync(rig, Ee1)).State == EventState.Offnormal ? "" : null, "offnormal after the delay", 4000);
    }

    [Fact]
    public async Task Floating_limit_follows_its_setpoint()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("ao:1,av:1,ee:1,nc:1");
        var alarms = new DeviceAlarms(rig.Client);
        using var listener = new EventListener(rig.Client);
        var received = new ConcurrentQueue<EventReceived>();
        listener.Received += received.Enqueue;
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 5, confirmed: false));
        var av1 = new ObjectIdentifier(ObjectType.AnalogValue, 1);
        await rig.WriteAsync(av1, PropertyIdentifier.PresentValue, BacnetValue.Real(20), 8);
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(21), 8);

        // 2 below and 3 above av:1, deadband 0.5.
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee1, new DeviceObjectPropertyReference(Ao1, PropertyIdentifier.PresentValue),
            new EventParameter.FloatingLimit(0, new DeviceObjectPropertyReference(av1, PropertyIdentifier.PresentValue), 2, 3, 0.5f));
        Assert.Equal([BacnetValue.Enumerated((uint)EventType.FloatingLimit)], await rig.ReadAsync(Ee1, PropertyIdentifier.EventType));
        await Until(async () => (await StateAsync(rig, Ee1)) == (EventState.Normal, 0u) ? "" : null, "ee:1 normal", 4000);

        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(24), 8);
        var high = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.ToState == EventState.HighLimit), "high-limit");
        Assert.Equal(EventType.FloatingLimit, high.Notification.EventType);
        var fl = Assert.IsType<NotificationParameters.FloatingLimit>(NotificationParameters.Decode(high.Notification.EventValues!).Value);
        Assert.Equal((24f, 20f, 3f), (fl.ReferenceValue, fl.SetpointValue, fl.ErrorLimit));

        // The setpoint moving up to 22 brings 24 back inside (below 25 - 0.5).
        await rig.WriteAsync(av1, PropertyIdentifier.PresentValue, BacnetValue.Real(22), 8);
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.FromState == EventState.HighLimit), "back to normal");
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(19), 8);
        var low = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.ToState == EventState.LowLimit), "low-limit");
        Assert.Equal(2f, Assert.IsType<NotificationParameters.FloatingLimit>(NotificationParameters.Decode(low.Notification.EventValues!).Value).ErrorLimit);

        // A setpoint that does not exist is a configuration error.
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee1, null,
            new EventParameter.FloatingLimit(0, new DeviceObjectPropertyReference(new ObjectIdentifier(ObjectType.AnalogValue, 9), PropertyIdentifier.PresentValue), 2, 3, 0.5f));
        await Until(async () => (await StateAsync(rig, Ee1)) == (EventState.Fault, 10u) ? "" : null, "configuration-error", 4000);
    }

    [Fact]
    public async Task Change_of_value_reports_each_step_of_the_increment_and_masked_bits()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("ao:1,ee:2,nc:1");
        var alarms = new DeviceAlarms(rig.Client);
        using var listener = new EventListener(rig.Client);
        var received = new ConcurrentQueue<EventReceived>();
        listener.Received += received.Enqueue;
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 5, confirmed: false));
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(0), 8);
        List<EventReceived> Of(ObjectIdentifier ee) => [.. received.Where(r => r.Notification.EventObject == ee && r.Notification.EventType == EventType.ChangeOfValue)];

        // ee:1: Present_Value by 5; ee:2: the out-of-service bit of Status_Flags.
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee1, new DeviceObjectPropertyReference(Ao1, PropertyIdentifier.PresentValue), new EventParameter.ChangeOfValue(0, null, 5));
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee2, new DeviceObjectPropertyReference(Ao1, PropertyIdentifier.StatusFlags), new EventParameter.ChangeOfValue(0, BacnetBitString.Parse("0001"), null));
        await Until(async () => (await StateAsync(rig, Ee2)) == (EventState.Normal, 0u) ? "" : null, "ee:2 normal", 4000);
        await Task.Delay(1200);

        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(3), 8);
        await Task.Delay(1500);
        Assert.Empty(Of(Ee1));
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(6), 8);
        var first = await Until(() => Of(Ee1).FirstOrDefault(), "a change of 6");
        Assert.Equal((EventState.Normal, EventState.Normal), (first.Notification.FromState, first.Notification.ToState));
        Assert.Equal(6f, Assert.IsType<NotificationParameters.ChangeOfValue>(NotificationParameters.Decode(first.Notification.EventValues!).Value).ChangedValue);

        // 8 is only 2 from the 6 reported; 11.5 is 5.5.
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(8), 8);
        await Task.Delay(1500);
        Assert.Single(Of(Ee1));
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(11.5f), 8);
        await Until(() => Of(Ee1) is { Count: 2 } two ? two : null, "a change of 11.5");
        Assert.Empty(Of(Ee2));

        // Out of service sets the masked bit.
        await rig.WriteAsync(Ao1, PropertyIdentifier.OutOfService, BacnetValue.Of(true));
        var bits = await Until(() => Of(Ee2).FirstOrDefault(), "out-of-service bit");
        Assert.True(Assert.IsType<NotificationParameters.ChangeOfValue>(NotificationParameters.Decode(bits.Notification.EventValues!).Value).ChangedBits![3]);
    }

    [Fact]
    public async Task Change_of_bitstring_and_a_move_between_alarm_values()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("ao:1,msv:2,ee:2,nc:1");
        var alarms = new DeviceAlarms(rig.Client);
        using var listener = new EventListener(rig.Client);
        var received = new ConcurrentQueue<EventReceived>();
        listener.Received += received.Enqueue;
        await alarms.EnrolAsync(rig.Address, Nc1, DeviceAlarms.Everything(alarms.Me, 5, confirmed: false));

        // ee:1: offnormal while ao:1 is out of service (bit 3 of Status_Flags).
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee1, new DeviceObjectPropertyReference(Ao1, PropertyIdentifier.StatusFlags),
            new EventParameter.ChangeOfBitstring(0, BacnetBitString.Parse("0001"), [BacnetBitString.Parse("0001")]));
        Assert.Equal([BacnetValue.Enumerated((uint)EventType.ChangeOfBitstring)], await rig.ReadAsync(Ee1, PropertyIdentifier.EventType));
        await rig.WriteAsync(Ao1, PropertyIdentifier.OutOfService, BacnetValue.Of(true));
        var off = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.ToState == EventState.Offnormal), "ee:1 offnormal");
        Assert.Equal(EventType.ChangeOfBitstring, off.Notification.EventType);
        Assert.Equal("0001", Assert.IsType<NotificationParameters.ChangeOfBitstring>(NotificationParameters.Decode(off.Notification.EventValues!).Value).ReferencedBitstring.ToString());
        await rig.WriteAsync(Ao1, PropertyIdentifier.OutOfService, BacnetValue.Of(false));
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee1 && r.Notification.ToState == EventState.Normal), "ee:1 normal");

        // ee:2 on msv:2 with alarm values 2 and 3: 2 goes offnormal, then 3 is an OFFNORMAL to OFFNORMAL transition.
        var msv2 = new ObjectIdentifier(ObjectType.MultiStateValue, 2);
        await alarms.ConfigureEnrollmentAsync(rig.Address, Ee2, null, new EventParameter.ChangeOfState(0, [EventParameter.StateOf(BacnetValue.Unsigned(2)), EventParameter.StateOf(BacnetValue.Unsigned(3))]));
        await rig.WriteAsync(msv2, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(2), 8);
        await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee2 && r.Notification.ToState == EventState.Offnormal), "ee:2 offnormal");
        await rig.WriteAsync(msv2, PropertyIdentifier.PresentValue, BacnetValue.Unsigned(3), 8);
        var again = await Until(() => received.FirstOrDefault(r => r.Notification.EventObject == Ee2 && r.Notification.FromState == EventState.Offnormal && r.Notification.ToState == EventState.Offnormal), "offnormal to offnormal");
        Assert.Equal(EventParameter.StateOf(BacnetValue.Unsigned(3)), Assert.IsType<NotificationParameters.ChangeOfState>(NotificationParameters.Decode(again.Notification.EventValues!).Value).NewState);
        await Task.Delay(1500);
        Assert.Equal(2, received.Count(r => r.Notification.EventObject == Ee2 && r.Notification.ToState == EventState.Offnormal));
    }

    private static async Task<string> Until(Func<Task<string?>> get, string what, int ms)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (DateTime.UtcNow < end)
        {
            if (await get() is { } v)
            {
                return v;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Waited {ms} ms for {what}.");
    }
}
