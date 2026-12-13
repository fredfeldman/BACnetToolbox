using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>SubscribeCOVPropertyMultiple [135 §13.16] and COV-multiple notifications: the simulator and the CovMonitor.</summary>
public sealed class CovMultipleTests
{
    private static readonly ObjectIdentifier Dev = new(ObjectType.Device, 4001);
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Ao1 = new(ObjectType.AnalogOutput, 1);

    private static async Task Until(Func<bool> condition, string what, int ms = 3000)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (!condition())
        {
            if (DateTime.UtcNow > end)
            {
                throw new TimeoutException($"Waited {ms} ms for {what}.");
            }

            await Task.Delay(25);
        }
    }

    private static CovSubscriptionSpecification Spec(ObjectIdentifier o, params CovReference[] refs) => new(o, refs);

    private static CovReference Ref(PropertyIdentifier p, uint? index = null, float? increment = null, bool timestamped = false) =>
        new(new PropertyReference(p, index), increment, timestamped);

    [Fact]
    public async Task Several_properties_of_several_objects_in_one_subscription()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        await using var monitor = new CovMonitor(rig.Client);
        var updates = new ConcurrentQueue<CovUpdate>();
        monitor.Updated += updates.Enqueue;

        var watches = await monitor.SubscribeMultipleAsync(rig.Address, Dev,
            [Spec(Av1, Ref(PropertyIdentifier.PresentValue, increment: 5, timestamped: true), Ref(PropertyIdentifier.Description, timestamped: true)), Spec(Ao1, Ref(PropertyIdentifier.PriorityArray, 8))],
            lifetimeSeconds: 60, confirmed: true);
        Assert.Equal(3, watches.Count);
        Assert.Single(watches.Select(w => w.ProcessId).Distinct());
        Assert.Equal(3, rig.Sim.CovSubscriptionCount);

        // The first notification: every property in one COV-multiple notification, only the properties asked for
        // (no Status_Flags), confirmed, with a time of change where asked.
        await Until(() => updates.Count >= 3, "the first notification");
        Assert.Equal(1, rig.Sim.CovMultipleNotificationsSent);
        Assert.All(updates, u => Assert.Single(u.Values));
        Assert.All(updates, u => Assert.True(u.Confirmed));
        Assert.Equal(["analog-value,1 present-value", "analog-value,1 description", "analog-output,1 priority-array[8]"], updates.Select(u => u.Watch.Describe()));
        Assert.NotNull(updates.First().TimeOfChange);
        Assert.Null(updates.Last().TimeOfChange);

        // Changes come one by one (no max delay): the description, Present_Value past its increment of 5, the slot.
        updates.Clear();
        await rig.WriteAsync(Av1, PropertyIdentifier.Description, BacnetValue.String("zone 4"));
        await Until(() => !updates.IsEmpty, "the description change");
        Assert.Equal("analog-value,1 description", Assert.Single(updates).Watch.Describe());
        updates.Clear();
        var start = (BacnetValue.RealValue)(await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue))[0];
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(start.Value + 1), 16);
        await rig.WriteAsync(Av1, PropertyIdentifier.OutOfService, BacnetValue.Of(true));
        await Task.Delay(250);
        Assert.Empty(updates);
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(start.Value + 6), 16);
        await Until(() => !updates.IsEmpty, "a move past the increment");
        Assert.Equal([BacnetValue.Real(start.Value + 6)], Assert.Single(updates).Values[0].Value);
        updates.Clear();
        await rig.WriteAsync(Ao1, PropertyIdentifier.PresentValue, BacnetValue.Real(70), 8);
        await Until(() => !updates.IsEmpty, "the commanded slot");
        Assert.Equal([BacnetValue.Real(70)], Assert.Single(updates).Values[0].Value);

        // Cancelling one property leaves the others; cancelling the rest ends it.
        await monitor.UnsubscribeAsync(watches[1]);
        Assert.Equal(2, rig.Sim.CovSubscriptionCount);
        Assert.Equal(2, monitor.Watches.Count);
        await monitor.UnsubscribeAsync(watches[0]);
        await monitor.UnsubscribeAsync(watches[2]);
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
        Assert.Empty(monitor.Watches);
    }

    [Fact]
    public async Task Changes_wait_for_the_max_notification_delay_and_go_together()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        await using var monitor = new CovMonitor(rig.Client);
        var updates = new ConcurrentQueue<(CovUpdate Update, DateTime At)>();
        monitor.Updated += u => updates.Enqueue((u, DateTime.UtcNow));
        await monitor.SubscribeMultipleAsync(rig.Address, Dev, [Spec(Av1, Ref(PropertyIdentifier.Description)), Spec(Ao1, Ref(PropertyIdentifier.Description))], maxNotificationDelay: 1, lifetimeSeconds: 60);
        await Until(() => updates.Count >= 2, "the first notification");
        var before = rig.Sim.CovMultipleNotificationsSent;
        updates.Clear();

        var written = DateTime.UtcNow;
        await rig.WriteAsync(Av1, PropertyIdentifier.Description, BacnetValue.String("one"));
        await Task.Delay(300);
        await rig.WriteAsync(Ao1, PropertyIdentifier.Description, BacnetValue.String("two"));
        await Task.Delay(400);
        Assert.Empty(updates);
        await Until(() => updates.Count >= 2, "both changes together");
        Assert.Equal(before + 1, rig.Sim.CovMultipleNotificationsSent);
        Assert.InRange((updates.First().At - written).TotalSeconds, 0.9, 2.5);
        Assert.Equal(["one", "two"], updates.Select(u => ((BacnetValue.CharacterStringValue)u.Update.Values[0].Value[0]).Value.Value));
    }

    [Fact]
    public async Task Unsubscribe_all_cancels_every_kind_at_the_device()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        await using var monitor = new CovMonitor(rig.Client);
        await monitor.SubscribeAsync(rig.Address, Dev, Av1, 60);
        await monitor.SubscribePropertyAsync(rig.Address, Dev, Ao1, new PropertyReference(PropertyIdentifier.PriorityArray, 8), lifetimeSeconds: 60);
        await monitor.SubscribeMultipleAsync(rig.Address, Dev, [Spec(Av1, Ref(PropertyIdentifier.Description), Ref(PropertyIdentifier.OutOfService)), Spec(Ao1, Ref(PropertyIdentifier.Description))], lifetimeSeconds: 60);
        Assert.Equal(5, rig.Sim.CovSubscriptionCount);
        Assert.Equal(5, monitor.Watches.Count);

        Assert.Equal((3, 0), await monitor.UnsubscribeAllAsync());
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
        Assert.Empty(monitor.Watches);
        Assert.Equal((0, 0), await monitor.UnsubscribeAllAsync());
    }

    [Fact]
    public async Task A_bad_reference_refuses_the_whole_request()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        await using var monitor = new CovMonitor(rig.Client);

        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => monitor.SubscribeMultipleAsync(rig.Address, Dev,
            [Spec(Av1, Ref(PropertyIdentifier.PresentValue)), Spec(Ao1, Ref(PropertyIdentifier.Description), Ref(PropertyIdentifier.PriorityArray, 17))], lifetimeSeconds: 60));
        var failed = Assert.IsType<SubscribeCovPropertyMultipleError>(ex.Error);
        Assert.Equal((Ao1, PropertyIdentifier.PriorityArray, (uint?)17, ErrorCode.InvalidArrayIndex), (failed.FailedObject, failed.FailedProperty.Property, failed.FailedProperty.ArrayIndex, failed.FailedError.Code));
        Assert.Equal(ErrorCode.InvalidArrayIndex, ex.BasicError!.Code);
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
        Assert.Empty(monitor.Watches);

        var unknown = await Assert.ThrowsAsync<BacnetServiceException>(() => monitor.SubscribeMultipleAsync(rig.Address, Dev, [Spec(new ObjectIdentifier(ObjectType.AnalogValue, 99), Ref(PropertyIdentifier.PresentValue))], lifetimeSeconds: 60));
        Assert.Equal(ErrorCode.UnknownObject, unknown.BasicError!.Code);
        var all = await Assert.ThrowsAsync<BacnetServiceException>(() => monitor.SubscribeMultipleAsync(rig.Address, Dev, [Spec(Av1, Ref(PropertyIdentifier.All))], lifetimeSeconds: 60));
        Assert.Equal(ErrorCode.NotCovProperty, all.BasicError!.Code);
        await Assert.ThrowsAsync<ArgumentException>(() => monitor.SubscribeMultipleAsync(rig.Address, Dev, [Spec(Av1)]));

        var services = (BacnetValue.BitStringValue)(await rig.ReadAsync(Dev, PropertyIdentifier.ProtocolServicesSupported))[0];
        Assert.True(services.Value[41]);
    }
}
