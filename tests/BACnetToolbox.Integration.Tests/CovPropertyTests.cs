using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>SubscribeCOVProperty [135 §13.15]: the simulator's side and the client's CovMonitor.</summary>
public sealed class CovPropertyTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Tl1 = new(ObjectType.TrendLog, 1);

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

    private static async Task<BacnetError> ErrorOf(Func<Task> call) =>
        Assert.IsType<BacnetError>((await Assert.ThrowsAsync<BacnetServiceException>(call)).BasicError);

    [Fact]
    public async Task A_property_is_watched_with_its_status_flags()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        await using var monitor = new CovMonitor(rig.Client);
        var updates = new ConcurrentQueue<CovUpdate>();
        monitor.Updated += updates.Enqueue;
        var dev = new ObjectIdentifier(ObjectType.Device, 4001);

        // A character string: the first notification at once, then one per change.
        var description = await monitor.SubscribePropertyAsync(rig.Address, dev, Av1, new PropertyReference(PropertyIdentifier.Description), lifetimeSeconds: 60);
        var first = await Until(() => updates.FirstOrDefault(u => u.Watch == description), "the first notification");
        Assert.Equal([PropertyIdentifier.Description, PropertyIdentifier.StatusFlags], first.Values.Select(v => v.Property));
        Assert.Equal("analog-value,1 description", description.Describe());
        await rig.WriteAsync(Av1, PropertyIdentifier.Description, BacnetValue.String("supply air"));
        var changed = await Until(() => updates.FirstOrDefault(u => u.Watch == description && u.Values[0].Value is [BacnetValue.CharacterStringValue { Value.Value: "supply air" }]), "the description change");
        Assert.NotNull(changed);

        // Present_Value moving does not concern it; Status_Flags changing (out of service) does.
        var before = updates.Count(u => u.Watch == description);
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(40), 16);
        await Task.Delay(250);
        Assert.Equal(before, updates.Count(u => u.Watch == description));
        await rig.WriteAsync(Av1, PropertyIdentifier.OutOfService, BacnetValue.Of(true));
        await Until(() => updates.Count(u => u.Watch == description) > before ? "yes" : null, "a notification for Status_Flags");

        // Present_Value with the subscriber's own increment (5, not the object's 0.1).
        var pv = await monitor.SubscribePropertyAsync(rig.Address, dev, Av1, new PropertyReference(PropertyIdentifier.PresentValue), increment: 5, lifetimeSeconds: 60);
        await Until(() => updates.FirstOrDefault(u => u.Watch == pv), "the first Present_Value notification");
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(42));
        await Task.Delay(250);
        Assert.Equal(1, updates.Count(u => u.Watch == pv));
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(46));
        await Until(() => updates.Count(u => u.Watch == pv) >= 2 ? "yes" : null, "a move past the increment");
        Assert.Equal([BacnetValue.Real(46)], updates.Last(u => u.Watch == pv).Values[0].Value);

        // One element of an array: Priority_Array[8] of a commandable object.
        var slot = await monitor.SubscribePropertyAsync(rig.Address, dev, new ObjectIdentifier(ObjectType.AnalogOutput, 1), new PropertyReference(PropertyIdentifier.PriorityArray, 8), lifetimeSeconds: 60);
        await Until(() => updates.FirstOrDefault(u => u.Watch == slot), "the first Priority_Array[8] notification");
        await rig.WriteAsync(new ObjectIdentifier(ObjectType.AnalogOutput, 1), PropertyIdentifier.PresentValue, BacnetValue.Real(55), 8);
        var commanded = await Until(() => updates.LastOrDefault(u => u.Watch == slot && u.Values[0].Value is [BacnetValue.RealValue]), "the commanded slot");
        Assert.Equal((PropertyIdentifier.PriorityArray, (uint?)8), (commanded.Values[0].Property, commanded.Values[0].ArrayIndex));
        Assert.Equal("analog-output,1 priority-array[8]", slot.Describe());

        // Three subscriptions on the device; cancelling removes just the one.
        Assert.Equal(3, rig.Sim.CovSubscriptionCount);
        await monitor.UnsubscribeAsync(description);
        Assert.Equal(2, rig.Sim.CovSubscriptionCount);
    }

    [Fact]
    public async Task Subscribe_cov_and_subscribe_cov_property_are_separate_subscriptions()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        Task Send<T>(ConfirmedService service, T body)
            where T : IBacnetService<T> => rig.Client.SendConfirmedAsync(rig.Address, service, ServiceCodec.Encode(body));

        await Send(ConfirmedService.SubscribeCov, new SubscribeCovRequest(9, Av1, false, 60));
        await Send(ConfirmedService.SubscribeCovProperty, new SubscribeCovPropertyRequest(9, Av1, false, 60, new PropertyReference(PropertyIdentifier.PresentValue), null));
        await Send(ConfirmedService.SubscribeCovProperty, new SubscribeCovPropertyRequest(9, Av1, false, 60, new PropertyReference(PropertyIdentifier.Description), null));
        Assert.Equal(3, rig.Sim.CovSubscriptionCount);

        // Renewing the same one does not add another; cancelling one property leaves the others.
        await Send(ConfirmedService.SubscribeCovProperty, new SubscribeCovPropertyRequest(9, Av1, true, 120, new PropertyReference(PropertyIdentifier.Description), 1));
        Assert.Equal(3, rig.Sim.CovSubscriptionCount);
        await Send(ConfirmedService.SubscribeCovProperty, new SubscribeCovPropertyRequest(9, Av1, null, null, new PropertyReference(PropertyIdentifier.Description), null));
        Assert.Equal(2, rig.Sim.CovSubscriptionCount);
        await Send(ConfirmedService.SubscribeCov, new SubscribeCovRequest(9, Av1, null, null));
        Assert.Equal(1, rig.Sim.CovSubscriptionCount);

        // Any readable property of any object, a trend log's Record_Count too; the claim is in Protocol_Services_Supported.
        await Send(ConfirmedService.SubscribeCovProperty, new SubscribeCovPropertyRequest(9, Tl1, false, 60, new PropertyReference(PropertyIdentifier.RecordCount), null));
        var services = (BacnetValue.BitStringValue)(await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4001), PropertyIdentifier.ProtocolServicesSupported))[0];
        Assert.True(services.Value[38]);
    }

    [Fact]
    public async Task Bad_subscribe_cov_property_requests_get_the_right_errors()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync();
        await using var monitor = new CovMonitor(rig.Client);
        var dev = new ObjectIdentifier(ObjectType.Device, 4001);
        Task Watch(ObjectIdentifier o, PropertyIdentifier p, uint? index = null, float? increment = null) =>
            monitor.SubscribePropertyAsync(rig.Address, dev, o, new PropertyReference(p, index), increment, 60);

        Assert.Equal((ErrorClass.Object, ErrorCode.UnknownObject), (await ErrorOf(() => Watch(new ObjectIdentifier(ObjectType.AnalogValue, 99), PropertyIdentifier.PresentValue))) is var a ? (a.Class, a.Code) : default);
        Assert.Equal(ErrorCode.UnknownProperty, (await ErrorOf(() => Watch(Av1, (PropertyIdentifier)9999))).Code);
        Assert.Equal(ErrorCode.PropertyIsNotAnArray, (await ErrorOf(() => Watch(Av1, PropertyIdentifier.Description, 1))).Code);
        Assert.Equal(ErrorCode.InvalidArrayIndex, (await ErrorOf(() => Watch(new ObjectIdentifier(ObjectType.AnalogOutput, 1), PropertyIdentifier.PriorityArray, 17))).Code);
        Assert.Equal((ErrorClass.Services, ErrorCode.NotCovProperty), (await ErrorOf(() => Watch(Av1, PropertyIdentifier.All))) is var b ? (b.Class, b.Code) : default);
        Assert.Equal(ErrorCode.ValueOutOfRange, (await ErrorOf(() => Watch(Av1, PropertyIdentifier.PresentValue, increment: -1))).Code);
        Assert.Equal(0, rig.Sim.CovSubscriptionCount);
        Assert.Empty(monitor.Watches);
    }
}
