using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>One COV subscription the monitor keeps alive.</summary>
public sealed class CovWatch
{
    internal CovWatch(BacnetAddress device, ObjectIdentifier deviceId, ObjectIdentifier obj, uint processId, uint lifetimeSeconds, bool confirmed, PropertyReference? property = null, float? increment = null)
    {
        Property = property;
        Increment = increment;
        Device = device;
        DeviceId = deviceId;
        Object = obj;
        ProcessId = processId;
        LifetimeSeconds = lifetimeSeconds;
        Confirmed = confirmed;
    }

    public BacnetAddress Device { get; }

    public ObjectIdentifier DeviceId { get; }

    public ObjectIdentifier Object { get; }

    public uint ProcessId { get; }

    /// <summary>Subscription lifetime in seconds; 0 = indefinite (no renewal).</summary>
    public uint LifetimeSeconds { get; }

    public bool Confirmed { get; }

    /// <summary>The monitored property (SubscribeCOVProperty), or null for SubscribeCOV (Present_Value and Status_Flags).</summary>
    public PropertyReference? Property { get; }

    /// <summary>The COV increment asked for with SubscribeCOVProperty (REAL properties only).</summary>
    public float? Increment { get; }

    /// <summary>The SubscribeCOVPropertyMultiple subscription this watch is one property of (null otherwise).</summary>
    public CovMultipleSubscription? Group { get; internal set; }

    /// <summary>Asked to be timestamped (SubscribeCOVPropertyMultiple): notifications then carry the time of change.</summary>
    public bool Timestamped { get; internal set; }

    /// <summary>The time of change from the last COV-multiple notification, if it was timestamped.</summary>
    public BacnetTime? TimeOfChange { get; internal set; }

    /// <summary>"analog-input,1" or "analog-input,1 high-limit" or "… priority-array[8]".</summary>
    public string Describe() => Property is { } p ? $"{Object} {BacnetNames.Of(p.Property)}{(p.ArrayIndex is { } i ? $"[{i}]" : "")}" : Object.ToString();

    public DateTime SubscribedUtc { get; internal set; }

    public DateTime? LastNotificationUtc { get; internal set; }

    public int Notifications { get; internal set; }

    public int Renewals { get; internal set; }

    /// <summary>Latest values from a notification (Present_Value, Status_Flags, …).</summary>
    public IReadOnlyList<PropertyValue> Values { get; internal set; } = [];

    /// <summary>The last renewal error, if the device stopped accepting the subscription.</summary>
    public string? Error { get; internal set; }

    /// <summary>
    /// True if notifications look missing: none since subscribing (a device must send one at once
    /// [135 §13.14.1.1]), or none for a whole lifetime.
    /// </summary>
    public bool LooksSilent(DateTime nowUtc) =>
        (LastNotificationUtc is null && nowUtc - SubscribedUtc > TimeSpan.FromSeconds(10))
        || (LifetimeSeconds > 0 && LastNotificationUtc is { } last && nowUtc - last > TimeSpan.FromSeconds(LifetimeSeconds));
}

/// <summary>A notification for a watch (for COV-multiple: this watch's one value, with its time of change if timestamped).</summary>
public sealed record CovUpdate(CovWatch Watch, IReadOnlyList<PropertyValue> Values, bool Confirmed, DateTime ReceivedUtc, BacnetTime? TimeOfChange = null);

/// <summary>One SubscribeCOVPropertyMultiple subscription [135 §13.16]: its properties share a process ID and are renewed together.</summary>
public sealed class CovMultipleSubscription
{
    internal CovMultipleSubscription(BacnetAddress device, uint processId, uint lifetimeSeconds, bool confirmed, uint? maxNotificationDelay)
    {
        Device = device;
        ProcessId = processId;
        LifetimeSeconds = lifetimeSeconds;
        Confirmed = confirmed;
        MaxNotificationDelay = maxNotificationDelay;
    }

    public BacnetAddress Device { get; }

    public uint ProcessId { get; }

    public uint LifetimeSeconds { get; }

    public bool Confirmed { get; }

    /// <summary>Seconds the device may hold changes to send them together.</summary>
    public uint? MaxNotificationDelay { get; }

    private readonly List<CovWatch> _members = [];

    /// <summary>The properties still subscribed (a copy).</summary>
    public IReadOnlyList<CovWatch> Members
    {
        get
        {
            lock (_members)
            {
                return [.. _members];
            }
        }
    }

    internal void Add(IEnumerable<CovWatch> watches)
    {
        lock (_members)
        {
            _members.AddRange(watches);
        }
    }

    /// <summary>Remove one property; true when none are left.</summary>
    internal bool Remove(CovWatch watch)
    {
        lock (_members)
        {
            _members.Remove(watch);
            return _members.Count == 0;
        }
    }

    internal DateTime SubscribedUtc { get; set; }

    /// <summary>COV-multiple notifications received for this subscription.</summary>
    public int Notifications { get; internal set; }
}

/// <summary>
/// COV monitor [135 §13.14, §13.15]: SubscribeCOV (or SubscribeCOVProperty for one property) with a lifetime, renewal at 3/4 of it, confirmed and unconfirmed
/// notifications matched to their subscription, and a missing-notification check.
/// It answers confirmed requests sent to the client: SimpleACK for COV notifications, Reject for the rest.
/// </summary>
public sealed class CovMonitor : IAsyncDisposable
{
    private readonly BacnetClient _client;
    private readonly ConcurrentDictionary<uint, CovWatch> _watches = new();
    private readonly ConcurrentDictionary<uint, CovMultipleSubscription> _groups = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _renewLoop;
    private readonly TimeProvider _time;
    private int _nextProcessId;

    public CovMonitor(BacnetClient client, TimeProvider? time = null)
    {
        _client = client;
        _time = time ?? TimeProvider.System;
        _nextProcessId = Random.Shared.Next(1, 1000) * 1000;
        _client.UnconfirmedRequestReceived += OnUnconfirmed;
        _client.ConfirmedRequestReceived += OnConfirmed;
        _renewLoop = Task.Run(() => RenewLoopAsync(_stop.Token));
    }

    public IReadOnlyCollection<CovWatch> Watches => [.. _watches.Values, .. _groups.Values.SelectMany(g => g.Members)];

    public event Action<CovUpdate>? Updated;

    /// <summary>Called after a renewal fails (the watch keeps trying).</summary>
    public event Action<CovWatch>? RenewalFailed;

    /// <summary>SubscribeCOV [135 §13.14] (Present_Value and Status_Flags), kept alive.</summary>
    public Task<CovWatch> SubscribeAsync(BacnetAddress device, ObjectIdentifier deviceId, ObjectIdentifier obj, uint lifetimeSeconds = 300, bool confirmed = false, CancellationToken cancellationToken = default) =>
        StartAsync(device, deviceId, obj, lifetimeSeconds, confirmed, null, null, cancellationToken);

    /// <summary>
    /// SubscribeCOVProperty [135 §13.15] for one property (an array element too), with an optional COV increment for
    /// REAL values, kept alive.
    /// </summary>
    public Task<CovWatch> SubscribePropertyAsync(BacnetAddress device, ObjectIdentifier deviceId, ObjectIdentifier obj, PropertyReference property, float? increment = null, uint lifetimeSeconds = 300, bool confirmed = false, CancellationToken cancellationToken = default) =>
        StartAsync(device, deviceId, obj, lifetimeSeconds, confirmed, property, increment, cancellationToken);

    private async Task<CovWatch> StartAsync(BacnetAddress device, ObjectIdentifier deviceId, ObjectIdentifier obj, uint lifetimeSeconds, bool confirmed, PropertyReference? property, float? increment, CancellationToken cancellationToken)
    {
        var watch = new CovWatch(device, deviceId, obj, (uint)Interlocked.Increment(ref _nextProcessId), lifetimeSeconds, confirmed, property, increment);

        // Registered first: the device sends its first notification right after the SimpleACK.
        _watches[watch.ProcessId] = watch;
        try
        {
            await SendSubscribeAsync(watch, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            _watches.TryRemove(watch.ProcessId, out _);
            throw;
        }

        return watch;
    }

    /// <summary>
    /// SubscribeCOVPropertyMultiple [135 §13.16]: many properties of many objects in one subscription, kept alive;
    /// the device sends their changes together in COV-multiple notifications, holding them up to
    /// <paramref name="maxNotificationDelay"/> seconds. Returns one watch per property.
    /// </summary>
    public async Task<IReadOnlyList<CovWatch>> SubscribeMultipleAsync(BacnetAddress device, ObjectIdentifier deviceId, IReadOnlyList<CovSubscriptionSpecification> specifications, uint? maxNotificationDelay = null,
        uint lifetimeSeconds = 300, bool confirmed = false, CancellationToken cancellationToken = default)
    {
        if (specifications.Sum(s => s.References.Count) == 0)
        {
            throw new ArgumentException("Nothing to subscribe to.", nameof(specifications));
        }

        var group = new CovMultipleSubscription(device, (uint)Interlocked.Increment(ref _nextProcessId), lifetimeSeconds, confirmed, maxNotificationDelay);
        group.Add(specifications.SelectMany(spec => spec.References.Select(c =>
            new CovWatch(device, deviceId, spec.MonitoredObject, group.ProcessId, lifetimeSeconds, confirmed, c.MonitoredProperty, c.CovIncrement) { Group = group, Timestamped = c.Timestamped })));
        _groups[group.ProcessId] = group;
        try
        {
            await SendMultipleAsync(group, group.Members, confirmed, lifetimeSeconds == 0 ? null : lifetimeSeconds, cancellationToken).ConfigureAwait(false);
            Stamp(group);
        }
        catch
        {
            _groups.TryRemove(group.ProcessId, out _);
            throw;
        }

        return [.. group.Members];
    }

    private void Stamp(CovMultipleSubscription group)
    {
        group.SubscribedUtc = _time.GetUtcNow().UtcDateTime;
        foreach (var m in group.Members)
        {
            m.SubscribedUtc = group.SubscribedUtc;
            m.Error = null;
        }
    }

    private Task<ConfirmedResponse> SendMultipleAsync(CovMultipleSubscription group, IEnumerable<CovWatch> members, bool? confirmed, uint? lifetime, CancellationToken cancellationToken)
    {
        var specs = members.GroupBy(m => m.Object).Select(o => new CovSubscriptionSpecification(o.Key, [.. o.Select(m => new CovReference(m.Property!, m.Increment, m.Timestamped))])).ToList();
        var request = new SubscribeCovPropertyMultipleRequest(group.ProcessId, confirmed, lifetime, confirmed is null && lifetime is null ? null : group.MaxNotificationDelay, specs);
        return _client.SendConfirmedAsync(group.Device, ConfirmedService.SubscribeCovPropertyMultiple, ServiceCodec.Encode(request), cancellationToken);
    }

    /// <summary>
    /// Cancel the subscription at the device (no lifetime and no confirmation flag) and stop tracking it. For one
    /// property of a SubscribeCOVPropertyMultiple subscription, only that property is cancelled.
    /// </summary>
    public async Task UnsubscribeAsync(CovWatch watch, CancellationToken cancellationToken = default)
    {
        if (watch.Group is { } group)
        {
            if (group.Remove(watch))
            {
                _groups.TryRemove(group.ProcessId, out _);
            }

            await SendMultipleAsync(group, [watch], null, null, cancellationToken).ConfigureAwait(false);
            return;
        }

        _watches.TryRemove(watch.ProcessId, out _);
        await SendAsync(watch, null, null, cancellationToken).ConfigureAwait(false);
    }

    private async Task SendSubscribeAsync(CovWatch watch, CancellationToken cancellationToken)
    {
        await SendAsync(watch, watch.Confirmed, watch.LifetimeSeconds == 0 ? null : watch.LifetimeSeconds, cancellationToken).ConfigureAwait(false);
        watch.SubscribedUtc = _time.GetUtcNow().UtcDateTime;
        watch.Error = null;
    }

    private Task<ConfirmedResponse> SendAsync(CovWatch watch, bool? confirmed, uint? lifetime, CancellationToken cancellationToken) => watch.Property is { } p
        ? _client.SendConfirmedAsync(watch.Device, ConfirmedService.SubscribeCovProperty, ServiceCodec.Encode(new SubscribeCovPropertyRequest(watch.ProcessId, watch.Object, confirmed, lifetime, p, watch.Increment)), cancellationToken)
        : _client.SendConfirmedAsync(watch.Device, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(watch.ProcessId, watch.Object, confirmed, lifetime)), cancellationToken);

    private async Task RenewLoopAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1), _time);
        try
        {
            while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
            {
                var now = _time.GetUtcNow().UtcDateTime;
                foreach (var w in _watches.Values.Where(w => w.LifetimeSeconds > 0 && now - w.SubscribedUtc >= TimeSpan.FromSeconds(w.LifetimeSeconds * 0.75)))
                {
                    try
                    {
                        await SendSubscribeAsync(w, cancellationToken).ConfigureAwait(false);
                        w.Renewals++;
                    }
                    catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
                    {
                        w.Error = ex.Message;
                        w.SubscribedUtc = now - TimeSpan.FromSeconds(w.LifetimeSeconds * 0.75) + TimeSpan.FromSeconds(10); // retry in 10 s
                        RenewalFailed?.Invoke(w);
                    }
                }

                foreach (var g in _groups.Values.Where(g => g.LifetimeSeconds > 0 && g.Members.Count > 0 && now - g.SubscribedUtc >= TimeSpan.FromSeconds(g.LifetimeSeconds * 0.75)))
                {
                    try
                    {
                        await SendMultipleAsync(g, [.. g.Members], g.Confirmed, g.LifetimeSeconds, cancellationToken).ConfigureAwait(false);
                        Stamp(g);
                        foreach (var m in g.Members)
                        {
                            m.Renewals++;
                        }
                    }
                    catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
                    {
                        g.SubscribedUtc = now - TimeSpan.FromSeconds(g.LifetimeSeconds * 0.75) + TimeSpan.FromSeconds(10); // retry in 10 s
                        foreach (var m in g.Members)
                        {
                            m.Error = ex.Message;
                            RenewalFailed?.Invoke(m);
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void OnUnconfirmed(UnconfirmedReceived e)
    {
        if (e.Pdu.Service == UnconfirmedService.UnconfirmedCovNotification && e.Decoded is CovNotification n)
        {
            Deliver(n, false);
        }
        else if (e.Pdu.Service == UnconfirmedService.UnconfirmedCovNotificationMultiple && e.Decoded is CovNotificationMultiple m)
        {
            DeliverMultiple(m, false);
        }
    }

    private void OnConfirmed(ApduReceived e)
    {
        if (e.Apdu is not ConfirmedRequestPdu request || request.Segmented)
        {
            return;
        }

        if (request.Service == ConfirmedService.ConfirmedCovNotification && ServiceCodec.Decode<CovNotification>(request.ServiceData) is { Success: true, Value: { } n })
        {
            var known = Deliver(n, true);
            Apdu reply = known ? new SimpleAckPdu(request.InvokeId, request.Service) : new ErrorPdu(request.InvokeId, request.Service) { ServiceData = ServiceCodec.Encode(new BacnetError(ErrorClass.Services, ErrorCode.UnknownSubscription)) };
            _ = _client.Network.SendApduAsync(e.Source, reply, false).AsTask();
            return;
        }

        if (request.Service == ConfirmedService.ConfirmedCovNotificationMultiple && ServiceCodec.Decode<CovNotificationMultiple>(request.ServiceData) is { Success: true, Value: { } multiple })
        {
            var known = DeliverMultiple(multiple, true);
            Apdu reply = known ? new SimpleAckPdu(request.InvokeId, request.Service) : new ErrorPdu(request.InvokeId, request.Service) { ServiceData = ServiceCodec.Encode(new BacnetError(ErrorClass.Services, ErrorCode.UnknownSubscription)) };
            _ = _client.Network.SendApduAsync(e.Source, reply, false).AsTask();
            return;
        }

        // Event notifications are answered by an EventListener, if there is one; claimed services by their listener.
        if (request.Service != ConfirmedService.ConfirmedEventNotification && !_client.IsAnswered(request.Service))
        {
            _ = _client.Network.SendApduAsync(e.Source, new RejectPdu(request.InvokeId, RejectReason.UnrecognizedService), false).AsTask();
        }
    }

    private bool Deliver(CovNotification n, bool confirmed)
    {
        if (!_watches.TryGetValue(n.SubscriberProcessId, out var watch) || watch.Object != n.MonitoredObject)
        {
            return false;
        }

        var now = _time.GetUtcNow().UtcDateTime;
        watch.LastNotificationUtc = now;
        watch.Notifications++;
        watch.Values = n.Values;
        Updated?.Invoke(new CovUpdate(watch, n.Values, confirmed, now));
        return true;
    }

    /// <summary>
    /// Cancel every subscription at its device and stop tracking them: one request per SubscribeCOV(Property) watch,
    /// one per SubscribeCOVPropertyMultiple group, all at once. Devices that do not answer are skipped (their
    /// subscriptions lapse at the end of their lifetime). Returns how many requests were acknowledged and how many failed.
    /// </summary>
    public async Task<(int Cancelled, int Failed)> UnsubscribeAllAsync(CancellationToken cancellationToken = default)
    {
        var sends = new List<Task>();
        foreach (var w in _watches.Values)
        {
            _watches.TryRemove(w.ProcessId, out _);
            sends.Add(SendAsync(w, null, null, cancellationToken));
        }

        foreach (var g in _groups.Values)
        {
            _groups.TryRemove(g.ProcessId, out _);
            if (g.Members is { Count: > 0 } members)
            {
                sends.Add(SendMultipleAsync(g, members, null, null, cancellationToken));
            }
        }

        await Task.WhenAll(sends).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        return (sends.Count(t => t.IsCompletedSuccessfully), sends.Count(t => !t.IsCompletedSuccessfully));
    }

    private bool DeliverMultiple(CovNotificationMultiple n, bool confirmed)
    {
        if (!_groups.TryGetValue(n.SubscriberProcessId, out var group))
        {
            return false;
        }

        var now = _time.GetUtcNow().UtcDateTime;
        group.Notifications++;
        foreach (var o in n.Notifications)
        {
            foreach (var v in o.Values)
            {
                if (group.Members.FirstOrDefault(m => m.Object == o.MonitoredObject && m.Property!.Property == v.Property && m.Property.ArrayIndex == v.ArrayIndex) is not { } watch)
                {
                    continue;
                }

                IReadOnlyList<PropertyValue> values = [new PropertyValue(v.Property, v.ArrayIndex, v.Value)];
                watch.LastNotificationUtc = now;
                watch.Notifications++;
                watch.Values = values;
                watch.TimeOfChange = v.TimeOfChange;
                Updated?.Invoke(new CovUpdate(watch, values, confirmed, now, v.TimeOfChange));
            }
        }

        return true;
    }

    public async ValueTask DisposeAsync()
    {
        _client.UnconfirmedRequestReceived -= OnUnconfirmed;
        _client.ConfirmedRequestReceived -= OnConfirmed;
        await _stop.CancelAsync().ConfigureAwait(false);
        await _renewLoop.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
    }
}
