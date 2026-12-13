using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>
/// SubscribeCOVPropertyMultiple [135 §13.16] and (Un)ConfirmedCOVNotificationMultiple [135 §13.17, §13.18]: one
/// subscription to many properties of many objects. Changes wait in their group for Max_Notification_Delay and go
/// out together; references asked to be timestamped carry the time each change was seen.
/// </summary>
public sealed partial class SimulatedDevice
{
    private readonly Dictionary<(BacnetAddress, uint), CovGroup> _covGroups = [];
    private long _covMultipleNotificationsSent;

    /// <summary>COV-multiple notifications sent (each one may carry many values).</summary>
    public long CovMultipleNotificationsSent => Interlocked.Read(ref _covMultipleNotificationsSent);

    /// <summary>One SubscribeCOVPropertyMultiple subscriber process: how and when its changes are sent.</summary>
    private sealed class CovGroup(BacnetAddress subscriber, uint processId)
    {
        public BacnetAddress Subscriber { get; } = subscriber;

        public uint ProcessId { get; } = processId;

        public bool Confirmed { get; set; }

        /// <summary>Max_Notification_Delay in seconds (0: send at once).</summary>
        public uint MaxDelay { get; set; }

        /// <summary>When the oldest change still waiting was seen.</summary>
        public DateTime? FirstPending { get; set; }
    }

    private ServerReply SubscribeCovPropertyMultiple(BacnetAddress source, SubscribeCovPropertyMultipleRequest req)
    {
        static ServerReply Failed(BacnetError e, ObjectIdentifier o, PropertyReference p) =>
            new ServerReply.ErrorReply(ServiceCodec.Encode(new SubscribeCovPropertyMultipleError(e, o, p, e)));

        var cancel = req.IssueConfirmedNotifications is null && req.Lifetime is null;

        // All or nothing: the first reference that cannot be subscribed is reported and nothing changes.
        foreach (var spec in req.Specifications)
        {
            foreach (var c in spec.References)
            {
                var p = c.MonitoredProperty;
                if (!_byId.ContainsKey(spec.MonitoredObject))
                {
                    return Failed(new BacnetError(Behaviour.UnknownObject.Class, Behaviour.UnknownObject.Code), spec.MonitoredObject, p);
                }

                if (p.Property is PropertyIdentifier.All or PropertyIdentifier.Required or PropertyIdentifier.Optional)
                {
                    return Failed(new BacnetError(ErrorClass.Services, ErrorCode.NotCovProperty), spec.MonitoredObject, p);
                }

                if (!cancel && Read(spec.MonitoredObject, p.Property, p.ArrayIndex) is { Error: { } bad })
                {
                    return Failed(bad, spec.MonitoredObject, p);
                }

                if (c.CovIncrement is < 0 or float.NaN)
                {
                    return Failed(new BacnetError(ErrorClass.Property, ErrorCode.ValueOutOfRange), spec.MonitoredObject, p);
                }
            }
        }

        var keys = req.Specifications.SelectMany(spec => spec.References.Select(c => (Spec: spec, Ref: c, Key: (source, req.SubscriberProcessId, spec.MonitoredObject, (PropertyReference?)c.MonitoredProperty, true)))).ToList();
        if (cancel)
        {
            var removed = keys.Count(k => _cov.Remove(k.Key));
            Log?.Invoke($"COV-multiple cancelled: {removed} propert{(removed == 1 ? "y" : "ies")} for {source} process {req.SubscriberProcessId}");
            return new ServerReply.Simple();
        }

        if (keys.Count == 0)
        {
            return new ServerReply.Simple();
        }

        if (req.Lifetime is { } life && Behaviour.MaxCovLifetime is { } max && life > max)
        {
            return Behaviour.CovLifetimeTooLong.ToServerReply();
        }

        var added = keys.Count(k => !_cov.ContainsKey(k.Key));
        if (_cov.Count + added > Options.MaxCovSubscriptions)
        {
            return Failed(new BacnetError(Behaviour.CovFull.Class, Behaviour.CovFull.Code), keys[0].Spec.MonitoredObject, keys[0].Ref.MonitoredProperty);
        }

        if (!_covGroups.TryGetValue((source, req.SubscriberProcessId), out var group))
        {
            group = new CovGroup(source, req.SubscriberProcessId);
            _covGroups[(source, req.SubscriberProcessId)] = group;
        }

        group.Confirmed = req.IssueConfirmedNotifications ?? false;
        group.MaxDelay = req.MaxNotificationDelay ?? 0;
        DateTime? expires = req.Lifetime is null or 0 ? null : DateTime.UtcNow.AddSeconds(req.Lifetime.Value);
        var subs = new List<(SimObject, CovSubscription)>();
        foreach (var (spec, c, key) in keys)
        {
            var o = _byId[spec.MonitoredObject];
            if (!_cov.TryGetValue(key, out var sub))
            {
                sub = new CovSubscription(source, req.SubscriberProcessId, o.Id, group.Confirmed, expires, c.MonitoredProperty, c.CovIncrement) { Group = group };
                _cov[key] = sub;
            }

            sub.Confirmed = group.Confirmed;
            sub.Expires = expires;
            sub.Increment = c.CovIncrement;
            sub.Timestamped = c.Timestamped;

            // The first notification (every property, after the SimpleACK) is what counts as sent from now on.
            _ = Snapshot(o, sub);
            sub.ChangedAt = null;
            subs.Add((o, sub));
        }

        Log?.Invoke($"COV-multiple subscribed: {keys.Count} propert{(keys.Count == 1 ? "y" : "ies")} of {req.Specifications.Select(x => x.MonitoredObject).Distinct().Count()} object(s) for {source} process {req.SubscriberProcessId}, "
            + $"lifetime {req.Lifetime ?? 0} s, max delay {group.MaxDelay} s{(added < keys.Count ? $" ({keys.Count - added} renewed)" : "")}");
        _ = Task.Run(
            async () =>
            {
                await Task.Delay(20).ConfigureAwait(false);
                await NotifyGroupAsync(group, subs).ConfigureAwait(false);
            },
            CancellationToken.None);
        return new ServerReply.Simple();
    }

    /// <summary>Send each group's waiting changes once Max_Notification_Delay has passed since the first of them.</summary>
    private void FlushCovGroups()
    {
        var due = new List<(CovGroup Group, List<(SimObject, CovSubscription)> Items)>();
        lock (_gate)
        {
            var now = DateTime.UtcNow;
            foreach (var g in _covGroups.Values.ToList())
            {
                var members = _cov.Values.Where(s => s.Group == g).ToList();
                if (members.Count == 0)
                {
                    _covGroups.Remove((g.Subscriber, g.ProcessId));
                    continue;
                }

                if (g.FirstPending is { } first && now - first >= TimeSpan.FromSeconds(g.MaxDelay))
                {
                    due.Add((g, [.. members.Where(s => s.ChangedAt is not null).Select(s => (_byId[s.Object], s))]));
                    g.FirstPending = null;
                }
            }
        }

        foreach (var (g, items) in due)
        {
            _ = NotifyGroupAsync(g, items);
        }
    }

    private async Task NotifyGroupAsync(CovGroup g, List<(SimObject Object, CovSubscription Sub)> items)
    {
        if (Communication != EnableDisable.Enable || IsOffline || items.Count == 0)
        {
            return;
        }

        List<CovMultipleObject> objects;
        uint remaining;
        BacnetDateTime? stamp = null;
        lock (_gate)
        {
            var now = DateTime.Now;
            remaining = items[0].Sub.Expires is { } e ? (uint)Math.Max(0, (e - DateTime.UtcNow).TotalSeconds) : 0;
            objects = [.. items.GroupBy(x => x.Object.Id).Select(byObject => new CovMultipleObject(byObject.Key, [.. byObject.Select(x =>
            {
                var p = x.Sub.Property!;
                var value = Snapshot(x.Object, x.Sub)[0].Value;
                var seen = x.Sub.ChangedAt ?? now;
                x.Sub.ChangedAt = null;
                return new CovMultipleValue(p.Property, p.ArrayIndex, value, x.Sub.Timestamped ? BacnetTime.FromTime(TimeOnly.FromDateTime(seen)) : null);
            })]))];
            if (items.Any(x => x.Sub.Timestamped))
            {
                stamp = new BacnetDateTime(BacnetDate.FromDate(DateOnly.FromDateTime(now)), BacnetTime.FromTime(TimeOnly.FromDateTime(now)));
            }
        }

        var body = ServiceCodec.Encode(new CovNotificationMultiple(g.ProcessId, Id, remaining, stamp, objects));
        Interlocked.Increment(ref _covMultipleNotificationsSent);
        Interlocked.Increment(ref _covNotificationsSent);
        if (g.Confirmed)
        {
            // No retries, as for the other COV notifications.
            var id = unchecked(_nextInvokeId++);
            await _network.SendApduAsync(g.Subscriber, ConfirmedRequestPdu.Create(id, ConfirmedService.ConfirmedCovNotificationMultiple, body, _server.Options.MaxApduAccepted), true).ConfigureAwait(false);
        }
        else
        {
            await SendUnconfirmedAsync(g.Subscriber, UnconfirmedService.UnconfirmedCovNotificationMultiple, body).ConfigureAwait(false);
        }
    }
}
