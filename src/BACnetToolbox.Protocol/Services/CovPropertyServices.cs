using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

internal static class PropertyReferenceCodec
{
    /// <summary>BACnetPropertyReference inside opening/closing tag <paramref name="tag"/>.</summary>
    public static void Write(BacnetWriter w, byte tag, PropertyReference p)
    {
        w.WriteOpeningTag(tag);
        w.WriteContextEnumerated(0, (uint)p.Property);
        if (p.ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(1, i);
        }

        w.WriteClosingTag(tag);
    }

    public static PropertyReference Read(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        var prop = (PropertyIdentifier)r.ReadContextEnumerated(0);
        var at = r.AbsolutePosition;
        var index = r.ReadOptionalContextUnsigned(1);
        r.ReadClosingTag(tag);
        return new PropertyReference(prop, index is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null);
    }
}

/// <summary>SubscribeCOVProperty-Request [135 §13.15]. Without confirmed flag and lifetime it cancels.</summary>
public sealed record SubscribeCovPropertyRequest(uint SubscriberProcessId, ObjectIdentifier MonitoredObject, bool? IssueConfirmedNotifications, uint? Lifetime, PropertyReference MonitoredProperty, float? CovIncrement) : IBacnetService<SubscribeCovPropertyRequest>
{
    public bool IsCancellation => IssueConfirmedNotifications is null && Lifetime is null;

    public void Encode(BacnetWriter w)
    {
        new SubscribeCovRequest(SubscriberProcessId, MonitoredObject, IssueConfirmedNotifications, Lifetime).Encode(w);
        PropertyReferenceCodec.Write(w, 4, MonitoredProperty);
        if (CovIncrement is { } inc)
        {
            w.WriteContextReal(5, inc);
        }
    }

    public static SubscribeCovPropertyRequest Decode(BacnetReader r)
    {
        var head = SubscribeCovRequest.Decode(r);
        var prop = PropertyReferenceCodec.Read(r, 4);
        float? inc = r.NextIsContext(5) ? r.ReadContextReal(5) : null;
        return new SubscribeCovPropertyRequest(head.SubscriberProcessId, head.MonitoredObject, head.IssueConfirmedNotifications, head.Lifetime, prop, inc);
    }
}

/// <summary>One monitored property in a SubscribeCOVPropertyMultiple specification.</summary>
public sealed record CovReference(PropertyReference MonitoredProperty, float? CovIncrement, bool Timestamped);

/// <summary>One object and its monitored properties in a SubscribeCOVPropertyMultiple request.</summary>
public sealed record CovSubscriptionSpecification(ObjectIdentifier MonitoredObject, IReadOnlyList<CovReference> References)
{
    public bool Equals(CovSubscriptionSpecification? other) => other is not null && MonitoredObject == other.MonitoredObject && References.SequenceEqual(other.References);

    public override int GetHashCode() => MonitoredObject.GetHashCode();
}

/// <summary>SubscribeCOVPropertyMultiple-Request [135 §13.16].</summary>
public sealed record SubscribeCovPropertyMultipleRequest(uint SubscriberProcessId, bool? IssueConfirmedNotifications, uint? Lifetime, uint? MaxNotificationDelay, IReadOnlyList<CovSubscriptionSpecification> Specifications) : IBacnetService<SubscribeCovPropertyMultipleRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, SubscriberProcessId);
        if (IssueConfirmedNotifications is { } c)
        {
            w.WriteContextBoolean(1, c);
        }

        if (Lifetime is { } l)
        {
            w.WriteContextUnsigned(2, l);
        }

        if (MaxNotificationDelay is { } d)
        {
            w.WriteContextUnsigned(3, d);
        }

        w.WriteOpeningTag(4);
        foreach (var spec in Specifications)
        {
            w.WriteContextObjectId(0, spec.MonitoredObject);
            w.WriteOpeningTag(1);
            foreach (var reference in spec.References)
            {
                PropertyReferenceCodec.Write(w, 0, reference.MonitoredProperty);
                if (reference.CovIncrement is { } inc)
                {
                    w.WriteContextReal(1, inc);
                }

                w.WriteContextBoolean(2, reference.Timestamped);
            }

            w.WriteClosingTag(1);
        }

        w.WriteClosingTag(4);
    }

    public static SubscribeCovPropertyMultipleRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "subscriber process ID");
        bool? confirmed = r.NextIsContext(1) ? r.ReadContextBoolean(1) : null;
        at = r.AbsolutePosition;
        var life = r.ReadOptionalContextUnsigned(2);
        var lifetime = life is { } lv ? ServiceCodec.ToUInt32(lv, at, "lifetime") : (uint?)null;
        at = r.AbsolutePosition;
        var delay = r.ReadOptionalContextUnsigned(3);
        var maxDelay = delay is { } dv ? ServiceCodec.ToUInt32(dv, at, "max notification delay") : (uint?)null;
        r.ReadOpeningTag(4);
        var specs = new List<CovSubscriptionSpecification>();
        while (!r.NextIsClosing(4))
        {
            var obj = r.ReadContextObjectId(0);
            r.ReadOpeningTag(1);
            var refs = new List<CovReference>();
            while (!r.NextIsClosing(1))
            {
                var prop = PropertyReferenceCodec.Read(r, 0);
                float? inc = r.NextIsContext(1) ? r.ReadContextReal(1) : null;
                refs.Add(new CovReference(prop, inc, r.ReadContextBoolean(2)));
            }

            r.ReadClosingTag(1);
            specs.Add(new CovSubscriptionSpecification(obj, refs));
        }

        r.ReadClosingTag(4);
        return new SubscribeCovPropertyMultipleRequest(pid, confirmed, lifetime, maxDelay, specs);
    }

    public bool Equals(SubscribeCovPropertyMultipleRequest? other) =>
        other is not null && SubscriberProcessId == other.SubscriberProcessId && IssueConfirmedNotifications == other.IssueConfirmedNotifications
        && Lifetime == other.Lifetime && MaxNotificationDelay == other.MaxNotificationDelay && Specifications.SequenceEqual(other.Specifications);

    public override int GetHashCode() => HashCode.Combine(SubscriberProcessId, Specifications.Count);
}

/// <summary>One changed property in a COV-multiple notification; <see cref="TimeOfChange"/> when timestamped.</summary>
public sealed record CovMultipleValue(PropertyIdentifier Property, uint? ArrayIndex, IReadOnlyList<BacnetValue> Value, BacnetTime? TimeOfChange)
{
    public bool Equals(CovMultipleValue? other) =>
        other is not null && Property == other.Property && ArrayIndex == other.ArrayIndex && TimeOfChange == other.TimeOfChange && Value.SequenceEqual(other.Value);

    public override int GetHashCode() => HashCode.Combine(Property, ArrayIndex);
}

/// <summary>One object's changes in a COV-multiple notification.</summary>
public sealed record CovMultipleObject(ObjectIdentifier MonitoredObject, IReadOnlyList<CovMultipleValue> Values)
{
    public bool Equals(CovMultipleObject? other) => other is not null && MonitoredObject == other.MonitoredObject && Values.SequenceEqual(other.Values);

    public override int GetHashCode() => MonitoredObject.GetHashCode();
}

/// <summary>(Un)ConfirmedCOVNotificationMultiple-Request [135 §13.17–13.18].</summary>
public sealed record CovNotificationMultiple(uint SubscriberProcessId, ObjectIdentifier InitiatingDevice, uint TimeRemaining, BacnetDateTime? Timestamp, IReadOnlyList<CovMultipleObject> Notifications) : IBacnetService<CovNotificationMultiple>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, SubscriberProcessId);
        w.WriteContextObjectId(1, InitiatingDevice);
        w.WriteContextUnsigned(2, TimeRemaining);
        Timestamp?.EncodeContext(w, 3);
        w.WriteOpeningTag(4);
        foreach (var n in Notifications)
        {
            w.WriteContextObjectId(0, n.MonitoredObject);
            w.WriteOpeningTag(1);
            foreach (var v in n.Values)
            {
                w.WriteContextEnumerated(0, (uint)v.Property);
                if (v.ArrayIndex is { } i)
                {
                    w.WriteContextUnsigned(1, i);
                }

                ServiceHelpers.WriteAbstract(w, 2, v.Value);
                if (v.TimeOfChange is { } t)
                {
                    w.WriteContextTime(3, t);
                }
            }

            w.WriteClosingTag(1);
        }

        w.WriteClosingTag(4);
    }

    public static CovNotificationMultiple Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "subscriber process ID");
        var dev = r.ReadContextObjectId(1);
        at = r.AbsolutePosition;
        var remaining = ServiceCodec.ToUInt32(r.ReadContextUnsigned(2), at, "time remaining");
        BacnetDateTime? ts = r.NextIsOpening(3) ? BacnetDateTime.DecodeContext(r, 3) : null;
        r.ReadOpeningTag(4);
        var list = new List<CovMultipleObject>();
        while (!r.NextIsClosing(4))
        {
            var obj = r.ReadContextObjectId(0);
            r.ReadOpeningTag(1);
            var values = new List<CovMultipleValue>();
            while (!r.NextIsClosing(1))
            {
                var prop = (PropertyIdentifier)r.ReadContextEnumerated(0);
                at = r.AbsolutePosition;
                var idx = r.ReadOptionalContextUnsigned(1);
                var value = ServiceHelpers.ReadAbstract(r, 2);
                BacnetTime? time = r.NextIsContext(3) ? r.ReadContextTime(3) : null;
                values.Add(new CovMultipleValue(prop, idx is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null, value, time));
            }

            r.ReadClosingTag(1);
            list.Add(new CovMultipleObject(obj, values));
        }

        r.ReadClosingTag(4);
        return new CovNotificationMultiple(pid, dev, remaining, ts, list);
    }

    public bool Equals(CovNotificationMultiple? other) =>
        other is not null && SubscriberProcessId == other.SubscriberProcessId && InitiatingDevice == other.InitiatingDevice
        && TimeRemaining == other.TimeRemaining && Timestamp == other.Timestamp && Notifications.SequenceEqual(other.Notifications);

    public override int GetHashCode() => HashCode.Combine(SubscriberProcessId, InitiatingDevice, TimeRemaining);
}
