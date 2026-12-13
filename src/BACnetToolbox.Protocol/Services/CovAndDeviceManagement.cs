using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>
/// SubscribeCOV-Request [135 §13.14]. With both <see cref="IssueConfirmedNotifications"/> and
/// <see cref="Lifetime"/> absent it is a cancellation.
/// </summary>
public sealed record SubscribeCovRequest(uint SubscriberProcessId, ObjectIdentifier MonitoredObject, bool? IssueConfirmedNotifications, uint? Lifetime) : IBacnetService<SubscribeCovRequest>
{
    public bool IsCancellation => IssueConfirmedNotifications is null && Lifetime is null;

    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, SubscriberProcessId);
        w.WriteContextObjectId(1, MonitoredObject);
        if (IssueConfirmedNotifications is { } c)
        {
            w.WriteContextBoolean(2, c);
        }

        if (Lifetime is { } l)
        {
            w.WriteContextUnsigned(3, l);
        }
    }

    public static SubscribeCovRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "subscriber process ID");
        var obj = r.ReadContextObjectId(1);
        bool? confirmed = r.NextIsContext(2) ? r.ReadContextBoolean(2) : null;
        at = r.AbsolutePosition;
        var life = r.ReadOptionalContextUnsigned(3);
        return new SubscribeCovRequest(pid, obj, confirmed, life is { } v ? ServiceCodec.ToUInt32(v, at, "lifetime") : null);
    }
}

/// <summary>(Un)ConfirmedCOVNotification-Request [135 §13.6–13.7]; the body is the same for both.</summary>
public sealed record CovNotification(uint SubscriberProcessId, ObjectIdentifier InitiatingDevice, ObjectIdentifier MonitoredObject, uint TimeRemaining, IReadOnlyList<PropertyValue> Values) : IBacnetService<CovNotification>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, SubscriberProcessId);
        w.WriteContextObjectId(1, InitiatingDevice);
        w.WriteContextObjectId(2, MonitoredObject);
        w.WriteContextUnsigned(3, TimeRemaining);
        w.WriteOpeningTag(4);
        foreach (var v in Values)
        {
            v.Encode(w);
        }

        w.WriteClosingTag(4);
    }

    public static CovNotification Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var pid = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "subscriber process ID");
        var dev = r.ReadContextObjectId(1);
        var obj = r.ReadContextObjectId(2);
        at = r.AbsolutePosition;
        var remaining = ServiceCodec.ToUInt32(r.ReadContextUnsigned(3), at, "time remaining");
        r.ReadOpeningTag(4);
        var values = new List<PropertyValue>();
        while (!r.NextIsClosing(4))
        {
            values.Add(PropertyValue.Decode(r));
        }

        r.ReadClosingTag(4);
        return new CovNotification(pid, dev, obj, remaining, values);
    }

    public bool Equals(CovNotification? other) =>
        other is not null && SubscriberProcessId == other.SubscriberProcessId && InitiatingDevice == other.InitiatingDevice
        && MonitoredObject == other.MonitoredObject && TimeRemaining == other.TimeRemaining && Values.SequenceEqual(other.Values);

    public override int GetHashCode() => HashCode.Combine(SubscriberProcessId, InitiatingDevice, MonitoredObject);
}

public enum EnableDisable : byte
{
    Enable = 0,
    /// <summary>Deprecated in recent editions; still decoded.</summary>
    Disable = 1,
    DisableInitiation = 2,
}

/// <summary>DeviceCommunicationControl-Request [135 §16.1]. Duration in minutes; absent = indefinite.</summary>
public sealed record DeviceCommunicationControlRequest(ushort? DurationMinutes, EnableDisable EnableDisable, BacnetCharacterString? Password) : IBacnetService<DeviceCommunicationControlRequest>
{
    public void Encode(BacnetWriter w)
    {
        if (DurationMinutes is { } d)
        {
            w.WriteContextUnsigned(0, d);
        }

        w.WriteContextEnumerated(1, (uint)EnableDisable);
        if (Password is { } p)
        {
            w.WriteContextCharacterString(2, p);
        }
    }

    public static DeviceCommunicationControlRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var d = r.ReadOptionalContextUnsigned(0);
        if (d > ushort.MaxValue)
        {
            throw new BacnetDecodeException(at, $"time duration {d} exceeds Unsigned16");
        }

        var mode = (EnableDisable)r.ReadContextEnumerated(1);
        var pw = r.NextIsContext(2) ? r.ReadContextCharacterString(2) : null;
        return new DeviceCommunicationControlRequest((ushort?)d, mode, pw);
    }
}

public enum ReinitializedState : byte
{
    Coldstart = 0,
    Warmstart = 1,
    StartBackup = 2,
    EndBackup = 3,
    StartRestore = 4,
    EndRestore = 5,
    AbortRestore = 6,
    ActivateChanges = 7,
}

/// <summary>ReinitializeDevice-Request [135 §16.4].</summary>
public sealed record ReinitializeDeviceRequest(ReinitializedState State, BacnetCharacterString? Password) : IBacnetService<ReinitializeDeviceRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextEnumerated(0, (uint)State);
        if (Password is { } p)
        {
            w.WriteContextCharacterString(1, p);
        }
    }

    public static ReinitializeDeviceRequest Decode(BacnetReader r) =>
        new((ReinitializedState)r.ReadContextEnumerated(0), r.NextIsContext(1) ? r.ReadContextCharacterString(1) : null);
}

/// <summary>TimeSynchronization / UTCTimeSynchronization-Request [135 §16.7–16.8].</summary>
public sealed record TimeSynchronization(BacnetDate Date, BacnetTime Time) : IBacnetService<TimeSynchronization>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteDate(Date);
        w.WriteTime(Time);
    }

    public static TimeSynchronization Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        if (r.ReadApplicationValue() is not BacnetValue.DateValue d)
        {
            throw new BacnetDecodeException(at, "expected application Date");
        }

        at = r.AbsolutePosition;
        if (r.ReadApplicationValue() is not BacnetValue.TimeValue t)
        {
            throw new BacnetDecodeException(at, "expected application Time");
        }

        return new TimeSynchronization(d.Value, t.Value);
    }
}
