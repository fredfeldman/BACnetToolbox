using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>BACnetAuditOperation [135 §21]. Check the numbering against the purchased standard.</summary>
public enum AuditOperation : byte
{
    Read = 0,
    Write = 1,
    Create = 2,
    Delete = 3,
    LifeSafety = 4,
    AcknowledgeAlarm = 5,
    DeviceDisableComm = 6,
    DeviceEnableComm = 7,
    DeviceReset = 8,
    DeviceBackup = 9,
    DeviceRestore = 10,
    Subscription = 11,
    Notification = 12,
    AuditingFailure = 13,
    NetworkChanges = 14,
    General = 15,
}

/// <summary>
/// BACnetAuditNotification [135 §21]. Only the source device, operation and target device are
/// required. The context tags run 0–16 in order, which is how consecutive notifications in a list
/// are told apart.
/// </summary>
public sealed record AuditNotification(
    BacnetRecipient SourceDevice,
    AuditOperation Operation,
    BacnetRecipient TargetDevice) : IBacnetCodec<AuditNotification>
{
    public BacnetTimeStamp? SourceTimestamp { get; init; }

    public BacnetTimeStamp? TargetTimestamp { get; init; }

    public ObjectIdentifier? SourceObject { get; init; }

    public BacnetCharacterString? SourceComment { get; init; }

    public BacnetCharacterString? TargetComment { get; init; }

    public byte? InvokeId { get; init; }

    public ushort? SourceUserId { get; init; }

    public byte? SourceUserRole { get; init; }

    public ObjectIdentifier? TargetObject { get; init; }

    public PropertyReference? TargetProperty { get; init; }

    public byte? TargetPriority { get; init; }

    public IReadOnlyList<BacnetValue>? TargetValue { get; init; }

    public IReadOnlyList<BacnetValue>? CurrentValue { get; init; }

    public BacnetError? Result { get; init; }

    /// <summary>"write analog-value,1 present-value[2] @8 = 42.5 (was 21) on 1234 by 127.0.0.1…: failed property/write-access-denied".</summary>
    public override string ToString()
    {
        var b = new System.Text.StringBuilder(BacnetNames.Of(Operation));
        if (TargetObject is { } o)
        {
            b.Append(' ').Append(o);
        }

        if (TargetProperty is { } p)
        {
            b.Append(' ').Append(BacnetNames.Of(p.Property));
            if (p.ArrayIndex is { } i)
            {
                b.Append('[').Append(i).Append(']');
            }
        }

        if (TargetPriority is { } pr)
        {
            b.Append(" @").Append(pr);
        }

        if (TargetValue is { Count: > 0 } tv)
        {
            b.Append(" = ").Append(string.Join(", ", tv));
        }

        if (CurrentValue is { Count: > 0 } cv)
        {
            b.Append(" (now ").Append(string.Join(", ", cv)).Append(')');
        }

        b.Append(" on ").Append(TargetDevice).Append(" by ").Append(SourceDevice);
        if (SourceComment is { } sc)
        {
            b.Append(" \"").Append(sc.Value).Append('"');
        }

        b.Append(Result is { } err ? $": failed {err}" : ": ok");
        return b.ToString();
    }

    public void Encode(BacnetWriter w)
    {
        SourceTimestamp?.EncodeContext(w, 0);
        TargetTimestamp?.EncodeContext(w, 1);
        WriteRecipient(w, 2, SourceDevice);
        if (SourceObject is { } so)
        {
            w.WriteContextObjectId(3, so);
        }

        w.WriteContextEnumerated(4, (uint)Operation);
        if (SourceComment is { } sc)
        {
            w.WriteContextCharacterString(5, sc);
        }

        if (TargetComment is { } tc)
        {
            w.WriteContextCharacterString(6, tc);
        }

        if (InvokeId is { } id)
        {
            w.WriteContextUnsigned(7, id);
        }

        if (SourceUserId is { } user)
        {
            w.WriteContextUnsigned(8, user);
        }

        if (SourceUserRole is { } role)
        {
            w.WriteContextUnsigned(9, role);
        }

        WriteRecipient(w, 10, TargetDevice);
        if (TargetObject is { } to)
        {
            w.WriteContextObjectId(11, to);
        }

        if (TargetProperty is { } tp)
        {
            PropertyReferenceCodec.Write(w, 12, tp);
        }

        if (TargetPriority is { } p)
        {
            w.WriteContextUnsigned(13, p);
        }

        if (TargetValue is { } tv)
        {
            ServiceHelpers.WriteAbstract(w, 14, tv);
        }

        if (CurrentValue is { } cv)
        {
            ServiceHelpers.WriteAbstract(w, 15, cv);
        }

        if (Result is { } err)
        {
            ErrorTypeCodec.Write(w, 16, err);
        }
    }

    public static AuditNotification Decode(BacnetReader r)
    {
        var sourceTs = r.NextIsOpening(0) ? BacnetTimeStamp.DecodeContext(r, 0) : null;
        var targetTs = r.NextIsOpening(1) ? BacnetTimeStamp.DecodeContext(r, 1) : null;
        var source = ReadRecipient(r, 2);
        ObjectIdentifier? sourceObject = r.NextIsContext(3) ? r.ReadContextObjectId(3) : null;
        var op = (AuditOperation)r.ReadContextEnumerated(4);
        var sourceComment = r.NextIsContext(5) ? r.ReadContextCharacterString(5) : null;
        var targetComment = r.NextIsContext(6) ? r.ReadContextCharacterString(6) : null;
        var at = r.AbsolutePosition;
        var invoke = r.ReadOptionalContextUnsigned(7);
        byte? invokeId = invoke is { } iv ? ServiceHelpers.ReadByte(iv, at, "invoke ID") : null;
        at = r.AbsolutePosition;
        var user = r.ReadOptionalContextUnsigned(8);
        ushort? userId = user is { } uv ? ServiceHelpers.ReadUInt16(uv, at, "user ID") : null;
        at = r.AbsolutePosition;
        var role = r.ReadOptionalContextUnsigned(9);
        byte? userRole = role is { } rv ? ServiceHelpers.ReadByte(rv, at, "user role") : null;
        var target = ReadRecipient(r, 10);
        ObjectIdentifier? targetObject = r.NextIsContext(11) ? r.ReadContextObjectId(11) : null;
        var targetProperty = r.NextIsOpening(12) ? PropertyReferenceCodec.Read(r, 12) : null;
        byte? priority = null;
        if (r.NextIsContext(13))
        {
            at = r.AbsolutePosition;
            priority = ServiceHelpers.Priority(r.ReadContextUnsigned(13), at);
        }

        var targetValue = r.NextIsOpening(14) ? ServiceHelpers.ReadAbstract(r, 14) : null;
        var currentValue = r.NextIsOpening(15) ? ServiceHelpers.ReadAbstract(r, 15) : null;
        var result = r.NextIsOpening(16) ? ErrorTypeCodec.Read(r, 16) : null;
        return new AuditNotification(source, op, target)
        {
            SourceTimestamp = sourceTs,
            TargetTimestamp = targetTs,
            SourceObject = sourceObject,
            SourceComment = sourceComment,
            TargetComment = targetComment,
            InvokeId = invokeId,
            SourceUserId = userId,
            SourceUserRole = userRole,
            TargetObject = targetObject,
            TargetProperty = targetProperty,
            TargetPriority = priority,
            TargetValue = targetValue,
            CurrentValue = currentValue,
            Result = result,
        };
    }

    private static void WriteRecipient(BacnetWriter w, byte tag, BacnetRecipient recipient)
    {
        w.WriteOpeningTag(tag);
        recipient.Encode(w);
        w.WriteClosingTag(tag);
    }

    private static BacnetRecipient ReadRecipient(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        var recipient = BacnetRecipient.Decode(r);
        r.ReadClosingTag(tag);
        return recipient;
    }

    public bool Equals(AuditNotification? other) =>
        other is not null && SourceDevice == other.SourceDevice && Operation == other.Operation && TargetDevice == other.TargetDevice
        && SourceTimestamp == other.SourceTimestamp && TargetTimestamp == other.TargetTimestamp && SourceObject == other.SourceObject
        && SourceComment == other.SourceComment && TargetComment == other.TargetComment && InvokeId == other.InvokeId
        && SourceUserId == other.SourceUserId && SourceUserRole == other.SourceUserRole && TargetObject == other.TargetObject
        && TargetProperty == other.TargetProperty && TargetPriority == other.TargetPriority && Result == other.Result
        && ServiceHelpers.SameValues(TargetValue, other.TargetValue) && ServiceHelpers.SameValues(CurrentValue, other.CurrentValue);

    public override int GetHashCode() => HashCode.Combine(SourceDevice, Operation, TargetDevice, TargetObject);
}

/// <summary>(Un)ConfirmedAuditNotification-Request [135 §13]: a list of notifications in [0].</summary>
public sealed record AuditNotificationRequest(IReadOnlyList<AuditNotification> Notifications) : IBacnetService<AuditNotificationRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        foreach (var n in Notifications)
        {
            n.Encode(w);
        }

        w.WriteClosingTag(0);
    }

    public static AuditNotificationRequest Decode(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        var list = new List<AuditNotification>();
        while (!r.NextIsClosing(0))
        {
            list.Add(AuditNotification.Decode(r));
        }

        r.ReadClosingTag(0);
        return new AuditNotificationRequest(list);
    }

    public bool Equals(AuditNotificationRequest? other) => other is not null && Notifications.SequenceEqual(other.Notifications);

    public override int GetHashCode() => Notifications.Count;
}

/// <summary>
/// BACnetAuditLogQueryParameters [135-2020 §13.19]: by target [0] or by source [1]. Our reading of the standard: check
/// against the purchased copy. An address goes in [1] (network and MAC, as in BACnetRecipient).
/// </summary>
public abstract record AuditLogQueryParameters
{
    /// <summary>The operations to include (bit n = <see cref="AuditOperation"/> n); null for all.</summary>
    public BacnetBitString? Operations { get; init; }

    public bool SuccessfulOnly { get; init; }

    internal abstract void Encode(BacnetWriter w);

    internal static AuditLogQueryParameters Decode(BacnetReader r)
    {
        if (r.NextIsOpening(0))
        {
            r.ReadOpeningTag(0);
            var device = r.ReadContextObjectId(0);
            var address = r.NextIsOpening(1) ? BacnetRecipient.Decode(r) : null;
            ObjectIdentifier? obj = r.NextIsContext(2) ? r.ReadContextObjectId(2) : null;
            PropertyIdentifier? prop = r.NextIsContext(3) ? (PropertyIdentifier)r.ReadContextEnumerated(3) : null;
            var at = r.AbsolutePosition;
            var index = r.ReadOptionalContextUnsigned(4);
            uint? arrayIndex = index is { } ix ? ix <= uint.MaxValue ? (uint)ix : throw new BacnetDecodeException(at, "array index exceeds 32 bits") : null;
            byte? priority = null;
            if (r.NextIsContext(5))
            {
                at = r.AbsolutePosition;
                priority = ServiceHelpers.Priority(r.ReadContextUnsigned(5), at);
            }

            var ops = r.NextIsContext(6) ? r.ReadContextBitString(6) : null;
            var successful = r.NextIsContext(7) && r.ReadContextBoolean(7);
            r.ReadClosingTag(0);
            return new AuditQueryByTarget(device) { Address = address, Object = obj, Property = prop, ArrayIndex = arrayIndex, Priority = priority, Operations = ops, SuccessfulOnly = successful };
        }

        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            var device = r.ReadContextObjectId(0);
            var address = r.NextIsOpening(1) ? BacnetRecipient.Decode(r) : null;
            ObjectIdentifier? obj = r.NextIsContext(2) ? r.ReadContextObjectId(2) : null;
            var ops = r.NextIsContext(3) ? r.ReadContextBitString(3) : null;
            var successful = r.NextIsContext(4) && r.ReadContextBoolean(4);
            r.ReadClosingTag(1);
            return new AuditQueryBySource(device) { Address = address, Object = obj, Operations = ops, SuccessfulOnly = successful };
        }

        throw new BacnetDecodeException(r.AbsolutePosition, "expected query parameters by-target [0] or by-source [1]");
    }

    /// <summary>Operations as a bit string with the given ones set.</summary>
    public static BacnetBitString Flags(IEnumerable<AuditOperation> operations)
    {
        var bits = new bool[16];
        foreach (var op in operations)
        {
            bits[(int)op] = true;
        }

        return new BacnetBitString(bits);
    }

    /// <summary>Whether <paramref name="operation"/> is selected (all are when there are no flags).</summary>
    public bool Includes(AuditOperation operation) => Operations is not { } f || ((int)operation < f.Count && f[(int)operation]);

    private protected static void WriteAddress(BacnetWriter w, BacnetRecipient? address)
    {
        if (address is { Device: null })
        {
            address.Encode(w);
        }
    }
}

/// <summary>Query by target [0]: the device acted on, and optionally an object, property, array index and priority.</summary>
public sealed record AuditQueryByTarget(ObjectIdentifier Device) : AuditLogQueryParameters
{
    public BacnetRecipient? Address { get; init; }

    public ObjectIdentifier? Object { get; init; }

    public PropertyIdentifier? Property { get; init; }

    public uint? ArrayIndex { get; init; }

    public byte? Priority { get; init; }

    internal override void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        w.WriteContextObjectId(0, Device);
        WriteAddress(w, Address);
        if (Object is { } o)
        {
            w.WriteContextObjectId(2, o);
        }

        if (Property is { } p)
        {
            w.WriteContextEnumerated(3, (uint)p);
            if (ArrayIndex is { } i)
            {
                w.WriteContextUnsigned(4, i);
            }
        }

        if (Priority is { } pr)
        {
            w.WriteContextUnsigned(5, pr);
        }

        if (Operations is { } ops)
        {
            w.WriteContextBitString(6, ops);
        }

        w.WriteContextBoolean(7, SuccessfulOnly);
        w.WriteClosingTag(0);
    }
}

/// <summary>Query by source [1]: the device (or address) that asked for the change, and optionally its object.</summary>
public sealed record AuditQueryBySource(ObjectIdentifier Device) : AuditLogQueryParameters
{
    public BacnetRecipient? Address { get; init; }

    public ObjectIdentifier? Object { get; init; }

    internal override void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(1);
        w.WriteContextObjectId(0, Device);
        WriteAddress(w, Address);
        if (Object is { } o)
        {
            w.WriteContextObjectId(2, o);
        }

        if (Operations is { } ops)
        {
            w.WriteContextBitString(3, ops);
        }

        w.WriteContextBoolean(4, SuccessfulOnly);
        w.WriteClosingTag(1);
    }
}

/// <summary>AuditLogQuery-Request [135-2020 §13.19].</summary>
public sealed record AuditLogQueryRequest(ObjectIdentifier AuditLog, AuditLogQueryParameters Query, ulong? StartAtSequenceNumber, ushort RequestedCount) : IBacnetService<AuditLogQueryRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, AuditLog);
        w.WriteOpeningTag(1);
        Query.Encode(w);
        w.WriteClosingTag(1);
        if (StartAtSequenceNumber is { } n)
        {
            w.WriteContextUnsigned(2, n);
        }

        w.WriteContextUnsigned(3, RequestedCount);
    }

    public static AuditLogQueryRequest Decode(BacnetReader r)
    {
        var log = r.ReadContextObjectId(0);
        r.ReadOpeningTag(1);
        var query = AuditLogQueryParameters.Decode(r);
        r.ReadClosingTag(1);
        var start = r.ReadOptionalContextUnsigned(2);
        var at = r.AbsolutePosition;
        return new AuditLogQueryRequest(log, query, start, ServiceHelpers.ReadUInt16(r.ReadContextUnsigned(3), at, "requested count"));
    }
}

/// <summary>The datum of an audit log record: log status [0], an audit notification [1] or a time change [2].</summary>
public enum AuditLogDatumKind : byte
{
    LogStatus = 0,
    Notification = 1,
    TimeChange = 2,
}

/// <summary>BACnetAuditLogRecord: a timestamp [0] and a datum [1].</summary>
public sealed record AuditLogRecord(BacnetDateTime Timestamp, AuditLogDatumKind Kind) : IBacnetCodec<AuditLogRecord>
{
    public BacnetBitString? LogStatus { get; init; }

    public AuditNotification? Notification { get; init; }

    /// <summary>Seconds the clock moved.</summary>
    public float? TimeChange { get; init; }

    public static AuditLogRecord Of(BacnetDateTime time, AuditNotification notification) => new(time, AuditLogDatumKind.Notification) { Notification = notification };

    public override string ToString() => Kind switch
    {
        AuditLogDatumKind.Notification => $"{Timestamp}  {Notification}",
        AuditLogDatumKind.TimeChange => $"{Timestamp}  time change {TimeChange?.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture)} s",
        _ => $"{Timestamp}  log status {LogStatus}",
    };

    public void Encode(BacnetWriter w)
    {
        Timestamp.EncodeContext(w, 0);
        w.WriteOpeningTag(1);
        switch (Kind)
        {
            case AuditLogDatumKind.LogStatus: w.WriteContextBitString(0, LogStatus!); break;
            case AuditLogDatumKind.Notification:
                w.WriteOpeningTag(1);
                Notification!.Encode(w);
                w.WriteClosingTag(1);
                break;
            case AuditLogDatumKind.TimeChange: w.WriteContextReal(2, TimeChange!.Value); break;
            default: throw new InvalidOperationException($"audit log datum kind {Kind}");
        }

        w.WriteClosingTag(1);
    }

    public static AuditLogRecord Decode(BacnetReader r)
    {
        var ts = BacnetDateTime.DecodeContext(r, 0);
        r.ReadOpeningTag(1);
        AuditLogRecord record;
        if (r.NextIsContext(0))
        {
            record = new(ts, AuditLogDatumKind.LogStatus) { LogStatus = r.ReadContextBitString(0) };
        }
        else if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            record = Of(ts, AuditNotification.Decode(r));
            r.ReadClosingTag(1);
        }
        else if (r.NextIsContext(2))
        {
            record = new(ts, AuditLogDatumKind.TimeChange) { TimeChange = r.ReadContextReal(2) };
        }
        else
        {
            throw new BacnetDecodeException(r.AbsolutePosition, "expected audit log datum [0] log-status, [1] audit-notification or [2] time-change");
        }

        r.ReadClosingTag(1);
        return record;
    }
}

/// <summary>One record of an AuditLogQuery-ACK: its sequence number [0] and the record [1].</summary>
public sealed record AuditLogRecordResult(ulong SequenceNumber, AuditLogRecord Record) : IBacnetCodec<AuditLogRecordResult>
{
    public override string ToString() => $"#{SequenceNumber}  {Record}";

    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, SequenceNumber);
        w.WriteOpeningTag(1);
        Record.Encode(w);
        w.WriteClosingTag(1);
    }

    public static AuditLogRecordResult Decode(BacnetReader r)
    {
        var seq = r.ReadContextUnsigned(0);
        r.ReadOpeningTag(1);
        var record = AuditLogRecord.Decode(r);
        r.ReadClosingTag(1);
        return new AuditLogRecordResult(seq, record);
    }
}

/// <summary>AuditLogQuery-ACK [135-2020 §13.19]: the log [0], records [1] and no-more-items [2].</summary>
public sealed record AuditLogQueryAck(ObjectIdentifier AuditLog, IReadOnlyList<AuditLogRecordResult> Records, bool NoMoreItems) : IBacnetService<AuditLogQueryAck>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, AuditLog);
        w.WriteOpeningTag(1);
        foreach (var record in Records)
        {
            record.Encode(w);
        }

        w.WriteClosingTag(1);
        w.WriteContextBoolean(2, NoMoreItems);
    }

    public static AuditLogQueryAck Decode(BacnetReader r)
    {
        var log = r.ReadContextObjectId(0);
        r.ReadOpeningTag(1);
        var records = new List<AuditLogRecordResult>();
        while (!r.NextIsClosing(1))
        {
            records.Add(AuditLogRecordResult.Decode(r));
        }

        r.ReadClosingTag(1);
        return new AuditLogQueryAck(log, records, r.ReadContextBoolean(2));
    }

    public bool Equals(AuditLogQueryAck? other) =>
        other is not null && AuditLog == other.AuditLog && NoMoreItems == other.NoMoreItems && Records.SequenceEqual(other.Records);

    public override int GetHashCode() => HashCode.Combine(AuditLog, NoMoreItems);
}
