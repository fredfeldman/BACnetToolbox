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
/// AuditLogQuery-Request [135 §13]. The query parameters (by-target [0] or by-source [1]) are
/// kept as decoded tags until their layout is checked against the purchased standard.
/// </summary>
public sealed record AuditLogQueryRequest(ObjectIdentifier AuditLog, BacnetValue.ConstructedValue QueryParameters, ulong? StartAtSequenceNumber, ushort RequestedCount) : IBacnetService<AuditLogQueryRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, AuditLog);
        w.WriteOpeningTag(1);
        w.WriteValue(QueryParameters);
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
        var at = r.AbsolutePosition;
        if (r.ReadAnyValue() is not BacnetValue.ConstructedValue query)
        {
            throw new BacnetDecodeException(at, "expected query parameters by-target [0] or by-source [1]");
        }

        r.ReadClosingTag(1);
        var start = r.ReadOptionalContextUnsigned(2);
        at = r.AbsolutePosition;
        return new AuditLogQueryRequest(log, query, start, ServiceHelpers.ReadUInt16(r.ReadContextUnsigned(3), at, "requested count"));
    }
}

/// <summary>
/// AuditLogQuery-ACK [135 §13]. Each record is a sequence number [0] and a log record [1], kept
/// as decoded tags.
/// </summary>
public sealed record AuditLogQueryAck(ObjectIdentifier AuditLog, IReadOnlyList<BacnetValue> Records, bool NoMoreItems) : IBacnetService<AuditLogQueryAck>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, AuditLog);
        ServiceHelpers.WriteAbstract(w, 1, Records);
        w.WriteContextBoolean(2, NoMoreItems);
    }

    public static AuditLogQueryAck Decode(BacnetReader r) =>
        new(r.ReadContextObjectId(0), ServiceHelpers.ReadAbstract(r, 1), r.ReadContextBoolean(2));

    public bool Equals(AuditLogQueryAck? other) =>
        other is not null && AuditLog == other.AuditLog && NoMoreItems == other.NoMoreItems && Records.SequenceEqual(other.Records);

    public override int GetHashCode() => HashCode.Combine(AuditLog, NoMoreItems);
}
