using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>The buffer of a simulated Audit Log [135-2020 §12.63]: audit notifications and time changes, numbered.</summary>
public sealed class SimAuditLog(int bufferSize)
{
    private readonly List<(ulong Sequence, DateTime Time, AuditLogRecord Record)> _records = [];
    private ulong _total;

    public int BufferSize { get; } = bufferSize;

    public bool Enabled { get; set; } = true;

    public ulong TotalRecordCount => _total;

    public IReadOnlyList<(ulong Sequence, DateTime Time, AuditLogRecord Record)> Records => _records;

    public void Add(DateTime time, AuditLogRecord record)
    {
        if (!Enabled)
        {
            return;
        }

        _total++;
        _records.Add((_total, time, record));
        if (_records.Count > BufferSize)
        {
            _records.RemoveAt(0);
        }
    }

    public void Clear() => _records.Clear();
}

/// <summary>
/// Auditing on the simulator [135-2020 §13.19–13.21]: with an Audit Log object, every change the device executes
/// (and every failed attempt) is recorded as an audit notification with the requester's address as the source; a
/// time synchronization is a time-change record. AuditLogQuery and ReadRange read the log, and audit notifications
/// from other devices are taken into it.
/// </summary>
public sealed partial class SimulatedDevice
{
    /// <summary>Protocol_Services_Supported bits that need an Audit Log: confirmed audit notification, AuditLogQuery, unconfirmed audit notification.</summary>
    private static readonly int[] AuditServices = [44, 45, 46];

    private IEnumerable<SimAuditLog> AuditLogs => _objects.Select(o => o.Audit).OfType<SimAuditLog>();

    /// <summary>Every record of the device's Audit Logs, oldest first (for tests and the log window).</summary>
    public IReadOnlyList<AuditLogRecord> AuditRecords
    {
        get
        {
            lock (_gate)
            {
                return [.. AuditLogs.SelectMany(l => l.Records).Select(r => r.Record)];
            }
        }
    }

    private static BacnetDateTime Stamp(DateTime t) =>
        new(BacnetDate.FromDate(DateOnly.FromDateTime(t)), new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10)));

    private void AddAudit(AuditLogRecord record)
    {
        var now = Now;
        foreach (var log in AuditLogs)
        {
            log.Add(now, record);
        }
    }

    private static BacnetRecipient Recipient(BacnetAddress a) =>
        a.Remote is { } r ? BacnetRecipient.OfAddress(r.Network, r.Mac) : BacnetRecipient.OfAddress(0, a.Mac ?? []);

    /// <summary>Called under the lock after a confirmed request ran: records the auditable ones.</summary>
    private void Audit(ConfirmedRequest r, ServerReply reply)
    {
        if (!AuditLogs.Any())
        {
            return;
        }

        BacnetError? result;
        switch (reply)
        {
            case ServerReply.Simple or ServerReply.Complex:
                result = null;
                break;
            case ServerReply.ErrorReply e:
                result = ServiceCodec.Decode<BacnetError>(e.ServiceData).Value
                    ?? ServiceCodec.Decode<ElementError>(e.ServiceData).Value?.Error
                    ?? ServiceCodec.Decode<WritePropertyMultipleError>(e.ServiceData).Value?.Error
                    ?? new BacnetError(ErrorClass.Services, ErrorCode.Other);
                break;
            default:
                return;
        }

        var data = r.ServiceData;
        var stamp = BacnetTimeStamp.OfDateTime(Stamp(Now));
        AuditNotification N(AuditOperation op, ObjectIdentifier? target = null) =>
            new(Recipient(r.Source), op, BacnetRecipient.OfDevice(Id)) { TargetTimestamp = stamp, TargetObject = target, Result = result };

        var notes = r.Service switch
        {
            ConfirmedService.WriteProperty when ServiceCodec.Decode<WritePropertyRequest>(data).Value is { } w =>
                [N(AuditOperation.Write, w.ObjectId) with { TargetProperty = new PropertyReference(w.Property, w.ArrayIndex), TargetPriority = w.Priority, TargetValue = w.Value }],
            ConfirmedService.WritePropertyMultiple when ServiceCodec.Decode<WritePropertyMultipleRequest>(data).Value is { } wpm =>
                [.. wpm.Specifications.SelectMany(s => s.Properties.Select(p =>
                    N(AuditOperation.Write, s.ObjectId) with { TargetProperty = new PropertyReference(p.Property, p.ArrayIndex), TargetPriority = p.Priority, TargetValue = p.Value }))],
            ConfirmedService.CreateObject when ServiceCodec.Decode<CreateObjectRequest>(data).Value is { } c =>
                [N(AuditOperation.Create, reply is ServerReply.Complex ok && ServiceCodec.Decode<ObjectIdentifierBody>(ok.ServiceData).Value is { } made ? made.ObjectId
                    : c.ObjectId ?? (c.ObjectType is { } t ? new ObjectIdentifier(t, ObjectIdentifier.MaxInstance) : null))],
            ConfirmedService.DeleteObject when ServiceCodec.Decode<ObjectIdentifierBody>(data).Value is { } d => [N(AuditOperation.Delete, d.ObjectId)],
            ConfirmedService.DeviceCommunicationControl when ServiceCodec.Decode<DeviceCommunicationControlRequest>(data).Value is { } dcc =>
                [N(dcc.EnableDisable == EnableDisable.Enable ? AuditOperation.DeviceEnableComm : AuditOperation.DeviceDisableComm, Id)],
            ConfirmedService.ReinitializeDevice when ServiceCodec.Decode<ReinitializeDeviceRequest>(data).Value is { } re =>
                [N(re.State switch
                {
                    ReinitializedState.StartBackup or ReinitializedState.EndBackup => AuditOperation.DeviceBackup,
                    ReinitializedState.StartRestore or ReinitializedState.EndRestore or ReinitializedState.AbortRestore => AuditOperation.DeviceRestore,
                    _ => AuditOperation.DeviceReset,
                }, Id)],
            ConfirmedService.SubscribeCov when ServiceCodec.Decode<SubscribeCovRequest>(data).Value is { } s => [N(AuditOperation.Subscription, s.MonitoredObject)],
            ConfirmedService.SubscribeCovProperty when ServiceCodec.Decode<SubscribeCovPropertyRequest>(data).Value is { } sp =>
                [N(AuditOperation.Subscription, sp.MonitoredObject) with { TargetProperty = sp.MonitoredProperty }],
            ConfirmedService.SubscribeCovPropertyMultiple when ServiceCodec.Decode<SubscribeCovPropertyMultipleRequest>(data).Value is { } spm =>
                [.. spm.Specifications.Select(s => N(AuditOperation.Subscription, s.MonitoredObject))],
            ConfirmedService.AcknowledgeAlarm when ServiceCodec.Decode<AcknowledgeAlarmRequest>(data).Value is { } ack => [N(AuditOperation.AcknowledgeAlarm, ack.EventObject)],
            ConfirmedService.AtomicWriteFile when ServiceCodec.Decode<AtomicWriteFileRequest>(data).Value is { } f => [N(AuditOperation.Write, f.FileId)],
            _ => (List<AuditNotification>)[],
        };

        var time = Stamp(Now);
        foreach (var n in notes)
        {
            AddAudit(AuditLogRecord.Of(time, n));
        }
    }

    /// <summary>A time synchronization moved the clock: a time-change record (seconds moved).</summary>
    private void AuditTimeChange(TimeSpan moved)
    {
        lock (_gate)
        {
            if (AuditLogs.Any())
            {
                AddAudit(new AuditLogRecord(Stamp(Now), AuditLogDatumKind.TimeChange) { TimeChange = (float)moved.TotalSeconds });
            }
        }
    }

    /// <summary>Audit notifications from another device (an Audit Reporter) go into the Audit Logs as they are.</summary>
    private ServerReply ReceivedAudit(AuditNotificationRequest req)
    {
        if (!AuditLogs.Any())
        {
            return new ServerReply.Reject(RejectReason.UnrecognizedService);
        }

        var time = Stamp(Now);
        foreach (var n in req.Notifications)
        {
            AddAudit(AuditLogRecord.Of(time, n));
        }

        Log?.Invoke($"Audit: {req.Notifications.Count} notification(s) logged");
        return new ServerReply.Simple();
    }

    private void ReceivedUnconfirmedAudit(AuditNotificationRequest req)
    {
        lock (_gate)
        {
            _ = ReceivedAudit(req);
        }
    }

    /// <summary>AuditLogQuery [135-2020 §13.19]: notification records that match, from the start sequence number up, oldest first.</summary>
    private ServerReply AuditLogQuery(AuditLogQueryRequest req)
    {
        if (_byId.GetValueOrDefault(req.AuditLog) is not { Audit: { } log })
        {
            return Error(ErrorClass.Object, _byId.ContainsKey(req.AuditLog) ? ErrorCode.UnsupportedObjectType : ErrorCode.UnknownObject);
        }

        if (req.RequestedCount == 0)
        {
            return Error(ErrorClass.Services, ErrorCode.ParameterOutOfRange);
        }

        var matching = log.Records
            .Where(x => req.StartAtSequenceNumber is not { } start || x.Sequence >= start)
            .Where(x => x.Record.Notification is { } n && Matches(req.Query, n))
            .ToList();
        var page = matching.Take(req.RequestedCount).Select(x => new AuditLogRecordResult(x.Sequence, x.Record)).ToList();
        return new ServerReply.Complex(ServiceCodec.Encode(new AuditLogQueryAck(req.AuditLog, page, page.Count == matching.Count)));
    }

    private static bool Matches(AuditLogQueryParameters q, AuditNotification n)
    {
        if (!q.Includes(n.Operation) || (q.SuccessfulOnly && n.Result is not null))
        {
            return false;
        }

        return q switch
        {
            AuditQueryByTarget t => (t.Address is { } a ? n.TargetDevice == a : n.TargetDevice.Device == t.Device)
                && (t.Object is not { } o || n.TargetObject == o)
                && (t.Property is not { } p || (n.TargetProperty?.Property == p && (t.ArrayIndex is not { } i || n.TargetProperty.ArrayIndex == i)))
                && (t.Priority is not { } pr || n.TargetPriority == pr),
            AuditQueryBySource s => (s.Address is { } a ? n.SourceDevice == a : n.SourceDevice.Device == s.Device)
                && (s.Object is not { } o || n.SourceObject == o),
            _ => false,
        };
    }

    /// <summary>ReadRange of an Audit Log's Log_Buffer: the same rules as a Trend Log's.</summary>
    private ServerReply ReadAuditRange(ConfirmedRequest request, ReadRangeRequest req, SimAuditLog log) =>
        RangeReply(request, req, [.. log.Records.Select(x => (x.Sequence, x.Time, (object)x.Record))], PropertyDatatypes.Find(PropertyIdentifier.LogBuffer, ObjectType.AuditLog)!);
}
