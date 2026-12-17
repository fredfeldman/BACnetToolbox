using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Audit logs (M12a) between the client and the simulator on loopback: the simulated Audit Log records what is done
/// to the device, AuditLogQuery by target and by source with filters and paging, ReadRange of the buffer, and audit
/// notifications in and out.
/// </summary>
public sealed class AuditTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Log = new(ObjectType.AuditLog, 1);
    private static readonly ObjectIdentifier Me = new(ObjectType.Device, 4001);

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var until = DateTime.UtcNow.AddSeconds(5);
        while (!condition() && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        Assert.True(condition());
    }

    /// <summary>A write that works, one that fails, a create and delete, DCC off and on, a COV subscription and a clock change.</summary>
    private static async Task DoChangesAsync(SimulatorTests.Rig rig)
    {
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(42.5f), 8);
        await Assert.ThrowsAsync<BacnetServiceException>(() => rig.WriteAsync(Av1, PropertyIdentifier.ObjectType, BacnetValue.Enumerated(3)));
        var manage = new DeviceManagement(rig.Client);
        var made = await manage.CreateObjectAsync(rig.Address, ObjectType.BinaryValue, null, null);
        await manage.DeleteObjectAsync(rig.Address, made);
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.DeviceCommunicationControl, ServiceCodec.Encode(new DeviceCommunicationControlRequest(1, EnableDisable.Disable, null)));
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.DeviceCommunicationControl, ServiceCodec.Encode(new DeviceCommunicationControlRequest(null, EnableDisable.Enable, null)));
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(7, Av1, false, 60)));
        await manage.SynchronizeTimeAsync(rig.Address, DateTime.Now.AddHours(1), utc: false);
        await WaitUntilAsync(() => rig.Sim.AuditRecords.Count == 8);
    }

    [Fact]
    public async Task The_simulated_audit_log_records_changes_failures_and_clock_moves()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2,al:1");
        await DoChangesAsync(rig);

        var records = rig.Sim.AuditRecords;
        var notes = records.Where(r => r.Kind == AuditLogDatumKind.Notification).Select(r => r.Notification!).ToList();
        Assert.Equal(
            [AuditOperation.Write, AuditOperation.Write, AuditOperation.Create, AuditOperation.Delete, AuditOperation.DeviceDisableComm, AuditOperation.DeviceEnableComm, AuditOperation.Subscription],
            notes.Select(n => n.Operation));
        var write = notes[0];
        Assert.Equal((Av1, PropertyIdentifier.PresentValue, (byte?)8), (write.TargetObject!.Value, write.TargetProperty!.Property, write.TargetPriority));
        Assert.Equal(BacnetValue.Real(42.5f), Assert.Single(write.TargetValue!));
        Assert.Null(write.Result);
        Assert.Equal(Me, write.TargetDevice.Device);
        Assert.Equal(rig.Client.Network.Port.LocalMac, write.SourceDevice.Mac);
        Assert.NotNull(notes[1].Result);
        Assert.Equal(notes[2].TargetObject, notes[3].TargetObject);
        var change = records[^1];
        Assert.Equal(AuditLogDatumKind.TimeChange, change.Kind);
        Assert.InRange(change.TimeChange!.Value, 3500, 3700);

        // Reads are not audited; the log's own properties.
        await rig.ReadAsync(Av1, PropertyIdentifier.PresentValue);
        Assert.Equal(8, rig.Sim.AuditRecords.Count);
        Assert.Equal(BacnetValue.Unsigned(8), Assert.Single(await rig.ReadAsync(Log, PropertyIdentifier.RecordCount)));
        Assert.Equal(BacnetValue.Unsigned(8), Assert.Single(await rig.ReadAsync(Log, PropertyIdentifier.TotalRecordCount)));
        await Assert.ThrowsAsync<BacnetServiceException>(() => rig.ReadAsync(Log, PropertyIdentifier.LogBuffer));

        // Disabled, nothing is recorded; Record_Count = 0 empties the buffer.
        await rig.WriteAsync(Log, PropertyIdentifier.Enable, BacnetValue.Of(false));
        await rig.WriteAsync(Av1, PropertyIdentifier.PresentValue, BacnetValue.Real(1), 8);
        Assert.Equal(8, rig.Sim.AuditRecords.Count);
        await rig.WriteAsync(Log, PropertyIdentifier.RecordCount, BacnetValue.Unsigned(0));
        Assert.Empty(rig.Sim.AuditRecords);
        Assert.Equal(BacnetValue.Unsigned(8), Assert.Single(await rig.ReadAsync(Log, PropertyIdentifier.TotalRecordCount)));
    }

    [Fact]
    public async Task Audit_log_query_filters_by_target_and_by_source_and_pages()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2,al:1");
        await DoChangesAsync(rig);
        var audit = new AuditLogs(rig.Client);

        var (all, complete) = await audit.QueryAllAsync(rig.Address, Log, new AuditQueryByTarget(Me));
        Assert.True(complete);
        Assert.Equal(7, all.Count);
        Assert.Equal([1UL, 2, 3, 4, 5, 6, 7], all.Select(r => r.SequenceNumber));

        // Pages of two come back in order, and the paging stops at the end.
        var (paged, done) = await audit.QueryAllAsync(rig.Address, Log, new AuditQueryByTarget(Me), pageSize: 2);
        Assert.True(done);
        Assert.Equal(all.Select(r => r.SequenceNumber), paged.Select(r => r.SequenceNumber));
        var (first3, more) = await audit.QueryAllAsync(rig.Address, Log, new AuditQueryByTarget(Me), max: 3, pageSize: 2);
        Assert.False(more);
        Assert.Equal(3, first3.Count);
        var page = await audit.QueryAsync(rig.Address, Log, new AuditQueryByTarget(Me), 6, 10);
        Assert.Equal([6UL, 7], page.Records.Select(r => r.SequenceNumber));
        Assert.True(page.NoMoreItems);

        async Task<int> CountAsync(AuditLogQueryParameters q) => (await audit.QueryAllAsync(rig.Address, Log, q)).Records.Count;
        Assert.Equal(1, await CountAsync(new AuditQueryByTarget(Me) { SuccessfulOnly = true, Operations = AuditLogQueryParameters.Flags([AuditOperation.Write]) }));
        Assert.Equal(2, await CountAsync(new AuditQueryByTarget(Me) { Object = Av1, Operations = AuditLogQueryParameters.Flags([AuditOperation.Write]) }));
        Assert.Equal(1, await CountAsync(new AuditQueryByTarget(Me) { Object = Av1, Property = PropertyIdentifier.PresentValue }));
        Assert.Equal(1, await CountAsync(new AuditQueryByTarget(Me) { Priority = 8 }));
        Assert.Equal(2, await CountAsync(new AuditQueryByTarget(Me) { Operations = AuditLogQueryParameters.Flags([AuditOperation.DeviceDisableComm, AuditOperation.DeviceEnableComm]) }));
        Assert.Equal(0, await CountAsync(new AuditQueryByTarget(new ObjectIdentifier(ObjectType.Device, 99))));

        var me = BacnetRecipient.OfAddress(0, rig.Client.Network.Port.LocalMac!);
        Assert.Equal(7, await CountAsync(new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, ObjectIdentifier.MaxInstance)) { Address = me }));
        Assert.Equal(0, await CountAsync(new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, ObjectIdentifier.MaxInstance)) { Address = BacnetRecipient.OfAddress(0, [10, 0, 0, 9, 0xBA, 0xC0]) }));
        Assert.Equal(0, await CountAsync(new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, 12))));

        // Wrong objects and counts are the device's errors.
        await Assert.ThrowsAsync<BacnetServiceException>(() => audit.QueryAsync(rig.Address, new ObjectIdentifier(ObjectType.AuditLog, 2), new AuditQueryByTarget(Me), null, 5));
        await Assert.ThrowsAsync<BacnetServiceException>(() => audit.QueryAsync(rig.Address, Av1, new AuditQueryByTarget(Me), null, 5));
        await Assert.ThrowsAsync<BacnetServiceException>(() => audit.QueryAsync(rig.Address, Log, new AuditQueryByTarget(Me), null, 0));
        Assert.Equal([Log], await AuditLogs.FindAsync(new DeviceExplorer(rig.Client), rig.Address, Me));
    }

    [Fact]
    public async Task ReadRange_reads_the_buffer_as_typed_records_and_the_services_are_announced()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2,al:1");
        await DoChangesAsync(rig);
        var ack = await new DeviceManagement(rig.Client).ReadRangeAsync(rig.Address, Log, PropertyIdentifier.LogBuffer, null, new ReadRangeRequest.RangeSpec(ReadRangeRequest.RangeKind.ByPosition, 1, null, 3));
        Assert.Equal(3u, ack.ItemCount);
        var typed = PropertyDatatypes.Decode(PropertyIdentifier.LogBuffer, null, ack.ItemData, ObjectType.AuditLog);
        Assert.True(typed.Success);
        var first = Assert.IsType<AuditLogRecord>(typed.Value!.Items[0]);
        Assert.Equal(AuditOperation.Write, first.Notification!.Operation);
        var lines = BacnetText.FormatProperty(Log, PropertyIdentifier.LogBuffer, null, ack.ItemData).ToList();
        Assert.Contains("write analog-value,1 present-value @8 = 42.5", lines[0], StringComparison.Ordinal);
        Assert.EndsWith(": ok", lines[0], StringComparison.Ordinal);

        var pss = Assert.IsType<BacnetValue.BitStringValue>(Assert.Single(await rig.ReadAsync(Me, PropertyIdentifier.ProtocolServicesSupported))).Value;
        Assert.True(pss[44] && pss[45] && pss[46]);
        await using var plain = await SimulatorTests.Rig.StartAsync("av:1");
        var none = Assert.IsType<BacnetValue.BitStringValue>(Assert.Single(await plain.ReadAsync(Me, PropertyIdentifier.ProtocolServicesSupported))).Value;
        Assert.False(none[45]);
        await Assert.ThrowsAsync<BacnetServiceException>(() => new AuditLogs(plain.Client).QueryAsync(plain.Address, Log, new AuditQueryByTarget(Me), null, 5));
    }

    [Fact]
    public async Task Audit_notifications_from_other_devices_are_logged_and_heard()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:1,al:1");
        var reporter = new ObjectIdentifier(ObjectType.Device, 77);
        var note = new AuditNotification(BacnetRecipient.OfDevice(new ObjectIdentifier(ObjectType.Device, 5)), AuditOperation.Write, BacnetRecipient.OfDevice(reporter))
        {
            TargetObject = Av1, SourceComment = BacnetCharacterString.Utf8("from the BMS"),
        };
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.ConfirmedAuditNotification, ServiceCodec.Encode(new AuditNotificationRequest([note])));
        await rig.Client.SendUnconfirmedAsync(rig.Address, UnconfirmedService.UnconfirmedAuditNotification, new AuditNotificationRequest([note with { Operation = AuditOperation.Delete }]));
        await WaitUntilAsync(() => rig.Sim.AuditRecords.Count == 2);
        var byReporter = await new AuditLogs(rig.Client).QueryAllAsync(rig.Address, Log, new AuditQueryByTarget(reporter));
        Assert.Equal(2, byReporter.Records.Count);
        Assert.Equal(2, (await new AuditLogs(rig.Client).QueryAllAsync(rig.Address, Log, new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, 5)))).Records.Count);

        // A second client on loopback sends this one notifications; confirmed ones are acknowledged.
        var otherUdp = LoopbackDevice.FreePort();
        await using var other = new BacnetClient(new NetworkLayer(await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = otherUdp, ReuseAddress = false })),
            new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });
        var listener = new AuditLogs(rig.Client);
        var heard = new List<AuditHeard>();
        var listening = listener.ListenAsync(TimeSpan.FromSeconds(2), h => { lock (heard) { heard.Add(h); } });
        var me = new BacnetAddress(rig.Client.Network.Port.LocalMac);
        await other.SendUnconfirmedAsync(me, UnconfirmedService.UnconfirmedAuditNotification, new AuditNotificationRequest([note]));
        await other.SendConfirmedAsync(me, ConfirmedService.ConfirmedAuditNotification, ServiceCodec.Encode(new AuditNotificationRequest([note, note with { Operation = AuditOperation.Create }])));
        var all = await listening;
        Assert.Equal(3, all.Count);
        Assert.Equal([false, true, true], all.Select(h => h.Confirmed));
        Assert.Contains("from the BMS", all[0].Notification.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Operations_parse_by_name_and_query_flags_select_them()
    {
        Assert.Equal(AuditOperation.DeviceDisableComm, AuditLogs.ParseOperation("device-disable-comm"));
        Assert.Equal(AuditOperation.Write, AuditLogs.ParseOperation(" Write "));
        Assert.Throws<FormatException>(() => AuditLogs.ParseOperation("3"));
        Assert.Throws<FormatException>(() => AuditLogs.ParseOperation("sneeze"));
        var q = new AuditQueryByTarget(Me) { Operations = AuditLogQueryParameters.Flags([AuditOperation.Create, AuditOperation.General]) };
        Assert.True(q.Includes(AuditOperation.Create) && q.Includes(AuditOperation.General));
        Assert.False(q.Includes(AuditOperation.Write));
        Assert.True(new AuditQueryByTarget(Me).Includes(AuditOperation.Write));
    }

    [Fact]
    public void A_count_profile_trend_log_logs_an_object_that_exists()
    {
        var profile = SimProfile.FromCounts("av:2,tl:1", new SimDeviceOptions { Instance = 4001 });
        Assert.Equal("analog-value:1", profile.Objects.Single(o => o.Type == "trend-log").Logs);
        Assert.Equal("analog-input:1", SimProfile.FromCounts("ai:1,av:1,tl:1", new SimDeviceOptions { Instance = 4001 }).Objects.Single(o => o.Type == "trend-log").Logs);
    }

    [Fact]
    public async Task Records_become_rows_and_csv_with_failures_marked_and_formulas_guarded()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2,al:1");
        await DoChangesAsync(rig);
        var (records, _) = await new AuditLogs(rig.Client).QueryAllAsync(rig.Address, Log, new AuditQueryByTarget(Me));
        var lines = records.Select(AuditCsv.Line).ToList();
        var write = lines[0];
        Assert.Equal(("write", "analog-value,1 present-value @8", "42.5", "ok", false), (write.Operation, write.Target, write.Value, write.Result, write.Failed));
        Assert.Equal(Me.ToString(), write.TargetDevice);
        Assert.Matches(@"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{2}$", write.Time);
        Assert.True(lines[1].Failed);
        Assert.StartsWith("failed ", lines[1].Result, StringComparison.Ordinal);
        Assert.Equal(write.Text, records[0].ToString());

        // The clock move, from the buffer (AuditLogQuery returns notifications only).
        var change = AuditCsv.Line(new AuditLogRecordResult(9, rig.Sim.AuditRecords[^1]));
        Assert.Equal("time-change", change.Operation);
        Assert.Matches(@"^\+\d+(\.\d+)? s$", change.Value);
        Assert.InRange(double.Parse(change.Value[1..^2], System.Globalization.CultureInfo.InvariantCulture), 3500, 3700);

        // A device's comment is text from outside: quoted when it has commas, and never a formula.
        var evil = new AuditNotification(BacnetRecipient.OfDevice(new ObjectIdentifier(ObjectType.Device, 5)), AuditOperation.Write, BacnetRecipient.OfDevice(Me))
        {
            SourceComment = BacnetCharacterString.Utf8("=HYPERLINK(\"x\",\"y\")"),
            TargetValue = [BacnetValue.Real(-5)],
            TargetObject = Av1,
            TargetProperty = new PropertyReference(PropertyIdentifier.PresentValue),
        };
        using var csv = new StringWriter();
        AuditCsv.Write(csv, [records[0], new AuditLogRecordResult(10, AuditLogRecord.Of(rig.Sim.AuditRecords[0].Timestamp, evil))]);
        var rows = csv.ToString().Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal("sequence,time,operation,target_device,target,value,previous,source,result,comment", rows[0]);
        Assert.Equal(3, rows.Length);
        Assert.Contains(",42.5,,", rows[1], StringComparison.Ordinal);
        Assert.Contains(",-5,,", rows[2], StringComparison.Ordinal);
        Assert.EndsWith(",ok,\"'=HYPERLINK(\"\"x\"\",\"\"y\"\")\"", rows[2], StringComparison.Ordinal);
    }
}
