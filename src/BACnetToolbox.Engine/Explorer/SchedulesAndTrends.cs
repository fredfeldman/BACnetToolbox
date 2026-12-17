using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>A Schedule object's timetable [135 §12.24].</summary>
public sealed record ScheduleData(
    ObjectIdentifier Id,
    IReadOnlyList<DailySchedule>? Weekly,
    IReadOnlyList<SpecialEvent>? Exceptions,
    DateRange? EffectivePeriod,
    BacnetValue? Default,
    BacnetValue? PresentValue,
    IReadOnlyList<ReadResult> Raw);

/// <summary>One Log_Buffer entry with its sequence number, when the device gave one.</summary>
public sealed record TrendRecord(ulong? Sequence, LogRecord Record);

/// <summary>Schedule and Calendar editing, and Trend Log download by ReadRange [135 §15.8].</summary>
public sealed class SchedulesAndTrends(BacnetClient client)
{
    private static readonly PropertyIdentifier[] ScheduleProperties =
    [
        PropertyIdentifier.WeeklySchedule, PropertyIdentifier.ExceptionSchedule, PropertyIdentifier.EffectivePeriod,
        PropertyIdentifier.ScheduleDefault, PropertyIdentifier.PresentValue,
    ];

    private readonly DeviceExplorer _explorer = new(client);

    public async Task<ScheduleData> ReadScheduleAsync(BacnetAddress address, ObjectIdentifier schedule, CancellationToken cancellationToken = default)
    {
        var rows = await _explorer.ReadPropertiesAsync(address, schedule, ScheduleProperties, cancellationToken).ConfigureAwait(false);
        List<T>? Items<T>(PropertyIdentifier p) =>
            rows.FirstOrDefault(r => r.Property == p) is { } row && DeviceExplorer.Typed(schedule, row) is { } t ? [.. t.Items.Cast<T>()] : null;
        BacnetValue? Single(PropertyIdentifier p) => rows.FirstOrDefault(r => r.Property == p)?.Value is [var v] ? v : null;

        return new ScheduleData(
            schedule,
            Items<DailySchedule>(PropertyIdentifier.WeeklySchedule),
            Items<SpecialEvent>(PropertyIdentifier.ExceptionSchedule),
            Items<DateRange>(PropertyIdentifier.EffectivePeriod)?.FirstOrDefault(),
            Single(PropertyIdentifier.ScheduleDefault),
            Single(PropertyIdentifier.PresentValue),
            rows);
    }

    /// <summary>Write the whole Weekly_Schedule: 7 days, Monday first.</summary>
    public Task WriteWeeklyAsync(BacnetAddress address, ObjectIdentifier schedule, IReadOnlyList<DailySchedule> week, CancellationToken cancellationToken = default)
    {
        if (week.Count != 7)
        {
            throw new ArgumentException("A weekly schedule has 7 days, Monday first.", nameof(week));
        }

        return WriteTypedAsync(address, schedule, PropertyIdentifier.WeeklySchedule, week, cancellationToken);
    }

    public Task WriteExceptionsAsync(BacnetAddress address, ObjectIdentifier schedule, IReadOnlyList<SpecialEvent> exceptions, CancellationToken cancellationToken = default) =>
        WriteTypedAsync(address, schedule, PropertyIdentifier.ExceptionSchedule, exceptions, cancellationToken);

    public async Task<IReadOnlyList<CalendarEntry>> ReadCalendarAsync(BacnetAddress address, ObjectIdentifier calendar, CancellationToken cancellationToken = default)
    {
        var row = await _explorer.ReadOneAsync(address, calendar, PropertyIdentifier.DateList, cancellationToken).ConfigureAwait(false);
        return DeviceExplorer.Typed(calendar, row) is { } t ? [.. t.Items.Cast<CalendarEntry>()] : [];
    }

    public Task WriteCalendarAsync(BacnetAddress address, ObjectIdentifier calendar, IReadOnlyList<CalendarEntry> dates, CancellationToken cancellationToken = default) =>
        WriteTypedAsync(address, calendar, PropertyIdentifier.DateList, dates, cancellationToken);

    private Task WriteTypedAsync<T>(BacnetAddress address, ObjectIdentifier obj, PropertyIdentifier property, IReadOnlyList<T> items, CancellationToken cancellationToken)
        where T : notnull
    {
        var datatype = PropertyDatatypes.Find(property, obj.Type) ?? throw new InvalidOperationException($"No datatype for {BacnetNames.Of(property)}.");
        var values = PropertyDatatypes.Encode(new TypedPropertyValue(datatype, [.. items.Cast<object>()]));
        return client.WritePropertyAsync(address, obj, property, values, null, null, cancellationToken);
    }

    /// <summary>
    /// Download a Trend Log's buffer, oldest first, in chunks by ReadRange (by position). Devices without
    /// ReadRange are read with ReadProperty of Log_Buffer instead. With <paramref name="newest"/> the last
    /// <paramref name="maxRecords"/> are read (still oldest first), when the log says its Record_Count.
    /// </summary>
    public async Task<IReadOnlyList<TrendRecord>> ReadTrendLogAsync(BacnetAddress address, ObjectIdentifier log, int maxRecords = 100_000, IProgress<(int Done, int Total)>? progress = null, bool newest = false, CancellationToken cancellationToken = default)
    {
        var count = 0;
        try
        {
            if (await client.ReadPropertyAsync(address, log, PropertyIdentifier.RecordCount, null, cancellationToken).ConfigureAwait(false) is [BacnetValue.UnsignedValue { Value: var c }])
            {
                count = (int)Math.Min(c, int.MaxValue);
            }
        }
        catch (BacnetServiceException)
        {
        }

        var peer = client.GetPeer(address);

        // A log record is ~20 octets (time stamp, value, status flags).
        var chunk = peer.Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedTransmit ? 200 : Math.Clamp((peer.MaxApdu - 30) / 22, 1, 200);
        var records = new List<TrendRecord>();
        uint position = 1;
        var skipped = 0;
        if (newest && count > maxRecords)
        {
            skipped = count - maxRecords;
            position = (uint)skipped + 1;
        }
        try
        {
            while (records.Count < maxRecords)
            {
                // Never ask past Record_Count: some devices (YABE's DemoServer among them) fail the whole
                // request instead of returning the records they have.
                var want = Math.Min(chunk, maxRecords - records.Count);
                if (count > skipped + records.Count)
                {
                    want = Math.Min(want, count - skipped - records.Count);
                }

                var request = new ReadRangeRequest(log, PropertyIdentifier.LogBuffer, null, new ReadRangeRequest.RangeSpec(ReadRangeRequest.RangeKind.ByPosition, position, null, want));
                var ack = await ReadRangeAsync(address, request, cancellationToken).ConfigureAwait(false);
                var items = DecodeRecords(log, ack.ItemData);
                for (var i = 0; i < items.Count; i++)
                {
                    records.Add(new TrendRecord(ack.FirstSequenceNumber is { } first ? first + (ulong)i : null, items[i]));
                }

                progress?.Report((records.Count, Math.Max(count - skipped, records.Count)));
                var moreItems = ack.ResultFlags.Count > 2 && ack.ResultFlags[2];
                if (ack.ItemCount == 0 || !moreItems)
                {
                    break;
                }

                position += ack.ItemCount;
            }

            return records;
        }
        catch (BacnetServiceException ex) when (ex.RejectReason is RejectReason.UnrecognizedService || ex.BasicError?.Code is ErrorCode.ServiceRequestDenied)
        {
            var all = await client.ReadPropertyAsync(address, log, PropertyIdentifier.LogBuffer, null, cancellationToken).ConfigureAwait(false);
            var decoded = DecodeRecords(log, all);
            return [.. (newest ? decoded.TakeLast(maxRecords) : decoded.Take(maxRecords)).Select(r => new TrendRecord(null, r))];
        }
    }

    /// <summary>ReadRange, accepting the malformed log records of YABE-based devices (see <see cref="LogRecordRepair"/>).</summary>
    private async Task<ReadRangeAck> ReadRangeAsync(BacnetAddress address, ReadRangeRequest request, CancellationToken cancellationToken)
    {
        var response = await client.SendConfirmedAsync(address, ConfirmedService.ReadRange, ServiceCodec.Encode(request), cancellationToken).ConfigureAwait(false);
        var data = response.ServiceData ?? throw new InvalidOperationException("ReadRange got a SimpleACK where a ComplexACK was expected.");
        var decoded = ServiceCodec.Decode<ReadRangeAck>(data);
        if (decoded.Success && TryDecodeRecords(request.ObjectId, decoded.Value!.ItemData) is not null)
        {
            return decoded.Value;
        }

        if (LogRecordRepair.RepairReadRangeAck(data) is { } repaired
            && ServiceCodec.Decode<ReadRangeAck>(repaired) is { Success: true, Value: { } fixedAck }
            && TryDecodeRecords(request.ObjectId, fixedAck.ItemData) is not null)
        {
            return fixedAck;
        }

        throw new InvalidOperationException($"Could not decode ReadRange-ACK: {(decoded.Success ? "log records do not decode" : decoded.Error!.ToString())}");
    }

    private static List<LogRecord>? TryDecodeRecords(ObjectIdentifier log, IReadOnlyList<BacnetValue> items)
    {
        var decoded = PropertyDatatypes.Decode(PropertyIdentifier.LogBuffer, null, items, ObjectType.TrendLog);
        return decoded.Success ? [.. decoded.Value!.Items.Cast<LogRecord>()] : null;
    }

    private static List<LogRecord> DecodeRecords(ObjectIdentifier log, IReadOnlyList<BacnetValue> items)
    {
        var decoded = PropertyDatatypes.Decode(PropertyIdentifier.LogBuffer, null, items, ObjectType.TrendLog);
        return decoded.Success ? [.. decoded.Value!.Items.Cast<LogRecord>()] : throw new InvalidOperationException($"Log_Buffer of {log} did not decode: {decoded.Error}");
    }
}

/// <summary>A router and the networks it says it reaches (I-Am-Router-To-Network [135 §6.4.2]).</summary>
public sealed record RouterInfo(byte[] Mac, IReadOnlyList<ushort> Networks)
{
    public BacnetAddress Address => new(Mac);
}

/// <summary>Router discovery for the network map.</summary>
public static class NetworkDiscovery
{
    /// <summary>Broadcast Who-Is-Router-To-Network and collect the answers for <paramref name="listen"/>.</summary>
    public static async Task<IReadOnlyList<RouterInfo>> FindRoutersAsync(NetworkLayer network, TimeSpan listen, CancellationToken cancellationToken = default)
    {
        var found = new Dictionary<string, HashSet<ushort>>();
        var macs = new Dictionary<string, byte[]>();
        void OnMessage(BacnetAddress source, Npdu npdu)
        {
            if (npdu.MessageType != NetworkMessageType.IAmRouterToNetwork || source.Mac is not { } mac)
            {
                return;
            }

            var key = Convert.ToHexString(mac);
            lock (found)
            {
                if (!found.TryGetValue(key, out var nets))
                {
                    found[key] = nets = [];
                    macs[key] = mac;
                }

                var span = npdu.Payload.Span;
                for (var i = 0; i + 1 < span.Length; i += 2)
                {
                    nets.Add((ushort)((span[i] << 8) | span[i + 1]));
                }
            }
        }

        network.NetworkMessageReceived += OnMessage;
        try
        {
            await network.SendNetworkMessageAsync(BacnetAddress.LocalBroadcast, NetworkMessageType.WhoIsRouterToNetwork, ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
            await Task.Delay(listen, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            network.NetworkMessageReceived -= OnMessage;
        }

        lock (found)
        {
            return [.. found.Select(kv => new RouterInfo(macs[kv.Key], [.. kv.Value.Order()]))];
        }
    }
}
