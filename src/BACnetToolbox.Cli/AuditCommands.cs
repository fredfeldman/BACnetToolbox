using System.CommandLine;
using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Cli;

/// <summary>
/// Audit logs [135-2020 §13.19–13.21]: query a device's Audit Log (AuditLogQuery) and listen for audit notifications.
/// Reads only.
/// </summary>
internal static class AuditCommands
{
    public static Command Build()
    {
        var audit = new Command("audit", "Audit logs: who changed what on a device. query (AuditLogQuery) and listen (audit notifications). Reads only.");
        audit.Add(Query());
        audit.Add(Listen());
        return audit;
    }

    private static void AddConnection(Command cmd)
    {
        foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
        {
            cmd.Add(o);
        }
    }

    private static Command Query()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number (the one holding the Audit Log)." };
        var log = new Option<string?>("--log") { Description = "Audit Log object, e.g. audit-log:1 or al:1 (default: the device's first)." };
        var target = new Option<uint?>("--target") { Description = "Records about changes to this device (default: the device itself)." };
        var obj = new Option<string?>("--object") { Description = "Only changes to this object, e.g. av:1." };
        var property = new Option<string?>("--property") { Description = "Only changes to this property (with --object), e.g. pv." };
        var priority = new Option<byte?>("--priority") { Description = "Only writes at this priority (1–16)." };
        var sourceDevice = new Option<uint?>("--source-device") { Description = "Query by source: changes asked for by this device." };
        var sourceAddress = new Option<string?>("--source-address") { Description = "Query by source: changes asked for from this address (ip:port), e.g. a tool without a device object." };
        var operations = new Option<string?>("--operations") { Description = "Only these operations, comma separated: write, create, delete, device-disable-comm, device-reset, subscription …" };
        var successful = new Option<bool>("--successful") { Description = "Only changes that worked." };
        var start = new Option<ulong?>("--start") { Description = "Start at this sequence number." };
        var count = new Option<int>("--count", "-n") { Description = "Records to read at most.", DefaultValueFactory = _ => 100 };
        var cmd = new Command("query", "Read a device's Audit Log with AuditLogQuery, by target (default) or by source, oldest first.")
        {
            device, log, target, obj, property, priority, sourceDevice, sourceAddress, operations, successful, start, count,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var n = p.GetValue(count);
            if (n is < 1 or > 100_000)
            {
                throw new FormatException("--count is 1 … 100000.");
            }

            if (p.GetValue(priority) is { } pr && pr is < 1 or > 16)
            {
                throw new FormatException("--priority is 1 … 16.");
            }

            var flags = p.GetValue(operations) is { } ops
                ? AuditLogQueryParameters.Flags(ops.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(AuditLogs.ParseOperation))
                : null;
            ObjectIdentifier? objectId = p.GetValue(obj) is { } o ? BacnetParse.ParseObject(o) : null;
            PropertyIdentifier? prop = p.GetValue(property) is { } pt ? BacnetParse.ParseProperty(pt) : null;
            var bySource = p.GetValue(sourceDevice) is not null || p.GetValue(sourceAddress) is not null;
            if (bySource && (p.GetValue(target) is not null || prop is not null || p.GetValue(priority) is not null))
            {
                throw new FormatException("--source-device/--source-address query by source: --target, --property and --priority are for queries by target.");
            }

            var instance = p.GetValue(device);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            var deviceId = new ObjectIdentifier(ObjectType.Device, instance);
            ObjectIdentifier logId;
            if (p.GetValue(log) is { } l)
            {
                logId = BacnetParse.ParseObject(l);
            }
            else
            {
                var logs = await AuditLogs.FindAsync(new DeviceExplorer(client), address, deviceId, ct);
                if (logs.Count == 0)
                {
                    Console.Error.WriteLine($"Device {instance} has no Audit Log object.");
                    return Commands.DeviceError;
                }

                logId = logs[0];
                if (logs.Count > 1)
                {
                    Console.Error.WriteLine($"Device {instance} has {logs.Count} Audit Logs; reading {logId} (--log picks another).");
                }
            }

            AuditLogQueryParameters query;
            if (bySource)
            {
                var from = p.GetValue(sourceAddress) is { } sa ? BacnetRecipient.OfAddress(0, await Connection.ParseAddressAsync(client.Network.Port, sa, ct)) : null;
                query = new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, p.GetValue(sourceDevice) ?? ObjectIdentifier.MaxInstance))
                {
                    Address = from, Object = objectId, Operations = flags, SuccessfulOnly = p.GetValue(successful),
                };
            }
            else
            {
                query = new AuditQueryByTarget(new ObjectIdentifier(ObjectType.Device, p.GetValue(target) ?? instance))
                {
                    Object = objectId, Property = prop, Priority = p.GetValue(priority), Operations = flags, SuccessfulOnly = p.GetValue(successful),
                };
            }

            var (records, complete) = await new AuditLogs(client).QueryAllAsync(address, logId, query, p.GetValue(start), n, cancellationToken: ct);
            foreach (var r in records)
            {
                Console.WriteLine(Format(r));
            }

            Console.Error.WriteLine(complete
                ? $"{records.Count} record(s) from {logId}; no more."
                : $"{records.Count} record(s) from {logId}; more: --start {records[^1].SequenceNumber + 1}");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Listen()
    {
        var seconds = Durations.Until();
        var cmd = new Command("listen", "Print audit notifications sent to this PC (or broadcast) as they arrive; confirmed ones are acknowledged.") { seconds };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            var stop = p.GetValue(seconds) ?? 0;
            Console.Error.WriteLine(stop > 0 ? $"Listening for {stop.ToString(CultureInfo.InvariantCulture)} s…" : "Listening; Ctrl+C to stop…");
            try
            {
                await new AuditLogs(client).ListenAsync(stop > 0 ? TimeSpan.FromSeconds(stop) : Timeout.InfiniteTimeSpan,
                    h => Console.WriteLine($"{h.TimeUtc.ToLocalTime():HH:mm:ss}  from {h.From}{(h.Confirmed ? " (confirmed)" : "")}  {h.Notification}"), ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>"#12  2026-12-16 (Wed) 10:43:23.06  write analog-value,1 present-value @8 = 42.5 on device,4601 by 127.0.0.1:50060: ok".</summary>
    internal static string Format(AuditLogRecordResult r) => $"#{r.SequenceNumber}  {r.Record}";
}
