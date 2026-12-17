using System.Globalization;
using System.Text.Json;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Hosting;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Audit logs (M12, PLAN §3.15), all read level: a device's Audit Log objects, AuditLogQuery by target or by source
/// with paging, and listening for audit notifications sent to this PC (each one is also an "audit" event). Nothing
/// here changes a device; confirmed notifications are acknowledged, as BACnet requires.
/// </summary>
internal static class AuditEndpoints
{
    /// <summary>Records one query returns at most; page on with start.</summary>
    public const int MaxCount = 1000;

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapGet("/devices/{instance}/audit-logs", async (uint instance, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var explorer = Explorer(session);
            return await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                var logs = await AuditLogs.FindAsync(explorer, device.Address, device.IAm.Device, ctx.RequestAborted);
                var named = await explorer.ReadObjectNamesAsync(device.Address, logs, cancellationToken: ctx.RequestAborted);
                return named.Select(o => ApiJson.Object(o.Id, o.Name)).ToList();
            }, ctx.RequestAborted);
        });

        api.MapPost("/devices/{instance}/audit-logs/query", async (uint instance, AuditQueryApiRequest? body, HttpContext ctx) =>
        {
            body ??= new AuditQueryApiRequest();
            var device = ApiEndpoints.Device(session, instance);
            var client = session.ConnectedClient;
            var count = body.Count ?? 100;
            if (count is < 1 or > MaxCount)
            {
                throw new ArgumentException($"count is 1 … {MaxCount}; page on with start.");
            }

            var query = await Query(session, instance, body, ctx.RequestAborted);
            return await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                ObjectIdentifier log;
                if (string.IsNullOrWhiteSpace(body.Log))
                {
                    var logs = await AuditLogs.FindAsync(Explorer(session), device.Address, device.IAm.Device, ctx.RequestAborted);
                    log = logs.Count > 0 ? logs[0] : throw new KeyNotFoundException($"Device {instance} has no Audit Log object.");
                }
                else
                {
                    log = BacnetParse.ParseObject(body.Log.Trim());
                    if (log.Type != ObjectType.AuditLog)
                    {
                        throw new ArgumentException($"{log} is not an Audit Log (log is e.g. audit-log:1 or al:1).");
                    }
                }

                var (records, complete) = await new AuditLogs(client).QueryAllAsync(device.Address, log, query, body.Start, count, cancellationToken: ctx.RequestAborted);
                return new AuditQueryView(log.ToString(), [.. records.Select(Record)], complete, complete || records.Count == 0 ? null : records[^1].SequenceNumber + 1);
            }, ctx.RequestAborted);
        });

        api.MapPost("/audit-notifications/listen", (AuditListenRequest? body, HttpContext ctx) =>
        {
            var client = session.ConnectedClient;
            var seconds = body?.Seconds ?? 10;
            if (seconds is not (> 0 and <= ManageEndpoints.MaxListenSeconds) || double.IsNaN(seconds))
            {
                throw new ArgumentException($"seconds must be more than 0 and at most {ManageEndpoints.MaxListenSeconds}.");
            }

            if (server.Jobs.Running("audit-listen") is { } running)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"An audit-listen is already running: {running.Id}.");
            }

            server.Audit(ctx, $"listen for audit notifications, {seconds.ToString(CultureInfo.InvariantCulture)} s");
            var job = server.Jobs.Start("audit-listen", async (job, ct) =>
            {
                job.Report(null, null, $"listening {seconds.ToString(CultureInfo.InvariantCulture)} s");
                var heard = await new AuditLogs(client).ListenAsync(TimeSpan.FromSeconds(seconds), h => server.Events.Publish("audit", Heard(h)), ct);
                return heard.Select(Heard).ToList();
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });
    }

    /// <summary>The query parameters: by source when sourceDevice or sourceAddress is given, otherwise by target.</summary>
    private static async Task<AuditLogQueryParameters> Query(ToolboxSession session, uint instance, AuditQueryApiRequest body, CancellationToken ct)
    {
        if (body.Priority is { } pr && pr is < 1 or > 16)
        {
            throw new ArgumentException("priority is 1 … 16.");
        }

        if (body.Target > ObjectIdentifier.MaxInstance || body.SourceDevice > ObjectIdentifier.MaxInstance)
        {
            throw new ArgumentException($"A device instance is 0 … {ObjectIdentifier.MaxInstance}.");
        }

        var flags = Operations(body.Operations) is { } ops ? AuditLogQueryParameters.Flags(ops) : null;
        ObjectIdentifier? obj = string.IsNullOrWhiteSpace(body.Object) ? null : BacnetParse.ParseObject(body.Object.Trim());
        PropertyIdentifier? prop = string.IsNullOrWhiteSpace(body.Property) ? null : BacnetParse.ParseProperty(body.Property.Trim());
        var successful = body.Successful ?? false;
        var bySource = body.SourceDevice is not null || !string.IsNullOrWhiteSpace(body.SourceAddress);
        if (!bySource)
        {
            return new AuditQueryByTarget(new ObjectIdentifier(ObjectType.Device, body.Target ?? instance))
            {
                Object = obj, Property = prop, Priority = (byte?)body.Priority, Operations = flags, SuccessfulOnly = successful,
            };
        }

        if (body.Target is not null || prop is not null || body.Priority is not null)
        {
            throw new ArgumentException("sourceDevice and sourceAddress query by source: target, property and priority are for queries by target.");
        }

        var from = string.IsNullOrWhiteSpace(body.SourceAddress) ? null
            : BacnetRecipient.OfAddress(0, await LinkAddress.ParseAsync(session.ConnectedClient.Network.Port, body.SourceAddress.Trim(), ct));
        return new AuditQueryBySource(new ObjectIdentifier(ObjectType.Device, body.SourceDevice ?? ObjectIdentifier.MaxInstance))
        {
            Address = from, Object = obj, Operations = flags, SuccessfulOnly = successful,
        };
    }

    /// <summary>Operations: a list ["write", "create"] or text "write, create"; none for every operation.</summary>
    internal static IReadOnlyList<AuditOperation>? Operations(JsonElement operations)
    {
        IEnumerable<string> names = operations.ValueKind switch
        {
            JsonValueKind.Undefined or JsonValueKind.Null => [],
            JsonValueKind.String => operations.GetString()!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
            JsonValueKind.Array => operations.EnumerateArray().Select(e => e.ValueKind == JsonValueKind.String
                ? e.GetString()!
                : throw new ArgumentException("operations are names: [\"write\", \"create\"].")),
            _ => throw new ArgumentException("operations is a list, [\"write\", \"create\"], or text \"write, create\"."),
        };

        try
        {
            var list = names.Select(AuditLogs.ParseOperation).ToList();
            return list.Count == 0 ? null : list;
        }
        catch (FormatException e)
        {
            throw new ArgumentException(e.Message, e);
        }
    }

    internal static AuditRecordView Record(AuditLogRecordResult r)
    {
        var l = AuditCsv.Line(r);
        return new AuditRecordView(l.Sequence, l.Time, l.Operation, l.TargetDevice, l.Target, l.Value, l.Previous, l.Source, l.Result, l.Failed, l.Comment, l.Text);
    }

    internal static AuditHeardView Heard(AuditHeard h)
    {
        var l = AuditCsv.Line(new AuditLogRecordResult(0, AuditLogRecord.Of(Stamp(h.TimeUtc.ToLocalTime()), h.Notification)));
        return new AuditHeardView(h.TimeUtc, h.From.ToString(), h.Confirmed, l.Operation, l.TargetDevice, l.Target, l.Value, l.Previous, l.Source, l.Result, l.Failed, l.Comment,
            h.Notification.ToString());
    }

    private static BacnetDateTime Stamp(DateTime t) =>
        new(BacnetDate.FromDate(DateOnly.FromDateTime(t)), new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10)));

    private static DeviceExplorer Explorer(ToolboxSession session) => session.Explorer ?? throw new InvalidOperationException(ToolboxSession.NotConnectedMessage);
}
