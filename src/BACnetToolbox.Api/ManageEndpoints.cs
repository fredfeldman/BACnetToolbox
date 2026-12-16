using System.Globalization;
using System.Text.Json;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Device management (M11, PLAN §3.14). Read level: Who-Has, ReadRange, listening for Who-Am-I. Write level: time
/// sync, CreateObject and text messages to one device. Device-control level with "confirm": true: DeleteObject,
/// You-Are, and every broadcast (time sync or text to every device). Changes run through
/// <see cref="ApiServer.ChangeAsync"/>: level, confirm, the person at the app, log and audit file.
/// </summary>
internal static class ManageEndpoints
{
    public const double MaxListenSeconds = 60;

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        // ---- Clock ----------------------------------------------------------------------------------

        api.MapPost("/devices/{instance}/time-sync", async (uint instance, TimeSyncRequest? body, HttpContext ctx) =>
        {
            body ??= new TimeSyncRequest(null, null);
            var utc = body.Utc ?? false;
            var (device, time, client) = server.Prepare(ctx, ApiLevel.Write, $"set the clock of device {instance}", () =>
                (ApiEndpoints.Device(session, instance), Time(body.Time, utc), session.ConnectedClient));
            var action = $"{(utc ? "UTCTimeSynchronization" : "TimeSynchronization")} {Show(time, utc)} to device {instance}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await new DeviceManagement(client).SynchronizeTimeAsync(device.Address, time, utc, ctx.RequestAborted);
                return new DoneView(instance, action);
            }, ctx.RequestAborted));
        });

        api.MapPost("/time-sync", async (TimeSyncRequest? body, HttpContext ctx) =>
        {
            body ??= new TimeSyncRequest(null, null);
            var utc = body.Utc ?? false;
            var (time, client) = server.Prepare(ctx, ApiLevel.DeviceControl, "set the clock of every device", () => (Time(body.Time, utc), session.ConnectedClient));
            var (to, who) = Broadcast(body.Network);
            var action = $"{(utc ? "UTCTimeSynchronization" : "TimeSynchronization")} {Show(time, utc)} to {who}";
            return await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, body.Confirm, async () =>
            {
                await new DeviceManagement(client).SynchronizeTimeAsync(to, time, utc, ctx.RequestAborted);
                return new SentView(who, action);
            });
        });

        // ---- Objects --------------------------------------------------------------------------------

        api.MapPost("/who-has", (WhoHasRequest body, HttpContext ctx) =>
        {
            var client = session.ConnectedClient;
            ObjectIdentifier? id = string.IsNullOrWhiteSpace(body.Object) ? null : BacnetParse.ParseObject(body.Object.Trim());
            var name = string.IsNullOrEmpty(body.Name) ? null : body.Name;
            if (id is null == name is null)
            {
                throw new ArgumentException("Give an object (\"object\": \"av:1\") or a name (\"name\": \"Zone temp\"), not both.");
            }

            if (body.Low is null != body.High is null || body.Low > body.High || body.High > ObjectIdentifier.MaxInstance)
            {
                throw new ArgumentException("Give both ends of the instance range (low ≤ high ≤ 4194303), or neither.");
            }

            var seconds = Seconds(body.Seconds, 3);
            Single(server, "who-has");
            server.Audit(ctx, $"Who-Has {(id is { } i ? i.ToString() : $"\"{name}\"")}{(body.Low is { } lo ? $" in {lo}–{body.High}" : "")}{(body.Address is { } a ? $" at {a}" : "")}, {seconds.ToString(CultureInfo.InvariantCulture)} s");
            var job = server.Jobs.Start("who-has", async (job, ct) =>
            {
                var to = await Destination(session, body.Address, ct);
                job.Report(null, null, $"listening {seconds.ToString(CultureInfo.InvariantCulture)} s");
                var found = await new DeviceManagement(client).WhoHasAsync(id, name, body.Low, body.High, TimeSpan.FromSeconds(seconds), to, ct);
                return found.Select(f => new FoundView(f.Device.Instance, f.Address.ToString(), f.ObjectId.ToString(), f.Name)).ToList();
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapPost("/devices/{instance}/objects", async (uint instance, CreateObjectRequest body, HttpContext ctx) =>
        {
            var (device, type, values, client) = server.Prepare(ctx, ApiLevel.Write, $"create an object in device {instance}", () =>
            {
                var device = ApiEndpoints.Device(session, instance);
                var type = BacnetParse.ParseObjectType(body.Type ?? throw new ArgumentException("Give the type: {\"type\": \"analog-value\"}."));
                if (type == ObjectType.Device)
                {
                    throw new ArgumentException("A Device object cannot be created.");
                }

                if (body.Instance > ObjectIdentifier.MaxInstance - 1)
                {
                    throw new ArgumentException("An instance is 0 … 4194302 (leave it out to let the device choose).");
                }

                return (device, type, InitialValues(new ObjectIdentifier(type, body.Instance ?? 0), body.Name, body.Values), session.ConnectedClient);
            });
            var what = body.Instance is { } n ? new ObjectIdentifier(type, n).ToString() : $"a new {BacnetNames.Of(type)}";
            var shown = values.Count == 0 ? "" : " with " + string.Join(", ", values.Select(v =>
                $"{BacnetNames.Of(v.Property)} = {BacnetText.FormatValue(new ObjectIdentifier(type, body.Instance ?? 0), v.Property, v.Value[0])}"));
            var action = $"CreateObject {what}{shown} in device {instance}";
            var id = await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink,
                () => new DeviceManagement(client).CreateObjectAsync(device.Address, type, body.Instance, values, ctx.RequestAborted), ctx.RequestAborted));
            var name = values.FirstOrDefault(v => v.Property == PropertyIdentifier.ObjectName)?.Value[0] is BacnetValue.CharacterStringValue c ? c.Value.Value : null;
            return Results.Created($"{ApiServer.BasePath}/devices/{instance}/objects/{Uri.EscapeDataString(id.ToString())}/properties", ApiJson.Object(id, name));
        });

        api.MapDelete("/devices/{instance}/objects/{obj}", async (uint instance, string obj, bool? confirm, HttpContext ctx) =>
        {
            var (device, id, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"delete {obj} from device {instance}", () =>
            {
                var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
                return id.Type == ObjectType.Device
                    ? throw new ArgumentException("The Device object cannot be deleted.")
                    : (ApiEndpoints.Device(session, instance), id, session.ConnectedClient);
            });

            var action = $"DeleteObject {id} from device {instance}";
            return await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, confirm ?? false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await new DeviceManagement(client).DeleteObjectAsync(device.Address, id, ctx.RequestAborted);
                return new DoneView(instance, action);
            }, ctx.RequestAborted));
        });

        // ---- Text messages --------------------------------------------------------------------------

        api.MapPost("/devices/{instance}/text-message", async (uint instance, TextMessageApiRequest body, HttpContext ctx) =>
        {
            var (device, message, numeric, text, client) = server.Prepare(ctx, ApiLevel.Write, $"send a text message to device {instance}", () =>
            {
                var (message, numeric, text) = Message(body);
                return (ApiEndpoints.Device(session, instance), message, numeric, text, session.ConnectedClient);
            });
            var confirmed = body.Confirmed ?? true;
            var action = $"{(confirmed ? "ConfirmedTextMessage" : "UnconfirmedTextMessage")}{Describe(body, numeric, text)} to device {instance}: \"{message}\"";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await new DeviceManagement(client).SendTextAsync(device.Address, message, confirmed, Priority(body), numeric, text, cancellationToken: ctx.RequestAborted);
                return new DoneView(instance, action);
            }, ctx.RequestAborted));
        });

        api.MapPost("/text-message", async (TextMessageApiRequest body, HttpContext ctx) =>
        {
            var (message, numeric, text, client) = server.Prepare(ctx, ApiLevel.DeviceControl, "send a text message to every device", () =>
            {
                var (message, numeric, text) = Message(body);
                return (message, numeric, text, session.ConnectedClient);
            });
            var (to, who) = Broadcast(body.Network);
            var action = $"UnconfirmedTextMessage{Describe(body, numeric, text)} to {who}: \"{message}\"";
            return await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, body.Confirm, async () =>
            {
                await new DeviceManagement(client).SendTextAsync(to, message, false, Priority(body), numeric, text, cancellationToken: ctx.RequestAborted);
                return new SentView(who, action);
            });
        });

        // ---- New devices ----------------------------------------------------------------------------

        api.MapPost("/who-am-i", (WhoAmIRequest? body, HttpContext ctx) =>
        {
            var client = session.ConnectedClient;
            var seconds = Seconds(body?.Seconds, 10);
            Single(server, "who-am-i");
            server.Audit(ctx, $"listen for Who-Am-I, {seconds.ToString(CultureInfo.InvariantCulture)} s");
            var job = server.Jobs.Start("who-am-i", async (job, ct) =>
            {
                job.Report(null, null, $"listening {seconds.ToString(CultureInfo.InvariantCulture)} s");
                var heard = await new DeviceManagement(client).ListenWhoAmIAsync(TimeSpan.FromSeconds(seconds), ct);
                foreach (var d in heard)
                {
                    server.Unconfigured[d.SerialNumber] = d;
                }

                return heard.Select(d => new UnconfiguredView(d.Address.ToString(), d.VendorId, d.ModelName, d.SerialNumber)).ToList();
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapPost("/you-are", async (YouAreRequest body, HttpContext ctx) =>
        {
            var (device, instance, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"assign device instance {body.Instance}", () =>
            {
                var serial = body.Serial ?? throw new ArgumentException("Give the serial number of a device heard by POST /who-am-i: {\"serial\": \"…\", \"instance\": 4701, \"confirm\": true}.");
                var device = server.Unconfigured.TryGetValue(serial, out var d) ? d
                    : throw new KeyNotFoundException($"No device with serial number '{serial}' was heard: POST /who-am-i first.");
                var instance = body.Instance is { } i and < ObjectIdentifier.MaxInstance ? i : throw new ArgumentException("Give the instance to assign, 0 … 4194302.");
                return (device, instance, session.ConnectedClient);
            });
            var action = $"You-Are device {instance} to {device.Address} (vendor {device.VendorId}, model \"{device.ModelName}\", serial \"{device.SerialNumber}\")";
            return await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, body.Confirm, async () =>
            {
                try
                {
                    var clash = await client.ResolveAsync(instance, TimeSpan.FromSeconds(1), null, ctx.RequestAborted);
                    throw new ApiException(StatusCodes.Status409Conflict, $"Device {instance} already answers at {clash.Address}; pick another instance.");
                }
                catch (TimeoutException)
                {
                }

                await new DeviceManagement(client).YouAreAsync(device, instance, null, ctx.RequestAborted);
                try
                {
                    var iam = await client.ResolveAsync(instance, TimeSpan.FromSeconds(5), device.Address, ctx.RequestAborted);
                    server.Unconfigured.TryRemove(device.SerialNumber, out _);
                    return new YouAreView(instance, device.Address.ToString(), true, iam.Address.ToString());
                }
                catch (TimeoutException)
                {
                    return new YouAreView(instance, device.Address.ToString(), false, null);
                }
            });
        });

        // ---- ReadRange ------------------------------------------------------------------------------

        api.MapGet("/devices/{instance}/objects/{obj}/properties/{property}/range", async (uint instance, string obj, string property, uint? position, uint? sequence, string? time, int? count, uint? index, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
            var prop = BacnetParse.ParseProperty(Uri.UnescapeDataString(property));
            var range = Range(position, sequence, time, count);
            var client = session.ConnectedClient;
            var ack = await server.Gate.RunAsync(instance, server.SlowLink,
                () => new DeviceManagement(client).ReadRangeAsync(device.Address, id, prop, index, range, ctx.RequestAborted), ctx.RequestAborted);
            return new RangeView(id.ToString(), BacnetNames.Of(prop), ack.ItemCount, ack.FirstSequenceNumber, ack.FirstItem, ack.LastItem, ack.MoreItems, Items(id, prop, index, ack.ItemData));
        });
    }

    /// <summary>One entry per list item: typed items (a log record, …) as their datatype and text; others as plain values.</summary>
    private static List<ApiValue> Items(ObjectIdentifier id, PropertyIdentifier prop, uint? index, IReadOnlyList<BacnetValue> data)
    {
        var typed = PropertyDatatypes.Decode(prop, index, data, id.Type);
        return typed.Success && typed.Value!.Datatype is { } datatype && !typed.Value.IsArraySize
            ? [.. typed.Value.Items.Select(i => i.ToString() ?? "").Select(text => new ApiValue(datatype.Name, text, text))]
            : [.. data.Select(v => ApiJson.Value(id, prop, v))];
    }

    /// <summary>
    /// The time to send: ISO 8601. With an offset (or Z) it is converted; without one it is sent as written (local
    /// time, or UTC with utc). Empty: now.
    /// </summary>
    internal static DateTime Time(string? text, bool utc)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return utc ? DateTime.UtcNow : DateTime.Now;
        }

        if (!DateTime.TryParse(text.Trim(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var t))
        {
            throw new FormatException($"'{text}' is not a time: use ISO 8601, e.g. 2030-01-02T03:04:05 or 2030-01-02T03:04:05Z.");
        }

        return t.Kind switch
        {
            DateTimeKind.Unspecified => DateTime.SpecifyKind(t, utc ? DateTimeKind.Utc : DateTimeKind.Local),
            _ => utc ? t.ToUniversalTime() : t.ToLocalTime(),
        };
    }

    private static string Show(DateTime time, bool utc) =>
        (utc ? time.ToUniversalTime() : time.ToLocalTime()).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + (utc ? " UTC" : "");

    private static (BacnetAddress To, string Who) Broadcast(ushort? network) => network is { } net
        ? net is 0 or 0xFFFF ? throw new ArgumentException("network is 1 … 65534 (leave it out for every network).") : (BacnetAddress.RemoteBroadcast(net), $"every device on network {net}")
        : (BacnetAddress.GlobalBroadcast, "every device (global broadcast)");

    private static double Seconds(double? seconds, double fallback)
    {
        var s = seconds ?? fallback;
        return s is > 0 and <= MaxListenSeconds && !double.IsNaN(s) ? s : throw new ArgumentException($"seconds must be more than 0 and at most {MaxListenSeconds}.");
    }

    private static void Single(ApiServer server, string kind)
    {
        if (server.Jobs.Running(kind) is { } running)
        {
            throw new ApiException(StatusCodes.Status409Conflict, $"A {kind} is already running: {running.Id}.");
        }
    }

    private static async Task<BacnetAddress?> Destination(ToolboxSession session, string? address, CancellationToken ct) =>
        string.IsNullOrWhiteSpace(address) ? null : new BacnetAddress(await LinkAddress.ParseAsync(session.ConnectedClient.Network.Port, address.Trim(), ct));

    /// <summary>Initial values: a JSON object {"property": value, …} or the CLI's text "PROPERTY=VALUE; …"; name becomes Object_Name.</summary>
    internal static IReadOnlyList<PropertyValue> InitialValues(ObjectIdentifier target, string? name, JsonElement values)
    {
        var list = values.ValueKind switch
        {
            JsonValueKind.Undefined or JsonValueKind.Null => [],
            JsonValueKind.String => [.. BacnetParse.ParsePropertyValues(values.GetString()!, target)],
            JsonValueKind.Object => values.EnumerateObject().Select(p =>
            {
                var prop = BacnetParse.ParseProperty(p.Name.Trim());
                var (text, type) = ChangeEndpoints.ValueText(p.Value, null);
                return new PropertyValue(prop, null, [BacnetParse.ParseValue(text, type ?? (prop == PropertyIdentifier.ObjectName ? "string" : null), target, prop)]);
            }).ToList(),
            _ => throw new ArgumentException("values is an object, {\"units\": \"degrees-celsius\", \"present-value\": 21.5}, or text \"units=degrees-celsius; pv=21.5\"."),
        };

        if (!string.IsNullOrWhiteSpace(name))
        {
            if (list.Exists(v => v.Property == PropertyIdentifier.ObjectName))
            {
                throw new ArgumentException("Give the name once: in name or in values, not both.");
            }

            list.Insert(0, new PropertyValue(PropertyIdentifier.ObjectName, null, [BacnetValue.String(name.Trim())]));
        }

        if (list.GroupBy(v => v.Property).FirstOrDefault(g => g.Count() > 1) is { } twice)
        {
            throw new ArgumentException($"{BacnetNames.Of(twice.Key)} is given twice.");
        }

        return list;
    }

    private static (string Message, uint? Numeric, string? Text) Message(TextMessageApiRequest body)
    {
        var message = string.IsNullOrWhiteSpace(body.Message) ? throw new ArgumentException("Give the message: {\"message\": \"Filter change due\"}.") : body.Message.Trim();
        return body.Class.ValueKind switch
        {
            JsonValueKind.Undefined or JsonValueKind.Null => (message, null, null),
            JsonValueKind.Number when body.Class.TryGetUInt32(out var n) => (message, n, null),
            JsonValueKind.String when body.Class.GetString() is { Length: > 0 } t => (message, null, t),
            _ => throw new ArgumentException("class is a whole number or text."),
        };
    }

    private static MessagePriority Priority(TextMessageApiRequest body) => body.Urgent == true ? MessagePriority.Urgent : MessagePriority.Normal;

    private static string Describe(TextMessageApiRequest body, uint? numeric, string? text) =>
        (body.Urgent == true ? " (urgent)" : "") + (numeric is { } n ? $" class {n}" : text is { } t ? $" class \"{t}\"" : "");

    private static ReadRangeRequest.RangeSpec? Range(uint? position, uint? sequence, string? time, int? count)
    {
        var starts = (position is null ? 0 : 1) + (sequence is null ? 0 : 1) + (string.IsNullOrWhiteSpace(time) ? 0 : 1);
        if (starts > 1)
        {
            throw new ArgumentException("Give one of position, sequence or time (or none for the whole list).");
        }

        if (starts == 0)
        {
            return count is null ? null : throw new ArgumentException("count goes with position, sequence or time.");
        }

        var n = count ?? 100;
        if (n == 0 || Math.Abs(n) > short.MaxValue)
        {
            throw new ArgumentException("count is 1 … 32767, or negative to read backwards.");
        }

        if (position is { } p)
        {
            return new(ReadRangeRequest.RangeKind.ByPosition, p, null, n);
        }

        if (sequence is { } s)
        {
            return new(ReadRangeRequest.RangeKind.BySequenceNumber, s, null, n);
        }

        var t = Time(time, utc: false).ToLocalTime();
        return new(ReadRangeRequest.RangeKind.ByTime, 0,
            new BacnetDateTime(BacnetDate.FromDate(DateOnly.FromDateTime(t)), new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10))), n);
    }
}
