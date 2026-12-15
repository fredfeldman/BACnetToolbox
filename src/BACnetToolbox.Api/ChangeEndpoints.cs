using System.Globalization;
using System.Text.Json;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Routes that change devices: writes and COV subscriptions (write level), DCC and Reinitialize (device-control
/// level, with "confirm": true). Each runs through <see cref="ApiServer.ChangeAsync"/>: level, confirm, the person at
/// the app, log and audit file.
/// </summary>
internal static class ChangeEndpoints
{
    private const string PropertyRoute = "/devices/{instance}/objects/{obj}/properties/{property}";

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapPut(PropertyRoute, async (uint instance, string obj, string property, WriteRequest body, HttpContext ctx) =>
        {
            var (device, id, prop, priority, value) = server.Prepare(ctx, ApiLevel.Write, $"write {obj} {property} on device {instance}", () =>
            {
                var device = ApiEndpoints.Device(session, instance);
                var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
                var prop = BacnetParse.ParseProperty(Uri.UnescapeDataString(property));
                var priority = Priority(body.Priority, required: false);
                var (text, type) = ValueText(body.Value, body.Type);
                return (device, id, prop, priority, BacnetParse.ParseValue(text, type, id, prop));
            });
            return await WriteAsync(server, ctx, device, id, prop, body.Index, priority, value,
                $"write {id} {BacnetNames.Of(prop)}{Index(body.Index)} = {value}{(priority is { } p ? $" at priority {p}" : "")} on device {instance}");
        });

        api.MapDelete(PropertyRoute, async (uint instance, string obj, string property, byte? priority, uint? index, HttpContext ctx) =>
        {
            var (device, id, prop, p) = server.Prepare(ctx, ApiLevel.Write, $"relinquish {obj} {property} on device {instance}", () =>
                (ApiEndpoints.Device(session, instance), BacnetParse.ParseObject(Uri.UnescapeDataString(obj)), BacnetParse.ParseProperty(Uri.UnescapeDataString(property)), Priority(priority, required: true)!.Value));
            return await WriteAsync(server, ctx, device, id, prop, index, p, BacnetValue.Null,
                $"relinquish {id} {BacnetNames.Of(prop)}{Index(index)} at priority {p} on device {instance}");
        });

        api.MapGet("/subscriptions", () => Owned(server).Select(View));

        api.MapPost("/subscriptions", async (SubscriptionRequest body, HttpContext ctx) =>
        {
            var (device, id, prop, lifetime, monitor) = server.Prepare(ctx, ApiLevel.Write, $"subscribe to COV of {body.Object} on device {body.Device}", () =>
            {
                var device = ApiEndpoints.Device(session, body.Device);
                var id = BacnetParse.ParseObject(body.Object ?? throw new ArgumentException("Give the object: {\"device\": 1234, \"object\": \"av:1\"}."));
                var prop = string.IsNullOrWhiteSpace(body.Property) ? (PropertyIdentifier?)null : BacnetParse.ParseProperty(body.Property.Trim());
                var lifetime = body.Lifetime ?? 300;
                if (lifetime is 0 or > 28800)
                {
                    throw new ArgumentException("lifetime must be 1–28800 seconds (it is renewed while the subscription lasts).");
                }

                if (body.Increment is { } inc && (prop is null || float.IsNaN(inc) || inc < 0))
                {
                    throw new ArgumentException("increment needs a property, and must be zero or more.");
                }

                return (device, id, prop, lifetime, session.Monitor ?? throw new InvalidOperationException(ToolboxSession.NotConnectedMessage));
            });
            var action = $"subscribe to COV of {id}{(prop is { } pr ? $" {BacnetNames.Of(pr)}{Index(body.Index)}" : "")} on device {body.Device} for {lifetime} s";
            var watch = await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(body.Device, server.SlowLink, () => prop is { } p
                ? monitor.SubscribePropertyAsync(device.Address, device.IAm.Device, id, new PropertyReference(p, body.Index), body.Increment, lifetime, body.Confirmed ?? false, ctx.RequestAborted)
                : monitor.SubscribeAsync(device.Address, device.IAm.Device, id, lifetime, body.Confirmed ?? false, ctx.RequestAborted), ctx.RequestAborted));
            server.Subscriptions[watch.ProcessId] = watch;
            return Results.Created($"{ApiServer.BasePath}/subscriptions/{watch.ProcessId}", View(watch));
        });

        api.MapDelete("/subscriptions/{id}", async (uint id, HttpContext ctx) =>
        {
            var (watch, monitor) = server.Prepare(ctx, ApiLevel.Write, $"cancel COV subscription {id}", () =>
                (Owned(server).FirstOrDefault(w => w.ProcessId == id) ?? throw new KeyNotFoundException($"No subscription {id} made through the API (GET /subscriptions lists them)."),
                 session.Monitor ?? throw new InvalidOperationException(ToolboxSession.NotConnectedMessage)));
            await server.ChangeAsync(ctx, ApiLevel.Write, $"cancel COV subscription {id} ({watch.Object} on device {watch.DeviceId.Instance})", false, async () =>
            {
                await monitor.UnsubscribeAsync(watch, ctx.RequestAborted);
                return true;
            });
            server.Subscriptions.TryRemove(id, out _);
            return Results.Ok(View(watch));
        });

        api.MapPost("/devices/{instance}/communication-control", async (uint instance, DccRequest body, HttpContext ctx) =>
        {
            var (device, state, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"DeviceCommunicationControl {body.State} on device {instance}", () =>
            {
                var device = ApiEndpoints.Device(session, instance);
                var state = ParseState<EnableDisable>(body.State, "enable, disable or disable-initiation");
                if (state != EnableDisable.Enable && body.Minutes is null or 0)
                {
                    throw new ArgumentException("Give minutes (1–65535) when disabling, so the device comes back by itself.");
                }

                return (device, state, session.ConnectedClient);
            });
            var action = $"DeviceCommunicationControl {Kebab(state)}{(state != EnableDisable.Enable ? $" for {body.Minutes} min" : "")} on device {instance}{(body.Password is { Length: > 0 } ? " (with a password)" : "")}";
            return await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, body.Confirm, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                var password = body.Password is { Length: > 0 } pw ? BacnetCharacterString.Utf8(pw) : null;
                await client.SendConfirmedAsync(device.Address, ConfirmedService.DeviceCommunicationControl,
                    ServiceCodec.Encode(new DeviceCommunicationControlRequest(state == EnableDisable.Enable ? null : body.Minutes, state, password)), ctx.RequestAborted);
                return new DoneView(instance, action);
            }, ctx.RequestAborted));
        });

        api.MapPost("/devices/{instance}/reinitialize", async (uint instance, ReinitializeRequest body, HttpContext ctx) =>
        {
            var (device, state, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"ReinitializeDevice {body.State} on device {instance}", () =>
            {
                var device = ApiEndpoints.Device(session, instance);
                var state = ParseState<ReinitializedState>(body.State, "coldstart, warmstart or activate-changes");
                if (state is not (ReinitializedState.Coldstart or ReinitializedState.Warmstart or ReinitializedState.ActivateChanges))
                {
                    throw new ArgumentException("Backup and restore states are not available here: use coldstart, warmstart or activate-changes.");
                }

                return (device, state, session.ConnectedClient);
            });
            var action = $"ReinitializeDevice {Kebab(state)} on device {instance}{(body.Password is { Length: > 0 } ? " (with a password)" : "")}";
            return await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, body.Confirm, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await new DeviceFiles(client).ReinitializeAsync(device.Address, state, body.Password, ctx.RequestAborted);
                return new DoneView(instance, action);
            }, ctx.RequestAborted));
        });
    }

    private static Task<WriteView> WriteAsync(ApiServer server, HttpContext ctx, DiscoveredDevice device, ObjectIdentifier id, PropertyIdentifier prop, uint? index, byte? priority, BacnetValue value, string action)
    {
        var client = server.Session.ConnectedClient;
        return server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(device.Instance, server.SlowLink, async () =>
        {
            await client.WritePropertyAsync(device.Address, id, prop, [value], priority, index, ctx.RequestAborted);
            return new WriteView(device.Instance, id.ToString(), BacnetNames.Of(prop), index, priority, ApiJson.Value(id, prop, value));
        }, ctx.RequestAborted));
    }

    /// <summary>The JSON value as the CLI's text form and an optional type.</summary>
    internal static (string Text, string? Type) ValueText(JsonElement value, string? type) => value.ValueKind switch
    {
        JsonValueKind.Undefined => throw new ArgumentException("Give the value: {\"value\": 21.5}, {\"value\": \"active\"} or {\"value\": null} to relinquish."),
        JsonValueKind.Null => ("null", type ?? "null"),
        JsonValueKind.True => ("true", type ?? "boolean"),
        JsonValueKind.False => ("false", type ?? "boolean"),
        JsonValueKind.Number => (value.GetRawText(), type),
        JsonValueKind.String => (value.GetString()!, type),
        JsonValueKind.Object when value.TryGetProperty("value", out var inner) =>
            ValueText(inner, type ?? (value.TryGetProperty("type", out var t) && t.ValueKind == JsonValueKind.String ? t.GetString() : null)),
        _ => throw new ArgumentException("value must be a number, a string, true/false, null, or {\"type\": …, \"value\": …}."),
    };

    private static byte? Priority(byte? priority, bool required) => priority switch
    {
        null when required => throw new ArgumentException("Give the priority to relinquish: ?priority=8."),
        null => null,
        < 1 or > 16 => throw new ArgumentException($"Priority {priority} is outside 1–16."),
        _ => priority,
    };

    private static string Index(uint? index) => index is { } i ? $"[{i}]" : "";

    private static T ParseState<T>(string? text, string choices)
        where T : struct, Enum =>
        Enum.TryParse<T>((text ?? "").Replace("-", "", StringComparison.Ordinal).Replace("_", "", StringComparison.Ordinal), ignoreCase: true, out var v) && Enum.IsDefined(v)
            && !int.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out _)
            ? v
            : throw new ArgumentException($"Unknown state '{text}': use {choices}.");

    private static string Kebab<T>(T value)
        where T : struct, Enum => JsonNamingPolicy.KebabCaseLower.ConvertName(value.ToString());

    /// <summary>The API's subscriptions that the session still holds (a disconnect cancels them all).</summary>
    private static List<CovWatch> Owned(ApiServer server)
    {
        var live = server.Session.Monitor?.Watches.ToHashSet() ?? [];
        foreach (var gone in server.Subscriptions.Where(kv => !live.Contains(kv.Value)).ToList())
        {
            server.Subscriptions.TryRemove(gone);
        }

        return [.. server.Subscriptions.Values.OrderBy(w => w.ProcessId)];
    }

    private static SubscriptionView View(CovWatch w) =>
        new(w.ProcessId, w.DeviceId.Instance, w.Object.ToString(), w.Property is { } p ? BacnetNames.Of(p.Property) : null, w.Property?.ArrayIndex, w.Increment, w.LifetimeSeconds, w.Confirmed);
}
