using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace BACnetToolbox.Api;

/// <summary>The v1 routes. Each one is listed in <see cref="OpenApiDocument"/> (a test checks they match).</summary>
internal static class ApiEndpoints
{
    /// <summary>Longest Who-Is listen a client may ask for.</summary>
    public const double MaxDiscoverSeconds = 300;

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapGet("/openapi.json", () => Results.Text(OpenApiDocument.Json, "application/json", Encoding.UTF8));

        api.MapGet("/status", () => new StatusView(
            "BACnet Tool Box", ApiServer.Version, Name(server.Options.Level), session.IsConnected, session.Port?.Name, session.ConnectedUtc,
            session.Devices.Count, server.Jobs.List().Count(j => j.State == "running"), server.Events.Subscribers));

        api.MapGet("/networks", () => LocalNetworks.List().Select(ApiJson.Network).Prepend(new NetworkView("loopback", "127.0.0.1", 8, false)));

        api.MapPost("/connection", async (HttpContext ctx, ConnectRequest body) =>
        {
            var datalink = (body.Datalink ?? "bip").Trim().ToLowerInvariant();
            switch (datalink)
            {
                case "bip" or "b/ip":
                    break;
                case "mstp" or "ms/tp":
                    throw new ApiException(StatusCodes.Status403Forbidden, "Joining an MS/TP bus transmits on it: not available over the API yet. Start 'bactb serve --connect --mstp …' instead.");
                case "sc" or "bacnet/sc" or "ipv6" or "bip6" or "b/ipv6":
                    throw new ApiException(StatusCodes.Status400BadRequest, $"'{body.Datalink}' is not available over the API yet. Start 'bactb serve --connect' with --ipv6 or --sc instead.");
                default:
                    throw new ApiException(StatusCodes.Status400BadRequest, $"Unknown datalink '{body.Datalink}': use \"bip\".");
            }

            if (session.IsConnected)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"Already connected ({session.Port?.Name}): DELETE /connection first.");
            }

            var bbmd = string.IsNullOrWhiteSpace(body.Bbmd) ? null : BipAddress.Parse(body.Bbmd.Trim()).ToEndPoint();
            var requested = string.IsNullOrWhiteSpace(body.Interface) ? IPAddress.Any : IPAddress.Parse(body.Interface.Trim());
            var local = DatalinkFactory.ResolveLocal(requested, bbmd is not null, "with \"interface\" (GET /networks lists them)");
            var port = body.Port ?? BipAddress.DefaultPort;
            return await server.ChangeAsync(ctx, ApiLevel.Read, $"connect over B/IP on {local}:{port}", false, async () =>
            {
                if (server.Options.Host is { } host)
                {
                    return Results.Ok(new ConnectionView(true, await host.ConnectBipAsync(local, port, bbmd, ApiServer.ClientName(ctx), ctx.RequestAborted)));
                }

                var bip = await DatalinkFactory.OpenBipAsync(new BipPortOptions { LocalAddress = local, Port = port, ReuseAddress = true, ForeignDeviceBbmd = bbmd }, m => server.Audit(ctx, m), ctx.RequestAborted);
                try
                {
                    session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(3), Retries = 2 });
                }
                catch
                {
                    await bip.DisposeAsync();
                    throw;
                }

                server.Audit(ctx, $"connected: {bip.Name}");
                return Results.Ok(new ConnectionView(true, bip.Name));
            });
        });

        api.MapDelete("/connection", async (HttpContext ctx) =>
        {
            if (session.IsConnected)
            {
                await server.ChangeAsync(ctx, ApiLevel.Read, "disconnect", false, async () =>
                {
                    if (server.Options.Host is { } host)
                    {
                        await host.DisconnectAsync(ApiServer.ClientName(ctx));
                    }
                    else
                    {
                        await session.DisconnectAsync();
                    }

                    return true;
                });
            }

            return Results.Ok(new ConnectionView(false, null));
        });

        api.MapPost("/discover", (HttpContext ctx, DiscoverRequest? body) =>
        {
            body ??= new DiscoverRequest(null, null, null, null);
            if (body.Network is 0)
            {
                throw new ArgumentException("network is 1 to 65535 (65535: every network).");
            }

            _ = session.ConnectedClient;
            if (body.Low is null != body.High is null)
            {
                throw new ArgumentException("Give both ends of the instance range (low and high), or neither.");
            }

            var seconds = body.Seconds ?? 3;
            if (seconds is <= 0 or > MaxDiscoverSeconds || double.IsNaN(seconds))
            {
                throw new ArgumentException($"seconds must be more than 0 and at most {MaxDiscoverSeconds}.");
            }

            if (server.Jobs.Running("discover") is { } running)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"A discovery is already running: {running.Id}.");
            }

            server.Audit(ctx, $"discover{(body.Low is { } lo ? $" {lo}–{body.High}" : "")}{(body.Address is { } a ? $" at {a}" : "")}{(body.Network is { } n ? $" on network {n}" : "")}, {seconds.ToString(CultureInfo.InvariantCulture)} s");
            var job = server.Jobs.Start("discover", async (job, ct) =>
            {
                BacnetAddress? destination = null;
                if (!string.IsNullOrWhiteSpace(body.Address))
                {
                    destination = new BacnetAddress(await LinkAddress.ParseAsync(session.ConnectedClient.Network.Port, body.Address.Trim(), ct));
                }

                // A network number: a router (at address, or any router) passes the Who-Is on to the devices behind it.
                if (body.Network is { } network)
                {
                    destination = BacnetAddress.RemoteBroadcast(network, destination?.Mac);
                }

                job.Report(null, null, $"listening {seconds.ToString(CultureInfo.InvariantCulture)} s");
                var found = await session.DiscoverAsync(body.Low, body.High, TimeSpan.FromSeconds(seconds), destination, ct);
                return new DiscoverResult([.. found.Devices.OrderBy(d => d.Instance).Select(ApiJson.Device)], [.. found.Routers.Select(ApiJson.Router)]);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapGet("/devices", () => session.Devices.Select(ApiJson.Device));

        api.MapGet("/devices/{instance}", async (uint instance, HttpContext ctx) =>
        {
            var device = Device(session, instance);
            var info = await server.Gate.RunAsync(instance, server.SlowLink, () => Explorer(session).ReadDeviceInfoAsync(device, ctx.RequestAborted), ctx.RequestAborted);
            return new DeviceInfoView(ApiJson.Device(device), info.Name, [.. info.Properties.Select(p => ApiJson.Property(info.Id, p))]);
        });

        api.MapGet("/devices/{instance}/objects", async (uint instance, bool? names, HttpContext ctx) =>
        {
            var device = Device(session, instance);
            var explorer = Explorer(session);
            return await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                var list = await explorer.ReadObjectListAsync(device.Address, device.IAm.Device, cancellationToken: ctx.RequestAborted);
                if (names == false)
                {
                    return list.Select(o => ApiJson.Object(o)).ToList();
                }

                var named = await explorer.ReadObjectNamesAsync(device.Address, list, cancellationToken: ctx.RequestAborted);
                return named.Select(o => ApiJson.Object(o.Id, o.Name)).ToList();
            }, ctx.RequestAborted);
        });

        api.MapGet("/devices/{instance}/objects/{obj}/properties", async (uint instance, string obj, HttpContext ctx) =>
        {
            var device = Device(session, instance);
            var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
            var all = await server.Gate.RunAsync(instance, server.SlowLink, () => Explorer(session).ReadAllPropertiesAsync(device.Address, id, ctx.RequestAborted), ctx.RequestAborted);
            return all.Select(r => ApiJson.Property(id, r));
        });

        api.MapGet("/devices/{instance}/objects/{obj}/properties/{property}", async (uint instance, string obj, string property, uint? index, HttpContext ctx) =>
        {
            var device = Device(session, instance);
            var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
            var prop = BacnetParse.ParseProperty(Uri.UnescapeDataString(property));
            var client = session.ConnectedClient;
            return await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                try
                {
                    var values = await client.ReadPropertyAsync(device.Address, id, prop, index, ctx.RequestAborted);
                    return new PropertyView(BacnetNames.Of(prop), index, [.. values.Select(v => ApiJson.Value(id, prop, v))], null);
                }
                catch (BacnetServiceException ex) when (ex.BasicError is { } e)
                {
                    return new PropertyView(BacnetNames.Of(prop), index, null, new BacnetErrorView(BacnetNames.Of(e.Class), BacnetNames.Of(e.Code)));
                }
            }, ctx.RequestAborted);
        });

        api.MapPost("/decode", (DecodeRequest body) =>
        {
            if (string.IsNullOrWhiteSpace(body.Hex))
            {
                throw new ArgumentException("Give the frame as hex: {\"hex\": \"810a0011…\"}.");
            }

            return ApiJson.Decode(FrameDecoder.Decode(FrameDecoder.ParseHex(body.Hex)));
        });

        api.MapGet("/jobs", () => server.Jobs.List());

        api.MapGet("/jobs/{id}", (string id) => server.Jobs.Get(id) ?? throw new KeyNotFoundException($"No job '{id}' (only the last {JobManager.Kept} are kept)."));

        api.MapDelete("/jobs/{id}", (string id, HttpContext ctx) =>
        {
            if (!server.Jobs.Cancel(id))
            {
                throw new KeyNotFoundException($"No job '{id}'.");
            }

            server.Audit(ctx, $"cancel job {id}");
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{id}", server.Jobs.Get(id));
        });

        api.MapGet("/events", (HttpContext ctx) => StreamEventsAsync(ctx, server));
    }

    public static string Name(ApiLevel level) => JsonNamingPolicy.KebabCaseLower.ConvertName(level.ToString());

    internal static DiscoveredDevice Device(ToolboxSession session, uint instance)
    {
        _ = session.ConnectedClient;
        return session.Devices.FirstOrDefault(d => d.Instance == instance)
            ?? throw new KeyNotFoundException($"Device {instance} has not been heard on this connection: POST /discover first.");
    }

    private static DeviceExplorer Explorer(ToolboxSession session) => session.Explorer ?? throw new InvalidOperationException(ToolboxSession.NotConnectedMessage);

    /// <summary>Server-Sent Events: one "event:" / "data:" block per event, and a comment every 15 s so proxies keep the stream open.</summary>
    private static async Task StreamEventsAsync(HttpContext ctx, ApiServer server)
    {
        using var sub = server.Events.Subscribe();
        using var open = (ctx.Items[ApiServer.ClientKey] as ApiClients.Entry)?.OpenStream(ctx);
        ctx.Response.ContentType = "text/event-stream";
        ctx.Response.Headers.CacheControl = "no-cache";
        ctx.Response.Headers["X-Accel-Buffering"] = "no";
        var ct = ctx.RequestAborted;
        await ctx.Response.WriteAsync(": BACnet Tool Box events\n\n", ct);
        await ctx.Response.Body.FlushAsync(ct);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
                wait.CancelAfter(TimeSpan.FromSeconds(15));
                bool more;
                try
                {
                    more = await sub.Reader.WaitToReadAsync(wait.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    await ctx.Response.WriteAsync(": keep-alive\n\n", ct);
                    await ctx.Response.Body.FlushAsync(ct);
                    continue;
                }

                if (!more)
                {
                    return;
                }

                while (sub.Reader.TryRead(out var e))
                {
                    var data = JsonSerializer.Serialize(new { e.Id, e.Type, e.TimeUtc, e.Data }, ApiServer.Json);
                    await ctx.Response.WriteAsync($"id: {e.Id}\nevent: {e.Type}\ndata: {data}\n\n", ct);
                }

                await ctx.Response.Body.FlushAsync(ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }
}
