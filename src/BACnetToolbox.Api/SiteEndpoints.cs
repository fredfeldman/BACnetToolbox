using System.Globalization;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Project.Model;
using BACnetToolbox.Transport.Mstp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// The site inventory with a comparison, a device's EDE point list, and soak runs (M16b, PLAN §3.19). All read only,
/// except that a soak run with COV subscribes, which needs the write level like any subscription.
/// </summary>
internal static class SiteEndpoints
{
    private const int AtOnce = 4;
    private const int MaxPoints = 50;
    private const int MaxCov = 20;
    private static readonly TimeSpan MaxSoak = TimeSpan.FromHours(24);
    private static readonly TimeSpan MinInterval = TimeSpan.FromSeconds(0.5);

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapPost("/inventory", async (InventoryRequest? body, HttpContext ctx) =>
        {
            body ??= new InventoryRequest(null, null, null, null);
            var client = session.ConnectedClient;
            if (body.Low is null != body.High is null || body.Low > body.High)
            {
                throw new ArgumentException("Give both ends of the instance range (low and high), or neither.");
            }

            bool InRange(uint instance) => body.Low is not { } low || (instance >= low && instance <= body.High);
            var previous = Previous(server, body)?.Where(d => InRange(d.Instance)).ToList();
            var heard = session.Devices;
            if (heard.Count == 0)
            {
                throw new InvalidOperationException("No device has been heard on this connection: POST /discover first.");
            }

            var devices = heard.Where(d => InRange(d.Instance)).ToList();
            var job = await server.ChangeJobAsync(ctx, ApiLevel.Read, "inventory", $"take an inventory of {devices.Count} device(s)", false, async (job, ct) =>
            {
                job.Report(0, devices.Count, "reading device details");
                var explorer = new DeviceExplorer(client);
                var rows = new SiteDevice[devices.Count];
                var done = 0;
                await Parallel.ForEachAsync(Enumerable.Range(0, devices.Count), new ParallelOptions { MaxDegreeOfParallelism = AtOnce, CancellationToken = ct }, async (i, token) =>
                {
                    rows[i] = await server.Gate.RunAsync(devices[i].Instance, server.SlowLink, () => DeviceInventory.ReadAsync(explorer, devices[i], token), token);
                    job.Report(Interlocked.Increment(ref done), devices.Count);
                });
                var changes = previous is null ? null : InventoryComparison.Compare(previous, rows)
                    .Select(c => new InventoryChangeView(c.Instance, c.Name, JsonNamingPolicy.KebabCaseLower.ConvertName(c.Kind.ToString()), c.Field, c.Before, c.After, InventoryComparison.Describe(c))).ToList();
                return new InventoryView(DateTimeOffset.Now, rows, changes);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapGet("/devices/{instance}/ede", async (uint instance, string? project, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var explorer = new DeviceExplorer(session.ConnectedClient);
            var (name, rows) = await server.Gate.RunAsync(instance, server.SlowLink, () => EdeFile.ReadDeviceAsync(explorer, device.Address, device.IAm.Device, null, ctx.RequestAborted), ctx.RequestAborted);
            using var text = new StringWriter(CultureInfo.InvariantCulture);
            EdeFile.Write(text, string.IsNullOrWhiteSpace(project) ? name : project, rows);
            return Results.Text(text.ToString(), "text/csv", Encoding.UTF8);
        });

        api.MapPost("/devices/{instance}/soak", async (uint instance, SoakRequest? body, HttpContext ctx) =>
        {
            body ??= new SoakRequest();
            var level = body.Cov is { Count: > 0 } ? ApiLevel.Write : ApiLevel.Read;
            var (device, client, run) = server.Prepare(ctx, level, $"run a soak test on device {instance}", () =>
                (ApiEndpoints.Device(session, instance), session.ConnectedClient, Soak(body)));
            var minSuccess = body.MinSuccess ?? 0.99;
            var action = $"run a soak test on device {instance} for {run.Duration}{(run.Cov.Count > 0 ? $", with COV subscriptions to {string.Join(", ", run.Cov)}" : "")}";
            var job = await server.ChangeJobAsync(ctx, level, "soak", action, false, async (job, ct) =>
            {
                var total = (int)Math.Ceiling(run.Duration.TotalSeconds);
                job.Report(0, total, "starting");
                var points = run.Points.Count > 0 ? run.Points
                    : await server.Gate.RunAsync(instance, server.SlowLink, () => SoakTest.DefaultPointsAsync(client, device.Address, device.IAm.Device, ct), ct);
                var soak = new SoakTest(client, device.Address, device.IAm.Device, run with
                {
                    Points = points,
                    TokensReceived = client.Network.Port is MstpPort mstp ? () => mstp.TokensReceived : null,

                    // Each read takes its turn, so a run of hours does not keep other clients from the device.
                    Around = (read, token) => server.Gate.RunAsync(instance, server.SlowLink, async () =>
                    {
                        await read();
                        return true;
                    }, token),
                });
                var last = TimeSpan.Zero;
                soak.RoundDone += p =>
                {
                    if (p.Elapsed - last >= TimeSpan.FromSeconds(1))
                    {
                        last = p.Elapsed;
                        job.Report(Math.Min(total, (int)p.Elapsed.TotalSeconds), total, $"{p.Ok} of {p.Requests} answered, {p.Refused} refused, {p.Timeouts} no answer");
                    }
                };

                // Cancelling ends the run but keeps the numbers: the soak returns what it has.
                var started = DateTime.UtcNow;
                var result = await soak.RunAsync(ct);
                return SoakView.From(instance, device.Address.ToString(), started, result, [.. points.Select(SoakTest.Name)], minSuccess, ct.IsCancellationRequested);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });
    }

    private static SoakOptions Soak(SoakRequest body)
    {
        var options = new SoakOptions
        {
            Duration = SequenceRunner.Duration(body.Duration ?? "10m"),
            Interval = SequenceRunner.Duration(body.Interval ?? "1s"),
            Points = [.. (body.Points ?? []).Select(SoakTest.ParsePoint)],
            Cov = [.. (body.Cov ?? []).Select(BacnetParse.ParseObject).Distinct()],
        };
        if (options.Duration <= TimeSpan.Zero || options.Duration > MaxSoak)
        {
            throw new ArgumentException($"duration is more than 0 and at most {MaxSoak.TotalHours:0}h.");
        }

        if (options.Interval < MinInterval || options.Interval > MaxSoak)
        {
            throw new ArgumentException($"interval is at least {MinInterval.TotalMilliseconds:0}ms.");
        }

        if (options.Points.Count > MaxPoints || options.Cov.Count > MaxCov)
        {
            throw new ArgumentException($"Give at most {MaxPoints} points and {MaxCov} cov objects.");
        }

        if (body.MinSuccess is { } min && !(min is >= 0 and <= 1))
        {
            throw new ArgumentException("minSuccess is 0 to 1.");
        }

        return options;
    }

    /// <summary>The earlier inventory: the JSON of one (or a project file's site), or the id of a finished job.</summary>
    private static IReadOnlyList<SiteDevice>? Previous(ApiServer server, InventoryRequest body)
    {
        if (body.Previous is not null && !string.IsNullOrWhiteSpace(body.PreviousJob))
        {
            throw new ArgumentException("Give previous (an earlier inventory) or previousJob (the id of a finished inventory job), not both.");
        }

        if (!string.IsNullOrWhiteSpace(body.PreviousJob))
        {
            var id = body.PreviousJob.Trim();
            var job = server.Jobs.Get(id) ?? throw new KeyNotFoundException($"No job '{id}' (only the last {JobManager.Kept} are kept).");
            return (job.Result as InventoryView ?? throw new ArgumentException($"{id} is not a finished inventory ({job.Kind}, {job.State}).")).Devices;
        }

        if (body.Previous is null)
        {
            return null;
        }

        // An empty or wrong document must not read as "every device is new".
        if (body.Previous.Devices is not { Count: > 0 } devices || devices.Any(d => d is null))
        {
            throw new ArgumentException("previous has no devices: send an inventory job's result.");
        }

        foreach (var d in devices)
        {
            // Fields sent as null count as empty.
            (d.Name, d.Address, d.VendorName, d.Model, d.Firmware) = (d.Name ?? "", d.Address ?? "", d.VendorName ?? "", d.Model ?? "", d.Firmware ?? "");
            (d.ApplicationVersion, d.ProtocolRevision, d.Location) = (d.ApplicationVersion ?? "", d.ProtocolRevision ?? "", d.Location ?? "");
            (d.Description, d.Problem, d.Segmentation) = (d.Description ?? "", d.Problem ?? "", d.Segmentation ?? "");
        }

        return devices;
    }
}
