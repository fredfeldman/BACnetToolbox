using System.Text;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Protocol;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// File objects, backup and restore (M15, PLAN §3.18), as on the app's Files tab. Read level: list the files and read
/// one. Device control: backup (it sends ReinitializeDevice start-backup) as a job.
/// </summary>
internal static class FileEndpoints
{
    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        api.MapGet("/devices/{instance}/files", async (uint instance, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var client = session.ConnectedClient;
            var deviceId = new ObjectIdentifier(ObjectType.Device, instance);
            return await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                var objects = await client.ReadArrayAsync(device.Address, deviceId, PropertyIdentifier.ObjectList, cancellationToken: ctx.RequestAborted);
                var ids = objects.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value).Where(i => i.Type == ObjectType.File).ToList();
                HashSet<ObjectIdentifier>? configuration = null;
                try
                {
                    configuration = [.. await new DeviceFiles(client).ConfigurationFilesAsync(device.Address, deviceId, ctx.RequestAborted)];
                }
                catch (BacnetServiceException)
                {
                    // No Configuration_Files: the device does not do backup and restore.
                }

                var files = new List<FileInfoView>();
                foreach (var id in ids.Union(configuration ?? []))
                {
                    files.Add(await DescribeAsync(client, device.Address, id, configuration?.Contains(id) ?? false, ctx.RequestAborted));
                }

                return new FilesView(instance, configuration is not null, files);
            }, ctx.RequestAborted);
        });

        api.MapGet("/devices/{instance}/files/{obj}", async (uint instance, string obj, string? format, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = ScheduleEndpoints.Expect(obj, ObjectType.File, "a File object (e.g. file:1)");
            var raw = (format?.Trim().ToLowerInvariant()) switch
            {
                null or "" or "json" => false,
                "raw" => true,
                _ => throw new ArgumentException("format is json (default) or raw."),
            };
            var client = session.ConnectedClient;
            var content = await server.Gate.RunAsync(instance, server.SlowLink, () => new DeviceFiles(client).ReadAsync(device.Address, id, cancellationToken: ctx.RequestAborted), ctx.RequestAborted);
            if (raw)
            {
                // Record files: one record per line, as on the Files tab and bactb file read.
                var octets = content.RecordAccess ? [.. content.Records.SelectMany((r, i) => i == 0 ? r : [(byte)'\n', .. r])] : content.Octets;
                return Results.Bytes(octets, "application/octet-stream", $"{BacnetNames.Of(id.Type)}-{id.Instance}.bin");
            }

            return Results.Ok(Content(id, content));
        });

        api.MapPost("/devices/{instance}/backup", async (uint instance, BackupRequest? body, HttpContext ctx) =>
        {
            body ??= new BackupRequest(null, false);
            var (device, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"back up device {instance}", () => (ApiEndpoints.Device(session, instance), session.ConnectedClient));
            if (server.Jobs.Running("backup") is { } running)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"A backup is already running: {running.Id}.");
            }

            var action = $"back up device {instance} (ReinitializeDevice start-backup, read Configuration_Files, end-backup){(body.Password is { Length: > 0 } ? " with a password" : "")}";
            var job = await server.ChangeAsync(ctx, ApiLevel.DeviceControl, action, body.Confirm, () => Task.FromResult(server.Jobs.Start("backup", async (job, ct) =>
            {
                job.Report(null, null, "starting");
                var backup = await server.Gate.RunAsync(instance, server.SlowLink,
                    () => new DeviceFiles(client).BackupAsync(device.Address, instance, body.Password, step => job.Report(null, null, step), ct), ct);
                return backup;
            })));
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });
    }

    private static async Task<FileInfoView> DescribeAsync(BacnetClient client, Engine.Network.BacnetAddress address, ObjectIdentifier id, bool configuration, CancellationToken ct)
    {
        async Task<IReadOnlyList<BacnetValue>?> Get(PropertyIdentifier p)
        {
            try
            {
                return await client.ReadPropertyAsync(address, id, p, cancellationToken: ct).ConfigureAwait(false);
            }
            catch (BacnetServiceException)
            {
                return null;
            }
        }

        var name = await Get(PropertyIdentifier.ObjectName).ConfigureAwait(false) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : "";
        var record = await Get(PropertyIdentifier.FileAccessMethod).ConfigureAwait(false) is [BacnetValue.EnumeratedValue { Value: 0 }];
        ulong? size = await Get(record ? PropertyIdentifier.RecordCount : PropertyIdentifier.FileSize).ConfigureAwait(false) is [BacnetValue.UnsignedValue u] ? u.Value : null;
        var type = await Get(PropertyIdentifier.FileType).ConfigureAwait(false) is [BacnetValue.CharacterStringValue t] ? t.Value.Value : null;
        var readOnly = await Get(PropertyIdentifier.ReadOnly).ConfigureAwait(false) is [BacnetValue.BooleanValue { Value: true }];
        bool? archive = await Get(PropertyIdentifier.Archive).ConfigureAwait(false) is [BacnetValue.BooleanValue a] ? a.Value : null;
        var modified = await Get(PropertyIdentifier.ModificationDate).ConfigureAwait(false) is [BacnetValue.DateValue d, BacnetValue.TimeValue tm]
            ? TrendCsv.Timestamp(new Protocol.Services.BacnetDateTime(d.Value, tm.Value))
            : null;
        return new FileInfoView(id.ToString(), name, record ? "record" : "stream", size, type, readOnly, archive, modified, configuration);
    }

    private static FileContentView Content(ObjectIdentifier id, FileContent content) => content.RecordAccess
        ? new FileContentView(id.ToString(), "record", content.Length, null, [.. content.Records.Select(Convert.ToBase64String)],
            content.Records.All(r => Text(r) is not null) ? string.Join("\n", content.Records.Select(r => Text(r))) : null)
        : new FileContentView(id.ToString(), "stream", content.Length, Convert.ToBase64String(content.Octets), null, Text(content.Octets));

    /// <summary>The octets as text when they are UTF-8 without control characters other than tab and line breaks; else null.</summary>
    internal static string? Text(byte[] octets)
    {
        try
        {
            var text = new UTF8Encoding(false, true).GetString(octets);
            return text.Any(c => char.IsControl(c) && c is not ('\t' or '\r' or '\n')) ? null : text;
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
    }
}
