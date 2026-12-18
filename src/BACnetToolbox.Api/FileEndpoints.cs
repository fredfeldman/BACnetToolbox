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
/// one. Device control, each as a job: backup (it sends ReinitializeDevice start-backup), write a file, and restore.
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
            var action = $"back up device {instance} (ReinitializeDevice start-backup, read Configuration_Files, end-backup){(body.Password is { Length: > 0 } ? " with a password" : "")}";
            var job = await server.ChangeJobAsync(ctx, ApiLevel.DeviceControl, "backup", action, body.Confirm, async (job, ct) =>
            {
                job.Report(null, null, "starting");
                return await server.Gate.RunAsync(instance, server.SlowLink,
                    () => new DeviceFiles(client).BackupAsync(device.Address, instance, body.Password, step => job.Report(null, null, step), ct), ct);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        // A job, not a plain request: a client that goes away must not leave half a file behind.
        api.MapPut("/devices/{instance}/files/{obj}", async (uint instance, string obj, WriteFileRequest? body, HttpContext ctx) =>
        {
            body ??= new WriteFileRequest(null, null, null, false);
            var (device, id, content, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"write a file in device {instance}", () =>
                (ApiEndpoints.Device(session, instance), ScheduleEndpoints.Expect(obj, ObjectType.File, "a File object (e.g. file:1)"), NewContent(body), session.ConnectedClient));
            var action = $"replace the contents of {id} in device {instance} with {Size(content)}";
            var job = await server.ChangeJobAsync(ctx, ApiLevel.DeviceControl, "file-write", action, body.Confirm, async (job, ct) =>
            {
                job.Report(0, null, $"writing {Size(content)}");
                await server.Gate.RunAsync(instance, server.SlowLink, async () =>
                {
                    await new DeviceFiles(client).WriteAsync(device.Address, id, content, new JobProgress(job), ct);
                    return true;
                }, ct);
                return new DoneView(instance, action);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });

        api.MapPost("/devices/{instance}/restore", async (uint instance, RestoreRequest? body, HttpContext ctx) =>
        {
            body ??= new RestoreRequest(null, null, null, null, false);
            var (device, backup, client) = server.Prepare(ctx, ApiLevel.DeviceControl, $"restore device {instance}", () =>
                (ApiEndpoints.Device(session, instance), Backup(server, body, instance), session.ConnectedClient));
            var from = backup.Device == instance ? "" : $" of ANOTHER DEVICE, {backup.Device} \"{backup.DeviceName}\",";
            var action = $"restore device {instance} from a backup{from} taken {backup.Taken:yyyy-MM-dd HH:mm}: replace {string.Join(", ", backup.Files.Select(f => $"{f.Object} ({Size(f.ToContent())})"))}{(body.Password is { Length: > 0 } ? ", with a password" : "")}";
            var job = await server.ChangeJobAsync(ctx, ApiLevel.DeviceControl, "restore", action, body.Confirm, async (job, ct) =>
            {
                job.Report(null, null, "starting");
                await server.Gate.RunAsync(instance, server.SlowLink, async () =>
                {
                    await new DeviceFiles(client).RestoreAsync(device.Address, instance, backup, body.Password, step => job.Report(null, null, step), ct);
                    return true;
                }, ct);
                return new DoneView(instance, action);
            });
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        });
    }

    /// <summary>The new contents: exactly one of data (base64), text (UTF-8) and records (base64 each).</summary>
    private static FileContent NewContent(WriteFileRequest body)
    {
        if ((body.Data is null ? 0 : 1) + (body.Text is null ? 0 : 1) + (body.Records is null ? 0 : 1) != 1)
        {
            throw new ArgumentException("Give exactly one of data (base64), text, or records (a list of base64 records, for a record-access file).");
        }

        return body.Records is { } records ? FileContent.OfRecords([.. records.Select((r, i) => Base64(r, $"records[{i}]"))])
            : FileContent.Stream(body.Text is { } text ? Encoding.UTF8.GetBytes(text) : Base64(body.Data, "data"));
    }

    /// <summary>The backup to restore, from the request or a finished backup job, checked whole before anything is sent.</summary>
    private static DeviceBackup Backup(ApiServer server, RestoreRequest body, uint instance)
    {
        if (body.Backup is null == string.IsNullOrWhiteSpace(body.BackupJob))
        {
            throw new ArgumentException("Give backup (the JSON a backup returns) or backupJob (the id of a finished backup job), not both.");
        }

        var backup = body.Backup;
        if (backup is null)
        {
            var id = body.BackupJob!.Trim();
            var job = server.Jobs.Get(id) ?? throw new KeyNotFoundException($"No job {id}.");
            backup = job.Result as DeviceBackup ?? throw new ArgumentException($"{id} is not a finished backup ({job.Kind}, {job.State}).");
        }

        if (backup.Files is not { Count: > 0 })
        {
            throw new ArgumentException("The backup has no files.");
        }

        var seen = new HashSet<ObjectIdentifier>();
        foreach (var f in backup.Files)
        {
            var id = ScheduleEndpoints.Expect(f?.Object ?? "", ObjectType.File, "a File object");
            if (!seen.Add(id))
            {
                throw new ArgumentException($"The backup has {id} twice.");
            }

            if (f!.RecordAccess)
            {
                _ = (f.Records ?? throw new ArgumentException($"{id}: records is missing.")).Select((r, i) => Base64(r, $"{id} records[{i}]")).ToList();
            }
            else
            {
                Base64(f.Data, $"{id} data");
            }
        }

        if (backup.Device != instance && body.OtherDevice != true)
        {
            throw new ArgumentException($"The backup is from device {backup.Device}, not {instance}. Send \"otherDevice\": true to restore it here anyway.");
        }

        return backup;
    }

    private static byte[] Base64(string? text, string what)
    {
        try
        {
            return Convert.FromBase64String(text ?? throw new ArgumentException($"{what} is missing."));
        }
        catch (FormatException)
        {
            throw new ArgumentException($"{what} is not base64.");
        }
    }

    private static string Size(FileContent c) => c.RecordAccess ? $"{c.Records.Count} records" : $"{c.Octets.Length} octets";

    /// <summary>Progress on the job at most twice a second (a file can take thousands of chunks), and at the end.</summary>
    private sealed class JobProgress(JobManager.Job job) : IProgress<(long Done, long? Total)>
    {
        private long _last = Environment.TickCount64;

        public void Report((long Done, long? Total) value)
        {
            var now = Environment.TickCount64;
            if (value.Done == value.Total || now - _last >= 500)
            {
                _last = now;
                job.Report((int)Math.Min(value.Done, int.MaxValue), value.Total is { } t ? (int)Math.Min(t, int.MaxValue) : null);
            }
        }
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
