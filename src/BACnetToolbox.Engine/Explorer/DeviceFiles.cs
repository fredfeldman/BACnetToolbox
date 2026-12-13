using System.Text.Json;
using System.Text.Json.Serialization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>A File object's contents: octets (stream access) or records (record access).</summary>
public sealed record FileContent(bool RecordAccess, byte[] Octets, IReadOnlyList<byte[]> Records)
{
    public static FileContent Stream(byte[] octets) => new(false, octets, []);

    public static FileContent OfRecords(IReadOnlyList<byte[]> records) => new(true, [], records);

    public long Length => RecordAccess ? Records.Sum(r => (long)r.Length) : Octets.Length;
}

/// <summary>One configuration file in a backup.</summary>
public sealed record BackupFile
{
    public required string Object { get; init; }

    public string Name { get; init; } = "";

    public bool RecordAccess { get; init; }

    /// <summary>Stream files: the octets, base64.</summary>
    public string? Data { get; init; }

    /// <summary>Record files: each record, base64.</summary>
    public IReadOnlyList<string>? Records { get; init; }

    public FileContent ToContent() => RecordAccess
        ? FileContent.OfRecords([.. (Records ?? []).Select(Convert.FromBase64String)])
        : FileContent.Stream(Convert.FromBase64String(Data ?? ""));
}

/// <summary>
/// A device backup [135 §19.1]: the device's identity and its configuration files. Never holds the password used to
/// start the backup.
/// </summary>
public sealed record DeviceBackup
{
    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    public uint Device { get; init; }

    public string DeviceName { get; init; } = "";

    public string Vendor { get; init; } = "";

    public string Model { get; init; } = "";

    public string Firmware { get; init; } = "";

    public DateTime Taken { get; init; }

    public IReadOnlyList<BackupFile> Files { get; init; } = [];

    public static DeviceBackup Load(string path) =>
        JsonSerializer.Deserialize<DeviceBackup>(File.ReadAllText(path), Json) ?? throw new InvalidDataException($"{path} is empty.");

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));
}

/// <summary>
/// File transfer with AtomicReadFile / AtomicWriteFile [135 §14] in chunks that fit the device's Max_APDU, and device
/// backup and restore with ReinitializeDevice and the device's Configuration_Files [135 §19.1].
/// </summary>
public sealed class DeviceFiles(BacnetClient client)
{
    /// <summary>Octets an AtomicReadFile-ACK or AtomicWriteFile-Request adds around the data (with room to spare).</summary>
    private const int Overhead = 24;

    /// <summary>How long to wait for the device to finish preparing a backup or restore, at most.</summary>
    public TimeSpan MaxPreparation { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Octets per AtomicReadFile/AtomicWriteFile: the smaller of the device's and our Max_APDU less the service
    /// overhead, so no transfer needs segmentation.
    /// </summary>
    public int ChunkSize(BacnetAddress device) => Math.Max(32, Math.Min(client.GetPeer(device).MaxApdu, client.MaxApduAccepted) - Overhead);

    /// <summary>Read a whole file. <paramref name="progress"/> gets (octets or records done, total if known).</summary>
    public async Task<FileContent> ReadAsync(BacnetAddress device, ObjectIdentifier file, IProgress<(long Done, long? Total)>? progress = null, CancellationToken cancellationToken = default)
    {
        var (recordAccess, size) = await DescribeAsync(device, file, cancellationToken).ConfigureAwait(false);
        var chunk = ChunkSize(device);
        if (recordAccess)
        {
            var records = new List<byte[]>();
            while (true)
            {
                // Records vary in size: ask for a few at a time and let the device trim to what fits.
                var ack = await ReadChunkAsync(device, new AtomicReadFileRequest(file, true, records.Count, (uint)Math.Max(1, chunk / 64)), cancellationToken).ConfigureAwait(false);
                records.AddRange(ack.Data);
                progress?.Report((records.Count, size));
                if (ack.EndOfFile || ack.Data.Count == 0)
                {
                    return FileContent.OfRecords(records);
                }
            }
        }

        using var data = new MemoryStream();
        while (true)
        {
            var ack = await ReadChunkAsync(device, new AtomicReadFileRequest(file, false, (int)data.Length, (uint)chunk), cancellationToken).ConfigureAwait(false);
            var block = ack.Data.Count > 0 ? ack.Data[0] : [];
            data.Write(block);
            progress?.Report((data.Length, size));
            if (ack.EndOfFile || block.Length == 0)
            {
                return FileContent.Stream(data.ToArray());
            }
        }
    }

    /// <summary>
    /// Replace a file's contents: set File_Size (or Record_Count) to 0 where the device allows it, then write from the
    /// start in chunks. <paramref name="progress"/> gets (octets or records done, total).
    /// </summary>
    public async Task WriteAsync(BacnetAddress device, ObjectIdentifier file, FileContent content, IProgress<(long Done, long? Total)>? progress = null, CancellationToken cancellationToken = default)
    {
        var (recordAccess, _) = await DescribeAsync(device, file, cancellationToken).ConfigureAwait(false);
        if (recordAccess != content.RecordAccess)
        {
            throw new InvalidOperationException($"{file} uses {(recordAccess ? "record" : "stream")} access but the data is {(content.RecordAccess ? "records" : "a stream")}.");
        }

        try
        {
            await client.WritePropertyAsync(device, file, recordAccess ? PropertyIdentifier.RecordCount : PropertyIdentifier.FileSize, [BacnetValue.Unsigned(0)], cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (BacnetServiceException)
        {
            // Not every device lets File_Size be written; writing from the start still replaces what is there.
        }

        var chunk = ChunkSize(device);
        if (recordAccess)
        {
            var i = 0;
            while (i < content.Records.Count)
            {
                var batch = new List<byte[]>();
                var octets = 0;
                while (i + batch.Count < content.Records.Count && (batch.Count == 0 || octets + content.Records[i + batch.Count].Length + 3 <= chunk))
                {
                    octets += content.Records[i + batch.Count].Length + 3;
                    batch.Add(content.Records[i + batch.Count]);
                }

                await WriteChunkAsync(device, new AtomicWriteFileRequest(file, true, i, batch), cancellationToken).ConfigureAwait(false);
                i += batch.Count;
                progress?.Report((i, content.Records.Count));
            }

            return;
        }

        for (var at = 0; at < content.Octets.Length || at == 0; at += chunk)
        {
            var block = content.Octets.AsSpan(at, Math.Min(chunk, content.Octets.Length - at)).ToArray();
            await WriteChunkAsync(device, new AtomicWriteFileRequest(file, false, at, [block]), cancellationToken).ConfigureAwait(false);
            progress?.Report((at + block.Length, content.Octets.Length));
            if (content.Octets.Length == 0)
            {
                break;
            }
        }
    }

    /// <summary>
    /// Back up a device [135 §19.1.1]: ReinitializeDevice start-backup, wait while it prepares, read Configuration_Files
    /// and each file, then end-backup (also when a step fails). <paramref name="password"/> is used for this run only.
    /// </summary>
    public async Task<DeviceBackup> BackupAsync(BacnetAddress device, uint instance, string? password, Action<string>? log = null, CancellationToken cancellationToken = default)
    {
        var deviceId = new ObjectIdentifier(ObjectType.Device, instance);
        var info = await DeviceInfoAsync(device, deviceId, cancellationToken).ConfigureAwait(false);
        await ReinitializeAsync(device, ReinitializedState.StartBackup, password, cancellationToken).ConfigureAwait(false);
        log?.Invoke("Backup started");
        try
        {
            await WaitWhilePreparingAsync(device, deviceId, PropertyIdentifier.BackupPreparationTime, 1, cancellationToken).ConfigureAwait(false);
            var files = new List<BackupFile>();
            foreach (var file in await ConfigurationFilesAsync(device, deviceId, cancellationToken).ConfigureAwait(false))
            {
                var name = await NameAsync(device, file, cancellationToken).ConfigureAwait(false);
                var content = await ReadAsync(device, file, cancellationToken: cancellationToken).ConfigureAwait(false);
                log?.Invoke($"Read {file} \"{name}\": {(content.RecordAccess ? $"{content.Records.Count} records" : $"{content.Octets.Length} octets")}");
                files.Add(new BackupFile
                {
                    Object = $"{BacnetNames.Of(file.Type)}:{file.Instance}",
                    Name = name,
                    RecordAccess = content.RecordAccess,
                    Data = content.RecordAccess ? null : Convert.ToBase64String(content.Octets),
                    Records = content.RecordAccess ? [.. content.Records.Select(Convert.ToBase64String)] : null,
                });
            }

            return info with { Files = files, Taken = DateTime.Now };
        }
        finally
        {
            try
            {
                await ReinitializeAsync(device, ReinitializedState.EndBackup, password, CancellationToken.None).ConfigureAwait(false);
                log?.Invoke("Backup ended");
            }
            catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
            {
                log?.Invoke($"End-backup failed: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Restore a backup [135 §19.1.2]: ReinitializeDevice start-restore, wait while it prepares, write each file, then
    /// end-restore. If a write fails, abort-restore is sent so the device keeps its old configuration.
    /// </summary>
    public async Task RestoreAsync(BacnetAddress device, uint instance, DeviceBackup backup, string? password, Action<string>? log = null, CancellationToken cancellationToken = default)
    {
        if (backup.Device != instance)
        {
            log?.Invoke($"Note: the backup was taken from device {backup.Device}, restoring to device {instance}.");
        }

        var deviceId = new ObjectIdentifier(ObjectType.Device, instance);
        await ReinitializeAsync(device, ReinitializedState.StartRestore, password, cancellationToken).ConfigureAwait(false);
        log?.Invoke("Restore started");
        try
        {
            await WaitWhilePreparingAsync(device, deviceId, PropertyIdentifier.RestorePreparationTime, 2, cancellationToken).ConfigureAwait(false);
            foreach (var f in backup.Files)
            {
                var file = BacnetParse.ParseObject(f.Object);
                var content = f.ToContent();
                await WriteAsync(device, file, content, cancellationToken: cancellationToken).ConfigureAwait(false);
                log?.Invoke($"Wrote {file} \"{f.Name}\": {(content.RecordAccess ? $"{content.Records.Count} records" : $"{content.Octets.Length} octets")}");
            }
        }
        catch
        {
            try
            {
                await ReinitializeAsync(device, ReinitializedState.AbortRestore, password, CancellationToken.None).ConfigureAwait(false);
                log?.Invoke("Restore aborted; the device keeps its old configuration");
            }
            catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
            {
                log?.Invoke($"Abort-restore failed: {ex.Message}");
            }

            throw;
        }

        await ReinitializeAsync(device, ReinitializedState.EndRestore, password, cancellationToken).ConfigureAwait(false);
        log?.Invoke("Restore ended");
    }

    public Task ReinitializeAsync(BacnetAddress device, ReinitializedState state, string? password, CancellationToken cancellationToken = default) =>
        client.SendConfirmedAsync(device, ConfirmedService.ReinitializeDevice,
            ServiceCodec.Encode(new ReinitializeDeviceRequest(state, password is { Length: > 0 } ? BacnetCharacterString.Utf8(password) : null)), cancellationToken);

    public async Task<IReadOnlyList<ObjectIdentifier>> ConfigurationFilesAsync(BacnetAddress device, ObjectIdentifier deviceId, CancellationToken cancellationToken = default)
    {
        var values = await client.ReadArrayAsync(device, deviceId, PropertyIdentifier.ConfigurationFiles, cancellationToken: cancellationToken).ConfigureAwait(false);
        return [.. values.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value)];
    }

    private async Task<(bool RecordAccess, long? Size)> DescribeAsync(BacnetAddress device, ObjectIdentifier file, CancellationToken ct)
    {
        var method = await client.ReadPropertyAsync(device, file, PropertyIdentifier.FileAccessMethod, cancellationToken: ct).ConfigureAwait(false);
        var recordAccess = method is [BacnetValue.EnumeratedValue { Value: 0 }];
        long? size = null;
        try
        {
            var prop = recordAccess ? PropertyIdentifier.RecordCount : PropertyIdentifier.FileSize;
            if (await client.ReadPropertyAsync(device, file, prop, cancellationToken: ct).ConfigureAwait(false) is [BacnetValue.UnsignedValue u])
            {
                size = (long)u.Value;
            }
        }
        catch (BacnetServiceException)
        {
        }

        return (recordAccess, size);
    }

    private async Task<AtomicReadFileAck> ReadChunkAsync(BacnetAddress device, AtomicReadFileRequest req, CancellationToken ct)
    {
        var response = await client.SendConfirmedAsync(device, ConfirmedService.AtomicReadFile, ServiceCodec.Encode(req), ct).ConfigureAwait(false);
        var decoded = ServiceCodec.Decode<AtomicReadFileAck>(response.ServiceData ?? []);
        return decoded.Value ?? throw new InvalidDataException($"AtomicReadFile-ACK: {decoded.Error}");
    }

    private async Task WriteChunkAsync(BacnetAddress device, AtomicWriteFileRequest req, CancellationToken ct)
    {
        var response = await client.SendConfirmedAsync(device, ConfirmedService.AtomicWriteFile, ServiceCodec.Encode(req), ct).ConfigureAwait(false);
        if (ServiceCodec.Decode<AtomicWriteFileAck>(response.ServiceData ?? []).Value is { } ack && ack.Start != req.Start && req.Start >= 0)
        {
            throw new InvalidDataException($"The device wrote at {ack.Start}, not {req.Start}.");
        }
    }

    /// <summary>Poll Backup_And_Restore_State while it says preparing (state <paramref name="preparing"/>), up to the time the device gives.</summary>
    private async Task WaitWhilePreparingAsync(BacnetAddress device, ObjectIdentifier deviceId, PropertyIdentifier preparationTime, uint preparing, CancellationToken ct)
    {
        var limit = MaxPreparation;
        try
        {
            if (await client.ReadPropertyAsync(device, deviceId, preparationTime, cancellationToken: ct).ConfigureAwait(false) is [BacnetValue.UnsignedValue s] && s.Value > 0)
            {
                limit = TimeSpan.FromSeconds(Math.Min(s.Value * 2 + 5, MaxPreparation.TotalSeconds));
            }
        }
        catch (BacnetServiceException)
        {
        }

        var until = DateTime.UtcNow + limit;
        while (DateTime.UtcNow < until)
        {
            try
            {
                if (await client.ReadPropertyAsync(device, deviceId, PropertyIdentifier.BackupAndRestoreState, cancellationToken: ct).ConfigureAwait(false) is not [BacnetValue.EnumeratedValue { Value: var state }] || state != preparing)
                {
                    return;
                }
            }
            catch (BacnetServiceException)
            {
                return; // the property is optional; go ahead
            }

            await Task.Delay(1000, ct).ConfigureAwait(false);
        }

        throw new TimeoutException($"The device was still preparing after {limit.TotalSeconds:0} s.");
    }

    private async Task<DeviceBackup> DeviceInfoAsync(BacnetAddress device, ObjectIdentifier deviceId, CancellationToken ct)
    {
        async Task<string> Text(PropertyIdentifier p)
        {
            try
            {
                return await client.ReadPropertyAsync(device, deviceId, p, cancellationToken: ct).ConfigureAwait(false) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : "";
            }
            catch (BacnetServiceException)
            {
                return "";
            }
        }

        return new DeviceBackup
        {
            Device = deviceId.Instance,
            DeviceName = await Text(PropertyIdentifier.ObjectName).ConfigureAwait(false),
            Vendor = await Text(PropertyIdentifier.VendorName).ConfigureAwait(false),
            Model = await Text(PropertyIdentifier.ModelName).ConfigureAwait(false),
            Firmware = await Text(PropertyIdentifier.FirmwareRevision).ConfigureAwait(false),
        };
    }

    private async Task<string> NameAsync(BacnetAddress device, ObjectIdentifier o, CancellationToken ct)
    {
        try
        {
            return await client.ReadPropertyAsync(device, o, PropertyIdentifier.ObjectName, cancellationToken: ct).ConfigureAwait(false) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : "";
        }
        catch (BacnetServiceException)
        {
            return "";
        }
    }
}
