using System.CommandLine;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Cli;

/// <summary>File transfer (AtomicReadFile / AtomicWriteFile) and device backup / restore [135 §14, §19.1].</summary>
internal static class FileCommands
{
    private static readonly Argument<uint> DeviceArg = new("device") { Description = "Device instance number." };
    private static readonly Option<string?> Password = new("--password") { Description = "The device's ReinitializeDevice password, if it has one. Used for this run only, never stored (not in the backup file either)." };

    public static IEnumerable<Command> Build()
    {
        var file = new Command("file", "Read or write a File object's contents (AtomicReadFile / AtomicWriteFile) in chunks that fit the device's Max_APDU.");
        file.Add(Read());
        file.Add(Write());
        yield return file;
        yield return Backup();
        yield return Restore();
    }

    private static void AddConnection(Command cmd)
    {
        foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
        {
            cmd.Add(o);
        }
    }

    /// <summary>Progress on stderr, reported in order on the transfer's own thread (Progress&lt;T&gt; would post to the thread pool).</summary>
    private sealed class Meter(string what) : IProgress<(long Done, long? Total)>
    {
        public void Report((long Done, long? Total) x) => Console.Error.Write($"\r{what} {x.Done}{(x.Total is { } t ? $"/{t}" : "")}   ");
    }

    private static Command Read()
    {
        var obj = new Argument<string>("object") { Description = "The File object, e.g. file:1." };
        var output = new Option<string?>("--output", "-o") { Description = "Write the contents here (default: print as text). Record files are written one record per line." };
        var cmd = new Command("read", "Read a whole file from a device.") { DeviceArg, obj, output };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = BacnetParse.ParseObject(p.GetValue(obj)!);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(DeviceArg), ct);
            var files = new DeviceFiles(client);
            var content = await files.ReadAsync(address, id, new Meter("read"), ct);
            Console.Error.WriteLine();
            var octets = content.RecordAccess ? Lines(content.Records) : content.Octets;
            if (p.GetValue(output) is { } path)
            {
                await File.WriteAllBytesAsync(path, octets, ct);
                Console.WriteLine($"Read {id}: {(content.RecordAccess ? $"{content.Records.Count} records" : $"{content.Octets.Length} octets")} in chunks of up to {files.ChunkSize(address)} octets → {path}");
            }
            else
            {
                Console.WriteLine(System.Text.Encoding.UTF8.GetString(octets));
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Write()
    {
        var obj = new Argument<string>("object") { Description = "The File object, e.g. file:1." };
        var input = new Argument<string>("input") { Description = "File whose contents replace the File object's. For a record file, each line is one record." };
        var cmd = new Command("write", "Replace a File object's contents on a device (sets File_Size to 0 where allowed, then writes from the start). This changes the device.") { DeviceArg, obj, input };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = BacnetParse.ParseObject(p.GetValue(obj)!);
            var data = await File.ReadAllBytesAsync(p.GetValue(input)!, ct);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(DeviceArg), ct);
            var files = new DeviceFiles(client);
            var method = await client.ReadPropertyAsync(address, id, PropertyIdentifier.FileAccessMethod, cancellationToken: ct);
            var content = method is [BacnetValue.EnumeratedValue { Value: 0 }] ? FileContent.OfRecords(SplitLines(data)) : FileContent.Stream(data);
            await files.WriteAsync(address, id, content, new Meter("written"), ct);
            Console.Error.WriteLine();
            Console.WriteLine($"Wrote {id}: {(content.RecordAccess ? $"{content.Records.Count} records" : $"{data.Length} octets")} in chunks of up to {files.ChunkSize(address)} octets.");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Backup()
    {
        var output = new Option<string>("--output", "-o") { Description = "Backup file to write (JSON with the configuration files).", Required = true };
        var cmd = new Command("backup", "Back up a device [135 §19.1]: ReinitializeDevice start-backup, read Configuration_Files and each file, end-backup. Reads only, but the device may pause its normal work while the backup runs.")
        {
            DeviceArg, output, Password,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            var instance = p.GetValue(DeviceArg);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            var backup = await new DeviceFiles(client).BackupAsync(address, instance, p.GetValue(Password), m => Console.Error.WriteLine(m), ct);
            backup.Save(p.GetValue(output)!);
            Console.WriteLine($"Backup of device {instance} \"{backup.DeviceName}\" ({backup.Vendor} {backup.Model} {backup.Firmware}): {backup.Files.Count} file(s) → {p.GetValue(output)}");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Restore()
    {
        var input = new Argument<string>("backup") { Description = "Backup file made by 'bactb backup'." };
        var yes = new Option<bool>("--yes") { Description = "Confirm: the device's configuration files are replaced, and it may restart or change behaviour. Required." };
        var cmd = new Command("restore", "Restore a backup to a device [135 §19.1]: ReinitializeDevice start-restore, write each configuration file, end-restore (abort-restore if a write fails). Needs --yes.")
        {
            DeviceArg, input, yes, Password,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var backup = DeviceBackup.Load(p.GetValue(input)!);
            var instance = p.GetValue(DeviceArg);
            if (!p.GetValue(yes))
            {
                Console.Error.WriteLine($"Restoring replaces device {instance}'s configuration with {backup.Files.Count} file(s) from device {backup.Device} \"{backup.DeviceName}\" taken {backup.Taken:yyyy-MM-dd HH:mm}. Add --yes to go ahead.");
                return Commands.UsageError;
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            await new DeviceFiles(client).RestoreAsync(address, instance, backup, p.GetValue(Password), m => Console.Error.WriteLine(m), ct);
            Console.WriteLine($"Restored {backup.Files.Count} file(s) to device {instance}.");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static byte[] Lines(IReadOnlyList<byte[]> records) => [.. records.SelectMany(r => r.Append((byte)'\n'))];

    private static List<byte[]> SplitLines(byte[] data)
    {
        var text = data.AsSpan();
        var records = new List<byte[]>();
        while (text.Length > 0)
        {
            var nl = text.IndexOf((byte)'\n');
            var line = nl < 0 ? text : text[..nl];
            records.Add(line.TrimEnd((byte)'\r').ToArray());
            text = nl < 0 ? [] : text[(nl + 1)..];
        }

        return records;
    }
}
