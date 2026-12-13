using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>File objects, AtomicReadFile / AtomicWriteFile and backup / restore [135 §12.13, §14, §19.1] against the simulator.</summary>
public sealed class FileTransferTests
{
    private static readonly ObjectIdentifier File1 = new(ObjectType.File, 1);
    private static readonly ObjectIdentifier File2 = new(ObjectType.File, 2);
    private static readonly ObjectIdentifier Bv1 = new(ObjectType.BinaryValue, 1);

    private static Task<SimulatorTests.Rig> StartAsync(string? password = null) =>
        SimulatorTests.Rig.StartAsync("bv:1,file:2", new SimDeviceOptions { Instance = 4002, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1, Password = password, MaxApduAccepted = 128 });

    private static byte[] Octets(SimulatorTests.Rig rig, ObjectIdentifier id)
    {
        byte[] copy = [];
        rig.Sim.RunLocked(() => copy = [.. rig.Sim.Find(id)!.File!.Octets]);
        return copy;
    }

    private static async Task<BacnetError> ErrorOf(Func<Task> call)
    {
        var ex = await Assert.ThrowsAsync<BacnetServiceException>(call);
        return Assert.IsType<BacnetError>(ex.BasicError);
    }

    [Fact]
    public async Task Stream_files_are_read_and_written_in_chunks_that_fit_max_apdu()
    {
        await using var rig = await StartAsync();
        rig.Client.SetPeer(rig.Address, new PeerInfo(128, Segmentation.NoSegmentation));
        var files = new DeviceFiles(rig.Client);
        Assert.Equal(104, files.ChunkSize(rig.Address));

        var reports = new List<(long Done, long? Total)>();
        var content = await files.ReadAsync(rig.Address, File1, new SyncProgress(reports.Add));
        Assert.False(content.RecordAccess);
        Assert.Equal(Octets(rig, File1), content.Octets);
        Assert.True(content.Octets.Length > 1500);
        Assert.True(reports.Count >= content.Octets.Length / 104);
        Assert.Equal((content.Octets.Length, (long?)content.Octets.Length), reports[^1]);

        // Replace with something longer, then shorter: File_Size follows, Archive is cleared.
        await rig.WriteAsync(File1, PropertyIdentifier.Archive, BacnetValue.Of(true));
        var big = Enumerable.Range(0, 5000).Select(i => (byte)(i * 31)).ToArray();
        await files.WriteAsync(rig.Address, File1, FileContent.Stream(big));
        Assert.Equal(big, Octets(rig, File1));
        Assert.Equal(BacnetValue.Unsigned(5000), (await rig.ReadAsync(File1, PropertyIdentifier.FileSize))[0]);
        Assert.Equal(BacnetValue.Of(false), (await rig.ReadAsync(File1, PropertyIdentifier.Archive))[0]);
        await files.WriteAsync(rig.Address, File1, FileContent.Stream("short"u8.ToArray()));
        Assert.Equal("short"u8.ToArray(), (await files.ReadAsync(rig.Address, File1)).Octets);

        // Errors [135 §14]: past the end, wrong access method, not a File object, no such object.
        var past = new AtomicReadFileRequest(File1, false, 100, 10);
        Assert.Equal(ErrorCode.InvalidFileStartPosition, (await ErrorOf(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicReadFile, ServiceCodec.Encode(past)))).Code);
        var records = new AtomicReadFileRequest(File1, true, 0, 1);
        Assert.Equal(ErrorCode.InvalidFileAccessMethod, (await ErrorOf(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicReadFile, ServiceCodec.Encode(records)))).Code);
        var notFile = new AtomicReadFileRequest(Bv1, false, 0, 1);
        Assert.Equal(ErrorCode.InconsistentObjectType, (await ErrorOf(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicReadFile, ServiceCodec.Encode(notFile)))).Code);
        var missing = new AtomicWriteFileRequest(new ObjectIdentifier(ObjectType.File, 9), false, 0, [[1]]);
        Assert.Equal(ErrorCode.UnknownObject, (await ErrorOf(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicWriteFile, ServiceCodec.Encode(missing)))).Code);

        // Appending (start -1) answers with where it went.
        var append = new AtomicWriteFileRequest(File1, false, -1, ["!"u8.ToArray()]);
        var ack = ServiceCodec.Decode<AtomicWriteFileAck>((await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicWriteFile, ServiceCodec.Encode(append))).ServiceData!).Value!;
        Assert.Equal(5, ack.Start);
        Assert.Equal("short!"u8.ToArray(), Octets(rig, File1));
    }

    [Fact]
    public async Task Record_files_and_read_only_files()
    {
        await using var rig = await StartAsync();
        var csv = new ObjectIdentifier(ObjectType.File, 3);
        var o = SimObjectFactory.Create(ObjectType.File, 3);
        SimObjectFactory.File(o, new SimFile(true, ["a,b"u8.ToArray(), "1,2"u8.ToArray(), "3,4"u8.ToArray()]), "text/csv", readOnly: true);
        rig.Sim.Add(o);
        var files = new DeviceFiles(rig.Client);

        var content = await files.ReadAsync(rig.Address, csv);
        Assert.True(content.RecordAccess);
        Assert.Equal(["a,b", "1,2", "3,4"], content.Records.Select(r => System.Text.Encoding.ASCII.GetString(r)));
        Assert.Equal(BacnetValue.Unsigned(3), (await rig.ReadAsync(csv, PropertyIdentifier.RecordCount))[0]);
        Assert.Contains((BacnetValue)new BacnetValue.ObjectIdValue(csv), await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4002), PropertyIdentifier.ConfigurationFiles));

        // Read_Only: writes are refused outside a restore.
        var write = new AtomicWriteFileRequest(csv, true, 0, ["x"u8.ToArray()]);
        Assert.Equal(ErrorCode.FileAccessDenied, (await ErrorOf(() => rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicWriteFile, ServiceCodec.Encode(write)))).Code);
        await Assert.ThrowsAsync<InvalidOperationException>(() => files.WriteAsync(rig.Address, csv, FileContent.Stream([1])));

        // A profile can give a File object its records.
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "x,y\r\n5,6\r\n");
            var profile = new SimProfile { Objects = [new SimObjectSpec { Type = "file", Instance = 1, Content = path, RecordAccess = true, Description = "points" }] };
            var built = Assert.Single(profile.Build().Objects);
            Assert.True(built.File!.RecordAccess);
            Assert.Equal(["x,y", "5,6"], built.File.Records.Select(r => System.Text.Encoding.ASCII.GetString(r)));
            Assert.Equal(BacnetValue.String("points"), built.Get(PropertyIdentifier.Description)![0]);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Backup_and_restore_with_the_device_password()
    {
        await using var rig = await StartAsync(password: "bench-only");
        var files = new DeviceFiles(rig.Client);
        var original1 = Octets(rig, File1);
        var log = new List<string>();

        Assert.Equal(ErrorCode.PasswordFailure, (await ErrorOf(() => files.BackupAsync(rig.Address, 4002, "wrong"))).Code);

        var backup = await files.BackupAsync(rig.Address, 4002, "bench-only", log.Add);
        Assert.Equal(2, backup.Files.Count);
        Assert.Equal(["file:1", "file:2"], backup.Files.Select(f => f.Object));
        Assert.Equal(original1, backup.Files[0].ToContent().Octets);
        Assert.Equal("Simulator", backup.Model);
        Assert.Contains("Backup ended", log);
        Assert.Equal(BacnetValue.Enumerated(0), (await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4002), PropertyIdentifier.BackupAndRestoreState))[0]);
        Assert.DoesNotContain("bench-only", System.Text.Json.JsonSerializer.Serialize(backup, DeviceBackup.Json));

        // Start-backup does not restart the device: it keeps answering.
        await files.ReinitializeAsync(rig.Address, ReinitializedState.StartBackup, "bench-only");
        Assert.Equal(BacnetValue.Enumerated(3), (await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4002), PropertyIdentifier.BackupAndRestoreState))[0]);
        Assert.Equal(ErrorCode.ConfigurationInProgress, (await ErrorOf(() => files.ReinitializeAsync(rig.Address, ReinitializedState.StartRestore, "bench-only"))).Code);
        await files.ReinitializeAsync(rig.Address, ReinitializedState.EndBackup, "bench-only");
        Assert.Equal(ErrorCode.ServiceRequestDenied, (await ErrorOf(() => files.ReinitializeAsync(rig.Address, ReinitializedState.EndBackup, "bench-only"))).Code);

        // Change the file, then restore: it is back as it was.
        await files.WriteAsync(rig.Address, File1, FileContent.Stream("changed"u8.ToArray()));
        var restored = new List<bool>();
        rig.Sim.RestoreFinished += restored.Add;
        await files.RestoreAsync(rig.Address, 4002, backup, "bench-only", log.Add);
        Assert.Equal(original1, Octets(rig, File1));
        Assert.Equal([true], restored);
        Assert.Contains("Restore ended", log);

        // A restore that fails part-way is aborted and the files are put back.
        var before = "before"u8.ToArray();
        await files.WriteAsync(rig.Address, File1, FileContent.Stream(before));
        var broken = backup with { Files = [backup.Files[0], new BackupFile { Object = "file:9", Data = "AA==" }] };
        await Assert.ThrowsAsync<BacnetServiceException>(() => files.RestoreAsync(rig.Address, 4002, broken, "bench-only", log.Add));
        Assert.Equal(before, Octets(rig, File1));
        Assert.Equal([true, false], restored);
        Assert.Contains(log, l => l.StartsWith("Restore aborted", StringComparison.Ordinal));

        // Round trip through the backup file.
        var path = Path.GetTempFileName();
        try
        {
            backup.Save(path);
            var loaded = DeviceBackup.Load(path);
            Assert.Equal(backup.Files[1].Data, loaded.Files[1].Data);
            Assert.Equal(4002u, loaded.Device);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task An_abandoned_restore_times_out_and_puts_the_files_back()
    {
        await using var rig = await StartAsync();
        var files = new DeviceFiles(rig.Client);
        var device = new ObjectIdentifier(ObjectType.Device, 4002);
        var original = Octets(rig, File2);
        await rig.WriteAsync(device, PropertyIdentifier.BackupFailureTimeout, BacnetValue.Unsigned(1));

        await files.ReinitializeAsync(rig.Address, ReinitializedState.StartRestore, null);
        await rig.Client.SendConfirmedAsync(rig.Address, ConfirmedService.AtomicWriteFile, ServiceCodec.Encode(new AtomicWriteFileRequest(File2, false, 0, ["half"u8.ToArray()])));
        Assert.NotEqual(original, Octets(rig, File2));
        await Task.Delay(1600);
        Assert.Equal(BacnetValue.Enumerated(0), (await rig.ReadAsync(device, PropertyIdentifier.BackupAndRestoreState))[0]);
        Assert.Equal(original, Octets(rig, File2));
    }

    /// <summary>Progress that reports on the calling thread (Progress&lt;T&gt; posts to the thread pool).</summary>
    private sealed class SyncProgress(Action<(long, long?)> report) : IProgress<(long Done, long? Total)>
    {
        public void Report((long Done, long? Total) value) => report(value);
    }
}
