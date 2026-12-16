using System.Diagnostics;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Device management (M11a) between the client helpers and the simulator on loopback: time synchronization,
/// Who-Has, CreateObject / DeleteObject, text messages, Who-Am-I / You-Are and ReadRange.
/// </summary>
public sealed class ManagementTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    private static async Task<BacnetServiceException> FailsAsync(Func<Task> call) => await Assert.ThrowsAsync<BacnetServiceException>(call);

    private static async Task<List<ObjectIdentifier>> ObjectListAsync(SimulatorTests.Rig rig) =>
        [.. (await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, rig.Sim.Id.Instance), PropertyIdentifier.ObjectList)).Cast<BacnetValue.ObjectIdValue>().Select(v => v.Value)];

    [Fact]
    public async Task Time_synchronization_sets_the_device_clock_in_local_time_or_utc()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:1");
        var manage = new DeviceManagement(rig.Client);

        var local = new DateTime(2030, 1, 2, 3, 4, 5, DateTimeKind.Local);
        await manage.SynchronizeTimeAsync(rig.Address, local, utc: false);
        await WaitUntilAsync(() => Math.Abs((rig.Sim.Now - local).TotalSeconds) < 5);

        var utc = new DateTime(2031, 6, 7, 8, 9, 10, DateTimeKind.Utc);
        await manage.SynchronizeTimeAsync(BacnetAddress.GlobalBroadcast, utc, utc: true);
        await WaitUntilAsync(() => Math.Abs((rig.Sim.Now - utc.ToLocalTime()).TotalSeconds) < 5);
    }

    [Fact]
    public async Task Who_has_finds_objects_by_identifier_or_name_within_the_instance_range()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2,bv:1");
        var manage = new DeviceManagement(rig.Client);
        var listen = TimeSpan.FromMilliseconds(400);

        var byId = Assert.Single(await manage.WhoHasAsync(new ObjectIdentifier(ObjectType.AnalogValue, 2), null, null, null, listen));
        Assert.Equal((rig.Sim.Id, "AV-2"), (byId.Device, byId.Name));

        var byName = Assert.Single(await manage.WhoHasAsync(null, "BV-1", null, null, listen));
        Assert.Equal(new ObjectIdentifier(ObjectType.BinaryValue, 1), byName.ObjectId);

        Assert.Empty(await manage.WhoHasAsync(null, "BV-1", 1, 10, listen));
        Assert.Empty(await manage.WhoHasAsync(null, "no such object", null, null, listen));
        await Assert.ThrowsAsync<ArgumentException>(() => manage.WhoHasAsync(Av1, "AV-1", null, null, listen));
    }

    [Fact]
    public async Task Create_object_makes_objects_with_initial_values_and_refuses_what_it_cannot_make()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2,bv:1");
        var manage = new DeviceManagement(rig.Client);
        var revision = (await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4001), PropertyIdentifier.DatabaseRevision))[0];

        // By type: the device picks the next instance; initial values set the name, a once-only property and a commandable value.
        var made = await manage.CreateObjectAsync(rig.Address, ObjectType.AnalogValue, null,
        [
            new PropertyValue(PropertyIdentifier.ObjectName, null, [BacnetValue.String("Spare setpoint")]),
            new PropertyValue(PropertyIdentifier.Units, null, [BacnetValue.Enumerated((uint)EngineeringUnits.DegreesFahrenheit)]),
            new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(19.5f)], 8),
        ]);
        Assert.Equal(new ObjectIdentifier(ObjectType.AnalogValue, 3), made);
        Assert.Equal("\"Spare setpoint\"", (await rig.ReadAsync(made, PropertyIdentifier.ObjectName))[0].ToString());
        Assert.Equal(BacnetValue.Enumerated((uint)EngineeringUnits.DegreesFahrenheit), (await rig.ReadAsync(made, PropertyIdentifier.Units))[0]);
        Assert.Equal(BacnetValue.Real(19.5f), (await rig.ReadAsync(made, PropertyIdentifier.PresentValue))[0]);
        Assert.Contains(made, await ObjectListAsync(rig));
        Assert.NotEqual(revision, (await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4001), PropertyIdentifier.DatabaseRevision))[0]);

        // By identifier.
        Assert.Equal(new ObjectIdentifier(ObjectType.BinaryValue, 20), await manage.CreateObjectAsync(rig.Address, ObjectType.BinaryValue, 20, null));

        // Refusals, each a CreateObject-Error with the failing element.
        static (ErrorCode, uint) Of(BacnetServiceException e) => e.Error is ElementError el ? (el.Error.Code, el.FirstFailedElement) : throw new InvalidOperationException($"{e.Error}");
        Assert.Equal((ErrorCode.ObjectIdentifierAlreadyExists, 0u), Of(await FailsAsync(() => manage.CreateObjectAsync(rig.Address, ObjectType.AnalogValue, 1, null))));
        Assert.Equal((ErrorCode.DuplicateName, 1u), Of(await FailsAsync(() => manage.CreateObjectAsync(rig.Address, ObjectType.AnalogValue, null,
            [new PropertyValue(PropertyIdentifier.ObjectName, null, [BacnetValue.String("AV-1")])]))));
        Assert.Equal((ErrorCode.DynamicCreationNotSupported, 0u), Of(await FailsAsync(() => manage.CreateObjectAsync(rig.Address, ObjectType.Device, null, null))));
        Assert.Equal((ErrorCode.DynamicCreationNotSupported, 0u), Of(await FailsAsync(() => manage.CreateObjectAsync(rig.Address, ObjectType.File, null, null))));
        Assert.Equal((ErrorCode.UnsupportedObjectType, 0u), Of(await FailsAsync(() => manage.CreateObjectAsync(rig.Address, ObjectType.Loop, null, null))));

        // A bad initial value: the error names it, and nothing is left behind.
        var before = await ObjectListAsync(rig);
        Assert.Equal((ErrorCode.InvalidDataType, 2u), Of(await FailsAsync(() => manage.CreateObjectAsync(rig.Address, ObjectType.AnalogValue, 50,
        [
            new PropertyValue(PropertyIdentifier.Description, null, [BacnetValue.String("ok")]),
            new PropertyValue(PropertyIdentifier.Units, null, [BacnetValue.String("not units")]),
        ]))));
        Assert.Equal(before, await ObjectListAsync(rig));
    }

    [Fact]
    public async Task Delete_object_removes_created_objects_only_unless_allowed()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:2");
        var manage = new DeviceManagement(rig.Client);
        var made = await manage.CreateObjectAsync(rig.Address, ObjectType.AnalogValue, null, null);

        await manage.DeleteObjectAsync(rig.Address, made);
        Assert.DoesNotContain(made, await ObjectListAsync(rig));
        Assert.Equal(ErrorCode.UnknownObject, (await FailsAsync(() => manage.DeleteObjectAsync(rig.Address, made))).BasicError!.Code);
        Assert.Equal(ErrorCode.ObjectDeletionNotPermitted, (await FailsAsync(() => manage.DeleteObjectAsync(rig.Address, Av1))).BasicError!.Code);
        Assert.Equal(ErrorCode.ObjectDeletionNotPermitted, (await FailsAsync(() => manage.DeleteObjectAsync(rig.Address, rig.Sim.Id))).BasicError!.Code);

        await using var open = await SimulatorTests.Rig.StartAsync("av:2", new SimDeviceOptions { Instance = 4001, AnnounceOnStart = false, AllowDeleteAll = true, Seed = 1 });
        await new DeviceManagement(open.Client).DeleteObjectAsync(open.Address, Av1);
        Assert.DoesNotContain(Av1, await ObjectListAsync(open));
    }

    [Fact]
    public async Task Text_messages_arrive_confirmed_and_unconfirmed()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("av:1");
        var manage = new DeviceManagement(rig.Client);

        await manage.SendTextAsync(rig.Address, "Filter change due on AHU-2", confirmed: true, MessagePriority.Urgent, numericClass: 7, fromDevice: 99);
        await manage.SendTextAsync(BacnetAddress.GlobalBroadcast, "Hello", confirmed: false, textClass: "info");
        await WaitUntilAsync(() => rig.Sim.TextMessages.Count == 2);

        var (first, second) = (rig.Sim.TextMessages[0], rig.Sim.TextMessages[1]);
        Assert.Equal(("Filter change due on AHU-2", true, MessagePriority.Urgent, "7", 99u), (first.Message, first.Confirmed, first.Priority, first.MessageClass, first.SourceDevice));
        Assert.Equal(("Hello", false, "info", DeviceManagement.NoDevice), (second.Message, second.Confirmed, second.MessageClass, second.SourceDevice));
        await Assert.ThrowsAsync<ArgumentException>(() => manage.SendTextAsync(rig.Address, "x", true, numericClass: 1, textClass: "y"));
    }

    [Fact]
    public async Task An_unconfigured_device_sends_who_am_i_and_takes_its_instance_from_a_matching_you_are()
    {
        var options = new SimDeviceOptions
        {
            Instance = 4001, Unconfigured = true, SerialNumber = "SN-77", ModelName = "Box", VendorId = 999,
            WhoAmIInterval = TimeSpan.FromMilliseconds(200), AnnounceOnStart = true, Seed = 1,
        };
        await using var rig = await SimulatorTests.Rig.StartAsync("av:1", options);
        var manage = new DeviceManagement(rig.Client);
        Assert.True(rig.Sim.IsUnconfigured);

        var heard = Assert.Single(await manage.ListenWhoAmIAsync(TimeSpan.FromMilliseconds(700)));
        Assert.Equal((999, "Box", "SN-77"), (heard.VendorId, heard.ModelName, heard.SerialNumber));
        Assert.Empty(await rig.Client.WhoIsAsync(null, null, TimeSpan.FromMilliseconds(300)));

        // Another serial number: ignored.
        await manage.YouAreAsync(heard with { SerialNumber = "SN-78" }, 4321, null);
        await Task.Delay(300);
        Assert.True(rig.Sim.IsUnconfigured);

        await manage.YouAreAsync(heard, 4321, null);
        var iam = await rig.Client.ResolveAsync(4321, TimeSpan.FromSeconds(2));
        Assert.False(rig.Sim.IsUnconfigured);
        Assert.Single(await rig.Client.ReadPropertyAsync(iam.Address, Av1, PropertyIdentifier.PresentValue));
        Assert.Contains(new ObjectIdentifier(ObjectType.Device, 4321), await ObjectListAsync(rig));
        Assert.Equal("\"SN-77\"", (await rig.ReadAsync(new ObjectIdentifier(ObjectType.Device, 4321), PropertyIdentifier.SerialNumber))[0].ToString());

        // Configured now: a second You-Are does not move it, and Who-Am-I stops.
        await manage.YouAreAsync(heard, 4322, null);
        await Task.Delay(300);
        Assert.Equal(4321u, rig.Sim.Id.Instance);
        Assert.Empty(await manage.ListenWhoAmIAsync(TimeSpan.FromMilliseconds(500)));
        await Assert.ThrowsAsync<ArgumentException>(() => manage.YouAreAsync(heard, null, null));
    }

    [Fact]
    public async Task Read_range_reads_a_trend_log_whole_by_position_and_by_sequence_number()
    {
        await using var rig = await SimulatorTests.Rig.StartAsync("ai:1,tl:1");
        var manage = new DeviceManagement(rig.Client);
        var log = new ObjectIdentifier(ObjectType.TrendLog, 1);
        rig.Sim.Find(log)!.Trend!.Interval = TimeSpan.FromMilliseconds(50);
        await WaitUntilAsync(async () => (await manage.ReadRangeAsync(rig.Address, log, PropertyIdentifier.LogBuffer, null, null)).ItemCount >= 3);

        var all = await manage.ReadRangeAsync(rig.Address, log, PropertyIdentifier.LogBuffer, null, null);
        Assert.True(all.FirstItem);

        var two = await manage.ReadRangeAsync(rig.Address, log, PropertyIdentifier.LogBuffer, null, new ReadRangeRequest.RangeSpec(ReadRangeRequest.RangeKind.ByPosition, 2, null, 2));
        Assert.Equal(2u, two.ItemCount);
        Assert.False(two.FirstItem);

        var bySequence = await manage.ReadRangeAsync(rig.Address, log, PropertyIdentifier.LogBuffer, null, new ReadRangeRequest.RangeSpec(ReadRangeRequest.RangeKind.BySequenceNumber, 1, null, 1));
        Assert.Equal((1u, 1u), (bySequence.ItemCount, bySequence.FirstSequenceNumber ?? 0));
        var records = BacnetText.FormatProperty(log, PropertyIdentifier.LogBuffer, null, two.ItemData).ToList();
        Assert.Equal(2, records.Count);
        Assert.DoesNotContain("LogRecord {", records[0], StringComparison.Ordinal);
    }

    [Fact]
    public void Initial_values_and_object_types_parse_as_the_app_and_cli_type_them()
    {
        var av = new ObjectIdentifier(ObjectType.AnalogValue, 0);
        var values = BacnetParse.ParsePropertyValues("units=degrees-celsius; description=\"Spare pump\"\nobject-name=42\r\npv=21.5;", av);
        Assert.Equal(4, values.Count);
        Assert.Equal(BacnetValue.Enumerated((uint)EngineeringUnits.DegreesCelsius), values[0].Value[0]);
        Assert.Equal(("description", "\"Spare pump\""), (BacnetNames.Of(values[1].Property), values[1].Value[0].ToString()));
        Assert.Equal(BacnetValue.String("42"), values[2].Value[0]);
        Assert.Equal(BacnetValue.Real(21.5f), values[3].Value[0]);
        Assert.Empty(BacnetParse.ParsePropertyValues("  ; \n ", av));
        Assert.Throws<FormatException>(() => BacnetParse.ParsePropertyValues("units", av));

        Assert.Equal(ObjectType.AnalogValue, BacnetParse.ParseObjectType("av"));
        Assert.Equal(ObjectType.NotificationClass, BacnetParse.ParseObjectType("notification-class"));
        Assert.Equal(ObjectType.BinaryValue, BacnetParse.ParseObjectType("5"));
        Assert.Throws<FormatException>(() => BacnetParse.ParseObjectType("av:1"));
    }

    [Fact]
    public async Task The_cli_refuses_changes_without_yes_and_asks_for_a_target()
    {
        var (exit, _, err) = await RunAsync("delete-object", "4001", "av:1", "-i", "127.0.0.1", "--address", "127.0.0.1:1");
        Assert.Equal(3, exit);
        Assert.Contains("Add --yes", err, StringComparison.Ordinal);

        (exit, _, err) = await RunAsync("time-sync", "--yes", "-i", "127.0.0.1");
        Assert.Equal(3, exit);
        Assert.Contains("--broadcast", err, StringComparison.Ordinal);

        (exit, _, err) = await RunAsync("create-object", "4001", "av:1", "--yes", "-i", "127.0.0.1", "--address", "127.0.0.1:1");
        Assert.Equal(3, exit);
        Assert.Contains("only its type", err, StringComparison.Ordinal);
    }

    private static async Task WaitUntilAsync(Func<bool> done) => await WaitUntilAsync(() => Task.FromResult(done()));

    private static async Task WaitUntilAsync(Func<Task<bool>> done)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        while (!await done())
        {
            Assert.True(DateTime.UtcNow < until, "Timed out waiting.");
            await Task.Delay(50);
        }
    }

    private static async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
        psi.StandardErrorEncoding = System.Text.Encoding.UTF8;
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return (process.ExitCode, await stdout, await stderr);
    }
}
