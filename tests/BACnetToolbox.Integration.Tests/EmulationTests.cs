using System.Diagnostics;
using System.Net;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Device cloning, emulation from a profile, the side-by-side diff and replay, on 127.0.0.1.</summary>
public sealed class EmulationTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Ao1 = new(ObjectType.AnalogOutput, 1);

    /// <summary>Any device on a loopback port, and a client that broadcasts to it.</summary>
    internal sealed class Host : IAsyncDisposable
    {
        public required SimulatedDevice Device { get; init; }

        public required BacnetClient Client { get; init; }

        public required BipPort Port { get; init; }

        public BacnetAddress Address => BacnetAddress.Ip(Port.LocalAddress);

        public static async Task<Host> StartAsync(Func<NetworkLayer, SimulatedDevice> create)
        {
            var devUdp = LoopbackDevice.FreePort();
            var clientUdp = LoopbackDevice.FreePort();
            var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = devUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
            var device = create(new NetworkLayer(bip));
            await device.StartAsync();
            var cbip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, devUdp) });
            var client = new BacnetClient(new NetworkLayer(cbip), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(800), Retries = 1 });
            return new Host { Device = device, Client = client, Port = bip };
        }

        public static Task<Host> SimulatorAsync(string objects = "ai:2,ao:2,av:2,bi:1,bo:1,bv:1,msi:1,mso:1,msv:1,tl:1", uint instance = 4101)
        {
            var profile = SimProfile.FromCounts(objects, new SimDeviceOptions { Instance = instance, AnnounceOnStart = false, Seed = 1, VendorName = "Test vendor", ModelName = "Original" });
            return StartAsync(n => new SimulatedDevice(n, profile.Device, profile.Build().Objects));
        }

        public static Task<Host> EmulateAsync(DeviceProfile profile, ReplayMode replay = ReplayMode.Off) =>
            StartAsync(n => profile.CreateDevice(n, replay, seed: 1));

        public async Task<DeviceProfile> CloneAsync(CloneOptions? options = null)
        {
            var found = await Client.ResolveAsync(Device.Id.Instance, TimeSpan.FromSeconds(2));
            return await new DeviceCloner(Client).CloneAsync(found, options ?? new CloneOptions { LatencySamples = 5 });
        }

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await Device.DisposeAsync();
        }
    }

    [Fact]
    public void Values_round_trip_typed_or_raw()
    {
        BacnetValue[] values =
        [
            BacnetValue.Null, BacnetValue.Of(true), BacnetValue.Unsigned(123456789012), BacnetValue.Signed(-5), BacnetValue.Real(21.5f), BacnetValue.Real(float.NaN),
            BacnetValue.Real(0.1f), BacnetValue.Double(Math.PI), BacnetValue.String("Raum 1.04 – Süd"), new BacnetValue.OctetStringValue([1, 2, 255]),
            new BacnetValue.BitStringValue(BacnetBitString.Parse("0100")), BacnetValue.Enumerated(62),
            new BacnetValue.DateValue(new BacnetDate(126, 12, 5, 6)), new BacnetValue.DateValue(new BacnetDate(255, 255, 32, 1)),
            new BacnetValue.TimeValue(new BacnetTime(14, 30, 255, 255)), BacnetValue.ObjectId(ObjectType.AnalogInput, 7), BacnetValue.ObjectId((ObjectType)600, 3),
            new BacnetValue.CharacterStringValue(BacnetCharacterString.Create(CharacterSet.Iso88591, "Grüße")),
        ];
        foreach (var v in values)
        {
            var e = new ProfileProperty { Property = "present-value" };
            ProfileValue.Store(e, [v]);
            Assert.NotNull(e.Value);
            var back = System.Text.Json.JsonSerializer.Deserialize<ProfileProperty>(System.Text.Json.JsonSerializer.Serialize(e, DeviceProfile.Json), DeviceProfile.Json)!;
            Assert.True(ProfileValue.SameOctets([v], ProfileValue.Load(back)), $"{v} came back as {ProfileValue.Load(back)[0]}");
        }

        // Constructed and context-tagged data have no typed form: raw hex, exactly.
        IReadOnlyList<BacnetValue> odd = [new BacnetValue.ConstructedValue(0, [BacnetValue.Real(1), new BacnetValue.ContextValue(1, [9, 9])]), BacnetValue.Unsigned(4)];
        var raw = new ProfileProperty { Property = "512" };
        ProfileValue.Store(raw, odd);
        Assert.NotNull(raw.Raw);
        Assert.True(ProfileValue.SameOctets(odd, ProfileValue.Load(raw)));
        Assert.Equal((PropertyIdentifier)512, raw.Id);
    }

    [Fact]
    public async Task Clone_records_objects_properties_and_behaviour()
    {
        await using var original = await Host.SimulatorAsync();
        var profile = await original.CloneAsync();

        Assert.Equal(4101u, profile.Device.Instance);
        Assert.Equal(1476, profile.Device.MaxApdu);
        Assert.Equal(Segmentation.SegmentedBoth, profile.Device.Segmentation);
        Assert.Equal(14, profile.Objects.Count);
        Assert.Equal("device:4101", profile.Objects[0].Id);
        Assert.Equal(original.Device.Objects.Select(o => o.Id), profile.Objects.Select(o => o.ObjectId));
        Assert.Equal(original.Device.Device.Properties, profile.Objects[0].Properties.Select(p => p.Id));
        Assert.Equal("Original", ProfileValue.Load(profile.DeviceObject!.Find(PropertyIdentifier.ModelName)!) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null);

        var b = profile.Behaviour!;
        Assert.Equal("object:unknown-object", b.UnknownObject);
        Assert.Equal("property:unknown-property", b.UnknownProperty);
        Assert.Equal("property:property-is-not-an-array", b.NotAnArray);
        Assert.Equal("reject:unrecognized-service", b.UnsupportedService);
        Assert.Contains("read-property-multiple", b.Services!);
        Assert.Contains("get-alarm-summary", b.Services!);
        Assert.Contains("get-enrollment-summary", b.Services!);
        Assert.DoesNotContain("audit-log-query", b.Services!);
        Assert.Null(b.ReadAll);
        Assert.NotEmpty(b.LatencyMs!);

        // Commandable Present_Value needs no flag; Out_Of_Service is marked writable.
        var ao = profile.Objects.Single(o => o.ObjectId == Ao1);
        Assert.NotNull(ao.Find(PropertyIdentifier.PriorityArray));
        Assert.True(ao.Find(PropertyIdentifier.OutOfService)!.Writable);

        // Saved and loaded, nothing changes.
        Assert.Equal(profile.ToJson(), DeviceProfile.Parse(profile.ToJson()).ToJson());
    }

    [Fact]
    public async Task Emulation_of_a_clone_is_the_same_device()
    {
        DeviceProfile original;
        await using (var real = await Host.SimulatorAsync())
        {
            original = await real.CloneAsync();
        }

        await using var emulated = await Host.EmulateAsync(original);
        var again = await emulated.CloneAsync();
        var diffs = ProfileDiff.Compare(original, again, new DiffOptions { IgnorePresentValue = true });
        Assert.True(diffs.Count == 0, string.Join(Environment.NewLine, diffs));

        // Without ignoring values, only moving inputs differ.
        var withValues = ProfileDiff.Compare(original, again, new DiffOptions { CompareLatency = false });
        Assert.All(withValues, d => Assert.True(d.Kind == DiffKind.Value && d.Where.Contains("input", StringComparison.Ordinal), d.ToString()));
    }

    [Fact]
    public async Task Diff_finds_what_differs()
    {
        DeviceProfile a;
        await using (var real = await Host.SimulatorAsync())
        {
            a = await real.CloneAsync();
        }

        var b = a.Copy();
        b.Device.MaxApdu = 480;
        b.Behaviour!.UnknownProperty = "object:unknown-property";
        b.Objects.RemoveAt(b.Objects.Count - 1);
        var av = b.Objects.Single(o => o.ObjectId == Av1);
        av.Find(PropertyIdentifier.Description)!.Error = "property:read-access-denied";
        ProfileValue.Store(av.Find(PropertyIdentifier.ObjectName)!, [BacnetValue.String("renamed")]);
        (av.Properties[3], av.Properties[4]) = (av.Properties[4], av.Properties[3]);
        b.Behaviour.LatencyMs = [.. a.Behaviour!.LatencyMs!.Select(ms => ms + 200)];

        var kinds = ProfileDiff.Compare(a, b).Select(d => d.Kind).ToHashSet();
        Assert.Superset(new HashSet<DiffKind> { DiffKind.Device, DiffKind.Behaviour, DiffKind.MissingObject, DiffKind.Error, DiffKind.Value, DiffKind.PropertyOrder, DiffKind.Latency }, kinds);
    }

    [Fact]
    public async Task Emulation_gives_the_recorded_errors()
    {
        DeviceProfile profile;
        await using (var real = await Host.SimulatorAsync("av:2,ao:1"))
        {
            profile = await real.CloneAsync();
        }

        profile.Objects.Single(o => o.ObjectId == Av1).Find(PropertyIdentifier.Description)!.Error = "property:read-access-denied";
        profile.Behaviour!.UnknownProperty = "property:unknown-property";
        profile.Behaviour.UnknownObject = "device:unknown-object";
        profile.Behaviour.Services = ["read-property", "read-property-multiple"];
        profile.Behaviour.UnsupportedService = "error:services:service-request-denied";
        profile.Behaviour.LatencyMs = null;
        await using var emu = await Host.EmulateAsync(profile);

        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.Description));
        Assert.Equal(new BacnetError(ErrorClass.Property, ErrorCode.ReadAccessDenied), ex.BasicError);

        // In ReadPropertyMultiple ALL it is listed with the same error.
        var all = await emu.Client.ReadPropertyMultipleAsync(emu.Address, [new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.All)])]);
        Assert.Equal(ErrorCode.ReadAccessDenied, all.Results[0].Results.Single(r => r.Property == PropertyIdentifier.Description).Error?.Code);

        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.ReadPropertyAsync(emu.Address, new ObjectIdentifier(ObjectType.AnalogValue, 99), PropertyIdentifier.ObjectName));
        Assert.Equal(new BacnetError(ErrorClass.Device, ErrorCode.UnknownObject), ex.BasicError);

        // Writes are not among the services: the recorded unsupported-service reply.
        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.WritePropertyAsync(emu.Address, Ao1, PropertyIdentifier.PresentValue, [BacnetValue.Real(5)], 8));
        Assert.Equal(new BacnetError(ErrorClass.Services, ErrorCode.ServiceRequestDenied), ex.BasicError);
    }

    [Fact]
    public async Task Emulation_commands_writes_and_ranges()
    {
        DeviceProfile profile;
        await using (var real = await Host.SimulatorAsync("av:1,ao:1"))
        {
            profile = await real.CloneAsync();
        }

        var ao = profile.Objects.Single(o => o.ObjectId == Ao1);
        ao.Properties.Add(new ProfileProperty { Property = "max-pres-value", Value = ProfileValue.ToTyped(BacnetValue.Real(100)) });
        var name = ao.Find(PropertyIdentifier.ObjectName)!;
        name.Writable = false;
        name.WriteError = "property:write-access-denied";
        var description = ao.Find(PropertyIdentifier.Description)!;
        description.Writable = true;
        profile.Behaviour!.LatencyMs = null;
        await using var emu = await Host.EmulateAsync(profile);

        await emu.Client.WritePropertyAsync(emu.Address, Ao1, PropertyIdentifier.PresentValue, [BacnetValue.Real(42)], 8);
        Assert.Equal([BacnetValue.Real(42)], await emu.Client.ReadPropertyAsync(emu.Address, Ao1, PropertyIdentifier.PresentValue));
        Assert.Equal(BacnetValue.Real(42), (await emu.Client.ReadPropertyAsync(emu.Address, Ao1, PropertyIdentifier.PriorityArray))[7]);

        var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.WritePropertyAsync(emu.Address, Ao1, PropertyIdentifier.PresentValue, [BacnetValue.Real(150)], 8));
        Assert.Equal(ErrorCode.ValueOutOfRange, ex.BasicError?.Code);

        ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.WritePropertyAsync(emu.Address, Ao1, PropertyIdentifier.ObjectName, [BacnetValue.String("x")]));
        Assert.Equal(ErrorCode.WriteAccessDenied, ex.BasicError?.Code);

        await emu.Client.WritePropertyAsync(emu.Address, Ao1, PropertyIdentifier.Description, [BacnetValue.String("changed")]);
        Assert.Equal([BacnetValue.String("changed")], await emu.Client.ReadPropertyAsync(emu.Address, Ao1, PropertyIdentifier.Description));

        // The order of the recorded properties stays, the new one last.
        var props = await emu.Client.ReadArrayAsync(emu.Address, Ao1, PropertyIdentifier.PropertyList);
        Assert.Equal(ao.Properties.Select(p => p.Id).Where(p => p is not (PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectName or PropertyIdentifier.ObjectType or PropertyIdentifier.PropertyList or PropertyIdentifier.MaxPresValue)),
            props.OfType<BacnetValue.EnumeratedValue>().Select(v => (PropertyIdentifier)v.Value));
    }

    [Fact]
    public async Task Emulation_replies_with_the_recorded_delay()
    {
        DeviceProfile profile;
        await using (var real = await Host.SimulatorAsync("av:1"))
        {
            profile = await real.CloneAsync();
        }

        profile.Behaviour!.LatencyMs = [120, 130];
        await using var emu = await Host.EmulateAsync(profile);
        await emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.PresentValue);
        var sw = Stopwatch.StartNew();
        await emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.PresentValue);
        Assert.InRange(sw.ElapsedMilliseconds, 110, 600);

        var measured = await emu.CloneAsync(new CloneOptions { LatencySamples = 10, ProbeErrors = false });
        Assert.InRange(LatencySummary.Of(measured.Behaviour!.LatencyMs)!.Median, 110, 300);
    }

    [Fact]
    public async Task Renumbered_copy_is_another_device()
    {
        DeviceProfile profile;
        await using (var real = await Host.SimulatorAsync("av:1"))
        {
            profile = await real.CloneAsync();
        }

        var copy = profile.Renumber(777, "Copy 777");
        Assert.Equal(777u, copy.Device.Instance);
        Assert.Equal("Copy 777", copy.Name);
        Assert.Equal(4101u, profile.Device.Instance);
        await using var emu = await Host.EmulateAsync(copy);
        var dev = new ObjectIdentifier(ObjectType.Device, 777);
        Assert.Contains(new BacnetValue.ObjectIdValue(dev), await emu.Client.ReadPropertyAsync(emu.Address, dev, PropertyIdentifier.ObjectList));
        Assert.Equal([BacnetValue.String("Copy 777")], await emu.Client.ReadPropertyAsync(emu.Address, dev, PropertyIdentifier.ObjectName));
        var diffs = ProfileDiff.Compare(profile, await emu.CloneAsync(), new DiffOptions { IgnoreInstance = true, CompareLatency = false });
        Assert.All(diffs, d => Assert.Contains("object-name", d.Where, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Replay_answers_recorded_requests_first()
    {
        DeviceProfile profile;
        await using (var real = await Host.SimulatorAsync("av:1"))
        {
            profile = await real.CloneAsync();
        }

        profile.Behaviour!.LatencyMs = null;
        var request = ServiceCodec.Encode(new ReadPropertyRequest(Av1, PropertyIdentifier.PresentValue, null));
        var ack = ServiceCodec.Encode(new ReadPropertyAck(Av1, PropertyIdentifier.PresentValue, null, [BacnetValue.Real(99)]));
        profile.Replay =
        [
            new ReplayEntry { Service = "read-property", Request = Convert.ToHexString(request), Reply = ReplayTable.FormatReply(new ServerReply.Complex(ack)) },
            new ReplayEntry { Service = "read-property", Request = Convert.ToHexString(request), Reply = "error:" + Convert.ToHexString(ServiceCodec.Encode(new BacnetError(ErrorClass.Device, ErrorCode.Busy))) },
        ];

        await using (var emu = await Host.EmulateAsync(profile, ReplayMode.First))
        {
            Assert.Equal([BacnetValue.Real(99)], await emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.PresentValue));
            var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.PresentValue));
            Assert.Equal(ErrorCode.Busy, ex.BasicError?.Code);
            Assert.Equal([BacnetValue.Real(99)], await emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.PresentValue));

            // Not recorded: answered from the objects.
            Assert.NotEmpty(await emu.Client.ReadPropertyAsync(emu.Address, Av1, PropertyIdentifier.ObjectName));
        }

        await using (var only = await Host.EmulateAsync(profile, ReplayMode.Only))
        {
            var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => only.Client.ReadPropertyAsync(only.Address, Av1, PropertyIdentifier.ObjectName));
            Assert.Equal(RejectReason.UnrecognizedService, ex.RejectReason);
        }
    }
}
