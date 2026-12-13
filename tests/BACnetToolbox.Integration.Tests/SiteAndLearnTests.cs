using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Learning profiles from a capture, replaying them, and a 200-device emulated site behind a router.</summary>
public sealed class SiteAndLearnTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Ao1 = new(ObjectType.AnalogOutput, 1);

    /// <summary>Records every NPDU through a B/IP port as a raw IPv4/UDP/BVLC frame (link type 101), like a capture.</summary>
    private sealed class TapPort : IDatalinkPort
    {
        private readonly BipPort _inner;
        private readonly List<(DateTime Time, byte[] Frame)> _frames = [];

        public TapPort(BipPort inner)
        {
            _inner = inner;
            _inner.FrameReceived += f =>
            {
                Record(f.SourceMac, _inner.LocalMac, f.Npdu, f.WasBroadcast);
                FrameReceived?.Invoke(f);
            };
        }

        public string Name => _inner.Name;

        public byte[] LocalMac => _inner.LocalMac;

        public int MaxNpduLength => _inner.MaxNpduLength;

        public event Action<DatalinkFrame>? FrameReceived;

        public List<(DateTime Time, byte[] Frame)> Frames
        {
            get
            {
                lock (_frames)
                {
                    return [.. _frames];
                }
            }
        }

        public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
        {
            Record(_inner.LocalMac, destinationMac, npdu, destinationMac is null);
            return _inner.SendAsync(destinationMac, npdu, cancellationToken);
        }

        private void Record(byte[] src, byte[]? dst, ReadOnlyMemory<byte> npdu, bool broadcast)
        {
            var s = BipAddress.FromMac(src).ToEndPoint();
            var d = dst is null ? new IPEndPoint(IPAddress.Broadcast, 47808) : BipAddress.FromMac(dst).ToEndPoint();
            var bvlcLength = 4 + npdu.Length;
            var frame = new byte[20 + 8 + bvlcLength];
            frame[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(2), (ushort)frame.Length);
            frame[8] = 64;
            frame[9] = 17;
            s.Address.GetAddressBytes().CopyTo(frame, 12);
            d.Address.GetAddressBytes().CopyTo(frame, 16);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(20), (ushort)s.Port);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(22), (ushort)d.Port);
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24), (ushort)(8 + bvlcLength));
            frame[28] = 0x81;
            frame[29] = broadcast ? (byte)0x0B : (byte)0x0A;
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(30), (ushort)bvlcLength);
            npdu.Span.CopyTo(frame.AsSpan(32));
            lock (_frames)
            {
                _frames.Add((DateTime.UtcNow, frame));
            }
        }

        public ValueTask DisposeAsync() => _inner.DisposeAsync();
    }

    private static async Task<(TapPort Tap, SimulatedDevice Sim, BacnetClient Client, BacnetAddress Address)> TappedSimulatorAsync()
    {
        var simUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
        var tap = new TapPort(bip);
        var spec = SimProfile.FromCounts("av:2,ao:1,bi:1", new SimDeviceOptions { Instance = 4201, AnnounceOnStart = false, Seed = 1 });
        var sim = new SimulatedDevice(new NetworkLayer(tap), spec.Device, spec.Build().Objects);
        sim.Faults.Add(FaultRule.Parse("service=read-property object=binary-input:1 property=description error=property:read-access-denied"));
        await sim.StartAsync();
        var cbip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, simUdp) });
        var client = new BacnetClient(new NetworkLayer(cbip), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(800), Retries = 1 });
        return (tap, sim, client, BacnetAddress.Ip(bip.LocalAddress));
    }

    [Fact]
    public async Task Profiles_are_learned_from_a_capture_and_replayed()
    {
        var (tap, sim, client, address) = await TappedSimulatorAsync();
        IReadOnlyList<BacnetValue> objectList;
        ReadPropertyMultipleAck all;
        try
        {
            await client.ResolveAsync(4201, TimeSpan.FromSeconds(2));
            var dev = new ObjectIdentifier(ObjectType.Device, 4201);
            objectList = await client.ReadPropertyAsync(address, dev, PropertyIdentifier.ObjectList);
            all = await client.ReadPropertyMultipleAsync(address, [new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.All)])]);
            await client.ReadPropertyAsync(address, Ao1, PropertyIdentifier.PresentValue);
            await client.WritePropertyAsync(address, Av1, PropertyIdentifier.Description, [BacnetValue.String("learned")]);
            await Assert.ThrowsAsync<BacnetServiceException>(() => client.ReadPropertyAsync(address, Ao1, (PropertyIdentifier)9999));
            await Assert.ThrowsAsync<BacnetServiceException>(() => client.ReadPropertyAsync(address, new ObjectIdentifier(ObjectType.BinaryInput, 1), PropertyIdentifier.Description));
            await Assert.ThrowsAsync<BacnetServiceException>(() => client.SendConfirmedAsync(address, ConfirmedService.AuditLogQuery, new byte[] { 0x0C, 0x0F, 0x40, 0x00, 0x01, 0x1E, 0x0E, 0x0C, 0x02, 0x3F, 0xFF, 0xFF, 0x0F, 0x1F, 0x39, 0x01 }));
        }
        finally
        {
            await client.DisposeAsync();
            await sim.DisposeAsync();
        }

        // Through a PCAPNG file, as Wireshark would save it.
        var path = Path.Combine(Path.GetTempPath(), $"learn-{Guid.NewGuid():N}.pcapng");
        try
        {
            using (var writer = PcapNgWriter.Create(path, CaptureLearner.LinkRaw, "lo"))
            {
                foreach (var (time, frame) in tap.Frames)
                {
                    writer.WritePacket(time, frame);
                }
            }

            var learner = new CaptureLearner();
            foreach (var packet in CaptureReader.Read(path))
            {
                learner.Add(packet.TimestampUtc, packet.LinkType, packet.Data);
            }

            var summary = learner.Summary();
            Assert.Equal(0, summary.Unanswered);
            var profile = Assert.Single(learner.Profiles("test"));
            Assert.Equal(4201u, profile.Device.Instance);
            Assert.Equal(1476, profile.Device.MaxApdu);
            Assert.Equal(objectList.Count, profile.Objects.Count);

            var av = profile.Objects.Single(o => o.ObjectId == Av1);
            Assert.Null(av.Partial);
            Assert.Equal(all.Results[0].Results.Select(r => r.Property), av.Properties.Select(p => p.Id));
            Assert.True(av.Find(PropertyIdentifier.Description)!.Writable);
            Assert.True(profile.Objects.Single(o => o.ObjectId == Ao1).Partial);
            Assert.Equal("property:read-access-denied", profile.Objects.Single(o => o.ObjectId.Type == ObjectType.BinaryInput).Find(PropertyIdentifier.Description)!.Error);
            Assert.Equal("property:unknown-property", profile.Behaviour!.UnknownProperty);
            Assert.Equal("reject:unrecognized-service", profile.Behaviour.UnsupportedService);
            Assert.NotEmpty(profile.Behaviour.LatencyMs!);
            Assert.True(profile.Replay!.Count >= 6);

            // The learned device answers like the original: ALL of AV:1 octet for octet, the error, the reject.
            profile.Behaviour.LatencyMs = null;
            await using var emu = await EmulationTests.Host.EmulateAsync(profile);
            var again = await emu.Client.ReadPropertyMultipleAsync(emu.Address, [new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.All)])]);
            Assert.Equal(ServiceCodec.Encode(all), ServiceCodec.Encode(again));
            var ex = await Assert.ThrowsAsync<BacnetServiceException>(() => emu.Client.ReadPropertyAsync(emu.Address, new ObjectIdentifier(ObjectType.BinaryInput, 1), PropertyIdentifier.Description));
            Assert.Equal(ErrorCode.ReadAccessDenied, ex.BasicError?.Code);
            Assert.Equal(objectList.Count, (await emu.Client.ReadPropertyAsync(emu.Address, emu.Device.Id, PropertyIdentifier.ObjectList)).Count);

            // Replay only: recorded requests get their recorded replies, octet for octet.
            await using var replay = await EmulationTests.Host.EmulateAsync(profile, ReplayMode.Only);
            Assert.Equal(ServiceCodec.Encode(all), ServiceCodec.Encode(await replay.Client.ReadPropertyMultipleAsync(replay.Address, [new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.All)])])));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Learner_reads_mstp_frames_and_postponed_replies()
    {
        // MS/TP: request from 1 to 2, Reply-Postponed from 2, then the reply from 2 on its own token.
        var learner = new CaptureLearner();
        var request = ServiceCodec.Encode(new ReadPropertyRequest(new ObjectIdentifier(ObjectType.Device, 77), PropertyIdentifier.ObjectName, null));
        var ack = ServiceCodec.Encode(new ReadPropertyAck(new ObjectIdentifier(ObjectType.Device, 77), PropertyIdentifier.ObjectName, null, [BacnetValue.String("Trunk device")]));
        byte[] Frame(byte type, byte dst, byte src, byte[] data) => [0x55, 0xFF, type, dst, src, (byte)(data.Length >> 8), (byte)data.Length, 0, .. data, .. (data.Length > 0 ? new byte[] { 0, 0 } : [])];
        var t = DateTime.UtcNow;
        learner.Add(t, CaptureLearner.LinkMstp, Frame(5, 2, 1, [0x01, 0x04, 0x00, 0x05, 0x09, 0x0C, .. request]));
        learner.Add(t.AddMilliseconds(5), CaptureLearner.LinkMstp, Frame(7, 1, 2, []));
        learner.Add(t.AddMilliseconds(40), CaptureLearner.LinkMstp, Frame(6, 1, 2, [0x01, 0x00, 0x30, 0x09, 0x0C, .. ack]));
        var profile = Assert.Single(learner.Profiles());
        Assert.Equal(77u, profile.Device.Instance);
        Assert.True(profile.Behaviour!.PostponeReplies);
        Assert.Equal([40.0], profile.Behaviour.LatencyMs!);
        Assert.Equal("Trunk device", profile.Name);
    }

    private static async Task<string> WriteTemplateAsync(string folder)
    {
        await using var real = await EmulationTests.Host.SimulatorAsync("ai:4,ao:2,av:2,bi:1,bv:1,msv:1", 9000);
        var template = await real.CloneAsync(new CloneOptions { LatencySamples = 0 });
        template.Behaviour!.LatencyMs = null;
        var path = Path.Combine(folder, "vav.bacdev.json");
        template.Save(path);
        return path;
    }

    private static async Task<(SiteRunner Site, BacnetClient Client)> StartSiteAsync(SiteProject site, string folder)
    {
        var clientUdp = LoopbackDevice.FreePort();
        var routerUdp = LoopbackDevice.FreePort();
        foreach (var r in site.Routers)
        {
            r.Port = routerUdp;
        }

        var runner = await SiteRunner.StartAsync(site, folder, async (udp, ct) =>
            await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = udp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) }, ct));
        var cbip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, routerUdp) });
        return (runner, new BacnetClient(new NetworkLayer(cbip), new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(2), Retries = 1 }));
    }

    [Fact]
    public async Task Two_hundred_device_site_runs_headless()
    {
        var folder = Directory.CreateTempSubdirectory("site").FullName;
        try
        {
            await WriteTemplateAsync(folder);
            var site = new SiteProject
            {
                Name = "Test site",
                Announce = false,
                Routers =
                [
                    new SiteRouter
                    {
                        Name = "Main router",
                        Networks = [.. Enumerable.Range(0, 4).Select(i => new SiteNetwork
                        {
                            Network = (ushort)(100 + i),
                            Copies = [new SiteCopies { Profile = "vav.bacdev.json", Count = 50, FirstInstance = (uint)(10000 + (i * 100)), Name = "VAV {instance}" }],
                        })],
                    },
                ],
            };
            site.Save(Path.Combine(folder, "site.json"));
            Assert.Equal(200, SiteProject.Load(Path.Combine(folder, "site.json")).DeviceCount);

            var sw = Stopwatch.StartNew();
            var (runner, client) = await StartSiteAsync(SiteProject.Load(Path.Combine(folder, "site.json")), folder);
            await using var _ = runner;
            await using var __ = client;
            Assert.Equal(200, runner.Devices.Count);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(20), $"start took {sw.Elapsed}");

            var found = await client.WhoIsAsync(null, null, TimeSpan.FromSeconds(4));
            Assert.Equal(200, found.Count);
            Assert.Equal(new ushort[] { 100, 101, 102, 103 }, found.Select(d => d.Address.Remote!.Network).Distinct().Order());

            // Read through the router: names, and a whole object.
            foreach (var instance in new uint[] { 10000, 10149, 10349 })
            {
                var d = found.Single(x => x.IAm.Device.Instance == instance);
                Assert.Equal([BacnetValue.String($"VAV {instance}")], await client.ReadPropertyAsync(d.Address, d.IAm.Device, PropertyIdentifier.ObjectName));
            }

            var last = found.Single(x => x.IAm.Device.Instance == 10349);
            var ack = await client.ReadPropertyMultipleAsync(last.Address, [new ReadAccessSpecification(Av1, [new PropertyReference(PropertyIdentifier.All)])]);
            Assert.NotEmpty(ack.Results[0].Results);
            await client.WritePropertyAsync(last.Address, Ao1, PropertyIdentifier.PresentValue, [BacnetValue.Real(55)], 8);
            Assert.Equal([BacnetValue.Real(55)], await client.ReadPropertyAsync(last.Address, Ao1, PropertyIdentifier.PresentValue));
            Assert.True(runner.Routers[0].Forwarded > 400);
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }

    [Fact]
    public async Task Site_with_an_mstp_trunk()
    {
        var folder = Directory.CreateTempSubdirectory("site").FullName;
        try
        {
            await WriteTemplateAsync(folder);
            var site = new SiteProject
            {
                Announce = false,
                Routers = [new SiteRouter { Networks = [new SiteNetwork { Network = 5, Kind = "mstp", Copies = [new SiteCopies { Profile = "vav.bacdev.json", Count = 3, FirstInstance = 500 }] }] }],
            };
            var (runner, client) = await StartSiteAsync(site, folder);
            await using var _ = runner;
            await using var __ = client;
            var found = await client.WhoIsAsync(null, null, TimeSpan.FromSeconds(4));
            Assert.Equal([500u, 501u, 502u], found.Select(d => d.IAm.Device.Instance).Order());
            Assert.All(found, d => Assert.Equal(5, d.Address.Remote!.Network));
            var d502 = found.Single(d => d.IAm.Device.Instance == 502);
            Assert.Equal([3], d502.Address.Remote!.Mac);
            Assert.Equal(12, (await client.ReadPropertyAsync(d502.Address, d502.IAm.Device, PropertyIdentifier.ObjectList)).Count);
        }
        finally
        {
            Directory.Delete(folder, true);
        }
    }
}
