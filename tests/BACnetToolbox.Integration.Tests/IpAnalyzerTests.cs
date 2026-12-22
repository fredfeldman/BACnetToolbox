using System.Buffers.Binary;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The BACnet/IP analyzer on synthetic Ethernet captures, each with one seeded fault.</summary>
public sealed class IpAnalyzerTests
{
    private static readonly DateTime T0 = new(2026, 12, 5, 12, 0, 0, DateTimeKind.Utc);
    private static readonly ObjectIdentifier Ai1 = new(ObjectType.AnalogInput, 1);

    /// <summary>A capture being built: frames with times.</summary>
    internal sealed class Capture
    {
        public List<(DateTime Time, byte[] Frame)> Frames { get; } = [];

        private ushort _ipId = 1;

        public Capture Add(double seconds, string src, string dst, byte[] bvlc, string mac = "020000000001")
        {
            Frames.AddRange(Ethernet(src, dst, bvlc, mac, _ipId++, 0).Select(f => (T0.AddSeconds(seconds), f)));
            return this;
        }

        /// <summary>The same datagram as IPv4 fragments of at most <paramref name="mtu"/> octets of payload each.</summary>
        public Capture AddFragmented(double seconds, string src, string dst, byte[] bvlc, int mtu)
        {
            Frames.AddRange(Ethernet(src, dst, bvlc, "020000000001", _ipId++, mtu).Select(f => (T0.AddSeconds(seconds), f)));
            return this;
        }

        public IpAnalysisReport Analyze(IpAnalyzerOptions? options = null)
        {
            var reader = new BipPacketReader();
            var analyzer = new BipAnalyzer(options);
            foreach (var (time, frame) in Frames)
            {
                if (reader.Read(time, BipPacketReader.LinkEthernet, frame) is { } p)
                {
                    analyzer.Add(p);
                }
                else
                {
                    analyzer.CountOther();
                }
            }

            return analyzer.Report();
        }
    }

    private static IEnumerable<byte[]> Ethernet(string src, string dst, byte[] bvlc, string mac, ushort id, int fragmentSize)
    {
        var s = IPEndPoint.Parse(src);
        var d = IPEndPoint.Parse(dst);
        var udp = new byte[8 + bvlc.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp, (ushort)s.Port);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2), (ushort)d.Port);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4), (ushort)udp.Length);
        bvlc.CopyTo(udp, 8);
        var size = fragmentSize == 0 ? udp.Length : fragmentSize;
        for (var at = 0; at < udp.Length; at += size)
        {
            var part = udp.AsSpan(at, Math.Min(size, udp.Length - at));
            var frame = new byte[14 + 20 + part.Length];
            Convert.FromHexString("FFFFFFFFFFFF").CopyTo(frame, 0);
            Convert.FromHexString(mac).CopyTo(frame, 6);
            frame[12] = 0x08;
            var ip = frame.AsSpan(14);
            ip[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(ip[2..], (ushort)(20 + part.Length));
            BinaryPrimitives.WriteUInt16BigEndian(ip[4..], id);
            var more = at + part.Length < udp.Length;
            BinaryPrimitives.WriteUInt16BigEndian(ip[6..], (ushort)((more ? 0x2000 : 0) | (at / 8)));
            ip[8] = 64;
            ip[9] = 17;
            s.Address.GetAddressBytes().CopyTo(ip[12..]);
            d.Address.GetAddressBytes().CopyTo(ip[16..]);
            part.CopyTo(ip[20..]);
            yield return frame;
        }
    }

    private static byte[] Npdu(Apdu apdu, NetworkAddress? source = null, NetworkAddress? destination = null, byte? hops = null) =>
        new Npdu { Source = source, Destination = destination, HopCount = destination is null ? null : hops ?? 255, ExpectingReply = apdu is ConfirmedRequestPdu, Payload = apdu.Encode() }.Encode();

    private static byte[] NetworkMessage(NetworkMessageType type, byte[] data) => new Npdu { IsNetworkMessage = true, MessageType = type, Payload = data }.Encode();

    internal static byte[] Unicast(byte[] npdu) => BvlcMessage.Unicast(npdu).Encode();

    internal static byte[] Broadcast(byte[] npdu) => BvlcMessage.Broadcast(npdu).Encode();

    private static byte[] Forwarded(string origin, byte[] npdu) => BvlcMessage.Forwarded(BipAddress.Parse(origin), npdu).Encode();

    internal static byte[] IAm(uint instance) => Npdu(new UnconfirmedRequestPdu(UnconfirmedService.IAm) { ServiceData = ServiceCodec.Encode(new IAm(new ObjectIdentifier(ObjectType.Device, instance), 1476, Segmentation.SegmentedBoth, 260)) });

    private static byte[] WhoIs() => Npdu(new UnconfirmedRequestPdu(UnconfirmedService.WhoIs) { ServiceData = ServiceCodec.Encode(new WhoIs()) }, destination: new NetworkAddress(0xFFFF, []));

    internal static byte[] ReadPv(byte invoke) => Npdu(ConfirmedRequestPdu.Create(invoke, ConfirmedService.ReadProperty, ServiceCodec.Encode(new ReadPropertyRequest(Ai1, PropertyIdentifier.PresentValue))));

    internal static byte[] PvAck(byte invoke, int padding = 0) => Npdu(new ComplexAckPdu(false, false, invoke, null, null, ConfirmedService.ReadProperty)
    {
        ServiceData = ServiceCodec.Encode(new ReadPropertyAck(Ai1, PropertyIdentifier.PresentValue, null, [padding == 0 ? BacnetValue.Real(21.5f) : BacnetValue.String(new string('x', padding))])),
    });

    private static IpFinding Single(IpAnalysisReport r, string kind) => Assert.Single(r.Findings, f => f.Kind == kind);

    [Fact]
    public void A_healthy_capture_pairs_transactions_and_finds_nothing()
    {
        var c = new Capture()
            .Add(0, "10.0.0.9:47808", "10.0.0.255:47808", Broadcast(WhoIs()))
            .Add(0.01, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(11)), "020000000011")
            .Add(0.02, "10.0.0.12:47808", "10.0.0.255:47808", Broadcast(IAm(12)), "020000000012");
        for (byte i = 0; i < 10; i++)
        {
            c.Add(1 + i, "10.0.0.9:47808", "10.0.0.11:47808", Unicast(ReadPv(i)))
             .Add(1 + i + 0.004, "10.0.0.11:47808", "10.0.0.9:47808", Unicast(PvAck(i)), "020000000011");
        }

        c.Add(20, "10.0.0.9:47808", "10.0.0.12:47808", Unicast(ReadPv(50)))
         .Add(20.01, "10.0.0.12:47808", "10.0.0.9:47808", Unicast(Npdu(new ErrorPdu(50, ConfirmedService.ReadProperty) { ServiceData = ServiceCodec.Encode(new BacnetError(ErrorClass.Object, ErrorCode.UnknownObject)) })), "020000000012");

        var r = c.Analyze();
        Assert.Empty(r.Findings);
        Assert.Equal(11, r.Transactions.Count);
        var d11 = r.Devices.Single(d => d.Instance == 11);
        Assert.Equal(10, d11.Replies);
        Assert.All(d11.LatencyMs, ms => Assert.Equal(4, ms, 0.01));
        Assert.Equal(1, r.Devices.Single(d => d.Instance == 12).Errors["object:unknown-object"]);
        Assert.Equal(10 + 1, r.Services["read-property"]);
    }

    [Fact]
    public void Duplicate_instances_and_moved_devices_are_told_apart()
    {
        var dup = new Capture()
            .Add(0, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011")
            .Add(1, "10.0.0.12:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000012")
            .Add(2, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011")
            .Analyze();
        Assert.Contains("10.0.0.11:47808 and 10.0.0.12:47808", Single(dup, "duplicate-instance").Text, StringComparison.Ordinal);

        var moved = new Capture()
            .Add(0, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011")
            .Add(60, "10.0.0.21:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011")
            .Analyze();
        Assert.Equal(FindingSeverity.Info, Single(moved, "device-moved").Severity);
        Assert.DoesNotContain(moved.Findings, f => f.Kind == "duplicate-instance");

        var shared = new Capture()
            .Add(0, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011")
            .Add(1, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(200)), "020000000099")
            .Analyze();
        Assert.Contains("100 and 200", Single(shared, "address-conflict").Text, StringComparison.Ordinal);
        Assert.Contains("02:00:00:00:00:11", Single(shared, "duplicate-ip").Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Two_routers_for_one_network_hop_count_zero_and_a_loop()
    {
        byte[] net5 = [0, 5];
        var r = new Capture()
            .Add(0, "10.0.0.1:47808", "10.0.0.255:47808", Broadcast(NetworkMessage(NetworkMessageType.IAmRouterToNetwork, net5)), "0200000000A1")
            .Add(1, "10.0.0.2:47808", "10.0.0.255:47808", Broadcast(NetworkMessage(NetworkMessageType.IAmRouterToNetwork, net5)), "0200000000A2")
            .Add(2, "10.0.0.9:47808", "10.0.0.255:47808", Broadcast(Npdu(new UnconfirmedRequestPdu(UnconfirmedService.WhoIs) { ServiceData = ServiceCodec.Encode(new WhoIs(7, 7)) }, destination: new NetworkAddress(0xFFFF, []), hops: 255)))
            .Add(2.05, "10.0.0.1:47808", "10.0.0.255:47808", Broadcast(Npdu(new UnconfirmedRequestPdu(UnconfirmedService.WhoIs) { ServiceData = ServiceCodec.Encode(new WhoIs(7, 7)) }, source: new NetworkAddress(5, [3]), destination: new NetworkAddress(0xFFFF, []), hops: 253)), "0200000000A1")
            .Add(3, "10.0.0.2:47808", "10.0.0.9:47808", Unicast(Npdu(ConfirmedRequestPdu.Create(1, ConfirmedService.ReadProperty, ServiceCodec.Encode(new ReadPropertyRequest(Ai1, PropertyIdentifier.PresentValue))), destination: new NetworkAddress(9, [1]), hops: 0)), "0200000000A2")
            .Analyze();
        Assert.Contains("network 5", Single(r, "router-conflict").Text, StringComparison.Ordinal);
        Assert.Contains("hop count 253", Single(r, "routing-loop").Text, StringComparison.Ordinal);
        Single(r, "hop-count");
    }

    [Fact]
    public void Duplicate_broadcasts_from_two_bbmds_but_not_from_peer_forwarding()
    {
        // Span-port view of a normal BBMD: the original broadcast, then the unicast Forwarded-NPDU to its peer. Not a duplicate.
        var normal = new Capture()
            .Add(0, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(11)), "020000000011")
            .Add(0.001, "10.0.0.1:47808", "10.0.1.1:47808", Forwarded("10.0.0.11:47808", IAm(11)), "0200000000B1")
            .Analyze();
        Assert.Empty(normal.Findings);

        // Two BBMDs on the remote subnet both put a device's broadcast on the wire.
        var twice = new Capture()
            .Add(0, "10.0.1.1:47808", "10.0.1.255:47808", Forwarded("10.0.0.11:47808", IAm(11)), "0200000000B1")
            .Add(0.002, "10.0.1.2:47808", "10.0.1.255:47808", Forwarded("10.0.0.11:47808", IAm(11)), "0200000000B2")
            .Analyze();
        Assert.Contains("10.0.0.11:47808", Single(twice, "duplicate-broadcast").Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Storms_timeouts_retries_naks_and_network_numbers()
    {
        var c = new Capture();
        for (var i = 0; i < 30; i++)
        {
            c.Add(i * 0.03, "10.0.0.66:47808", "10.0.0.255:47808", Broadcast(WhoIs()));
        }

        c.Add(5, "10.0.0.9:47808", "10.0.0.13:47808", Unicast(ReadPv(7)))
         .Add(8, "10.0.0.9:47808", "10.0.0.13:47808", Unicast(ReadPv(7)))
         .Add(9, "10.0.0.7:47808", "10.0.0.1:47808", BvlcMessage.RegisterForeignDevice(60).Encode())
         .Add(9.001, "10.0.0.1:47808", "10.0.0.7:47808", BvlcMessage.Result(BvlcResultCode.RegisterForeignDeviceNak).Encode())
         .Add(10, "10.0.0.1:47808", "10.0.0.255:47808", Broadcast(NetworkMessage(NetworkMessageType.NetworkNumberIs, [0, 1, 1])))
         .Add(11, "10.0.0.2:47808", "10.0.0.255:47808", Broadcast(NetworkMessage(NetworkMessageType.NetworkNumberIs, [0, 2, 1])))
         .Add(30, "10.0.0.9:47808", "10.0.0.255:47808", Broadcast(WhoIs()));

        var r = c.Analyze();
        Assert.Contains("10.0.0.66:47808", Single(r, "broadcast-storm").Text, StringComparison.Ordinal);
        Single(r, "who-is-rate");
        Single(r, "bvlc-nak");
        Single(r, "network-number");
        Single(r, "timeouts");
        var t = Assert.Single(r.Transactions);
        Assert.Equal("timeout", t.Outcome);
        Assert.Equal(1, t.Retries);
    }

    [Fact]
    public void Fragmented_datagrams_are_reassembled()
    {
        var r = new Capture()
            .Add(0, "10.0.0.9:47808", "10.0.0.11:47808", Unicast(ReadPv(3)))
            .AddFragmented(0.01, "10.0.0.11:47808", "10.0.0.9:47808", Unicast(PvAck(3, 1400)), 600)
            .Analyze();
        Assert.Equal("ok", Assert.Single(r.Transactions).Outcome);
        Assert.Equal(0, r.Malformed);
    }

    [Fact]
    public void A_pcapng_file_round_trips_through_the_reader()
    {
        var path = Path.GetTempFileName();
        try
        {
            var c = new Capture()
                .Add(0, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011")
                .Add(1, "10.0.0.12:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000012")
                .Add(2, "10.0.0.11:47808", "10.0.0.255:47808", Broadcast(IAm(100)), "020000000011");
            using (var w = PcapNgWriter.Create(path, LinkTypes.Ethernet, "test"))
            {
                foreach (var (time, frame) in c.Frames)
                {
                    w.WritePacket(time, frame);
                }
            }

            var reader = new BipPacketReader();
            var analyzer = new BipAnalyzer();
            foreach (var f in CaptureReader.Read(path))
            {
                analyzer.Add(reader.Read(f.TimestampUtc, f.LinkType, f.Data)!);
            }

            Single(analyzer.Report(), "duplicate-instance");
        }
        finally
        {
            File.Delete(path);
        }
    }
}
