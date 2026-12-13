using System.Net;
using System.Net.WebSockets;
using System.Text;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The Pi sniffer remote source: JSON layouts, the pcap export, and a live WebSocket feed from a fake sniffer.</summary>
public sealed class PiSnifferTests
{
    private static readonly byte[] WhoIsBvll = BvlcMessage.Broadcast(new Npdu
    {
        Destination = new NetworkAddress(0xFFFF, []),
        Payload = new UnconfirmedRequestPdu(UnconfirmedService.WhoIs) { ServiceData = ServiceCodec.Encode(new WhoIs()) }.Encode(),
    }.Encode()).Encode();

    private static BipPacket? Decode(CapturedPacket p) => new BipPacketReader().Read(p.TimestampUtc, p.LinkType, p.Data);

    [Fact]
    public void Udp_payload_hex_with_addresses_becomes_an_ipv4_packet()
    {
        using var s = new PiSnifferSource(new Uri("http://pi:8000"));
        var json = $$"""{"timestamp": 1764936000.25, "src_ip": "10.0.0.5", "src_port": 47808, "dst_ip": "10.0.0.255", "dst_port": 47808, "raw_hex": "{{Convert.ToHexString(WhoIsBvll)}}"}""";
        var p = Assert.Single(s.Parse(json));
        Assert.Equal(PiSnifferSource.LinkIpv4, p.LinkType);
        var b = Decode(p)!;
        Assert.Equal(IPEndPoint.Parse("10.0.0.5:47808"), b.Source);
        Assert.True(b.IsLocalBroadcast);
        Assert.Equal(UnconfirmedService.WhoIs, Assert.IsType<UnconfirmedRequestPdu>(b.Apdu).Service);
        Assert.Equal(250, p.TimestampUtc.Millisecond);
    }

    [Fact]
    public void Arrays_wrappers_base64_and_fieldless_packets()
    {
        var logs = new List<string>();
        using var s = new PiSnifferSource(new Uri("http://pi:8000"));
        s.Log += logs.Add;
        var ip = PiSnifferSource.Ipv4Udp(IPEndPoint.Parse("10.0.0.6:47808"), IPEndPoint.Parse("10.0.0.7:47808"), WhoIsBvll);
        var json = $$"""{"packets": [{"data": "{{Convert.ToBase64String(ip)}}"}, {"service": "who-is", "src_ip": "10.0.0.6"}, {"service": "who-is"}]}""";
        var p = Assert.Single(s.Parse(json));
        Assert.Equal("10.0.0.6:47808", Decode(p)!.Source.ToString());
        Assert.Equal(3, s.Received);
        Assert.Equal(2, s.Undecodable);
        Assert.Equal(2, logs.Count);   // one line per layout
        Assert.Empty(s.Parse("not json"));
    }

    private sealed class Export(byte[] pcap) : HttpMessageHandler
    {
        public List<string> Asked { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Asked.Add(request.RequestUri!.AbsolutePath);
            return Task.FromResult(request.RequestUri.AbsolutePath == "/capture/export"
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(pcap) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    [Fact]
    public async Task Stored_packets_come_from_the_first_export_path_that_answers()
    {
        var path = Path.GetTempFileName();
        try
        {
            using (var w = PcapNgWriter.Create(path, PiSnifferSource.LinkIpv4, "pi"))
            {
                w.WritePacket(DateTime.UtcNow, PiSnifferSource.Ipv4Udp(IPEndPoint.Parse("10.0.0.5:47808"), IPEndPoint.Parse("10.0.0.255:47808"), WhoIsBvll));
            }

            var handler = new Export(await File.ReadAllBytesAsync(path));
            using var s = new PiSnifferSource(new Uri("http://pi:8000"), handler: handler);
            var p = Assert.Single(await s.ReadStoredAsync());
            Assert.NotNull(Decode(p)!.Apdu);
            Assert.Equal(["/api/export/pcap", "/capture/export"], handler.Asked);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Live_feed_from_a_websocket()
    {
        var port = LoopbackDevice.FreeTcpPort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://localhost:{port}/");
        listener.Start();
        var server = Task.Run(async () =>
        {
            for (;;)
            {
                var ctx = await listener.GetContextAsync();
                if (ctx.Request.Url!.AbsolutePath != "/ws/packets" || !ctx.Request.IsWebSocketRequest)
                {
                    ctx.Response.StatusCode = 404;
                    ctx.Response.Close();
                    continue;
                }

                var ws = (await ctx.AcceptWebSocketAsync(null)).WebSocket;
                for (var i = 0; i < 3; i++)
                {
                    var json = $$"""{"src_ip": "10.0.0.{{i + 1}}", "dst_ip": "10.0.0.255", "raw": "{{Convert.ToHexString(WhoIsBvll)}}"}""";
                    await ws.SendAsync(Encoding.UTF8.GetBytes(json), WebSocketMessageType.Text, true, CancellationToken.None);
                }

                // The client may already have gone after its third packet.
                try
                {
                    await ws.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, "done", CancellationToken.None);
                }
                catch (WebSocketException)
                {
                }

                return;
            }
        });

        using var s = new PiSnifferSource(new Uri($"http://localhost:{port}"));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var analyzer = new BipAnalyzer();
        var reader = new BipPacketReader();
        await foreach (var p in s.LiveAsync(cts.Token))
        {
            analyzer.Add(reader.Read(p.TimestampUtc, p.LinkType, p.Data)!);
            if (s.Received == 3)
            {
                break;
            }
        }

        await server;
        Assert.Equal(3, analyzer.Report().Bacnet);
    }
}
