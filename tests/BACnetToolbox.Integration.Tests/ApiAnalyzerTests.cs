using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Hosting;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Capture files analyzed through the API and MCP (M18a), with no BACnet connection.</summary>
public sealed class ApiAnalyzerTests : IAsyncLifetime
{
    private const string Token = "analyzer-token-0123456789-abcdef";
    private static readonly string[] Tools = ["analyze_capture", "list_analyzers", "get_analyzer", "get_analyzer_transactions", "remove_analyzer"];
    private readonly ToolboxSession _session = new();
    private ApiServer _server = null!;
    private HttpClient _http = null!;

    public async Task InitializeAsync()
    {
        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "analyzer-test");
    }

    public async Task DisposeAsync()
    {
        _http.Dispose();
        await _server.DisposeAsync();
        await _session.DisposeAsync();
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    private static byte[] File(ushort linkType, IEnumerable<(DateTime Time, byte[] Data)> packets)
    {
        using var stream = new MemoryStream();
        using (var w = new PcapNgWriter(stream, linkType, "test", leaveOpen: true))
        {
            foreach (var (time, data) in packets)
            {
                w.WritePacket(time, data);
            }
        }

        return stream.ToArray();
    }

    /// <summary>Device 5 announced from two addresses, a read answered in 20 ms, and one never answered.</summary>
    internal static byte[] IpCapture() => File(LinkTypes.Ethernet, new IpAnalyzerTests.Capture()
        .Add(0, "10.0.0.5:47808", "10.0.0.255:47808", IpAnalyzerTests.Broadcast(IpAnalyzerTests.IAm(5)))
        .Add(0.1, "10.0.0.6:47808", "10.0.0.255:47808", IpAnalyzerTests.Broadcast(IpAnalyzerTests.IAm(5)))
        .Add(0.2, "10.0.0.5:47808", "10.0.0.255:47808", IpAnalyzerTests.Broadcast(IpAnalyzerTests.IAm(5)))
        .Add(1, "10.0.0.9:47808", "10.0.0.5:47808", IpAnalyzerTests.Unicast(IpAnalyzerTests.ReadPv(1)))
        .Add(1.02, "10.0.0.5:47808", "10.0.0.9:47808", IpAnalyzerTests.Unicast(IpAnalyzerTests.PvAck(1)))
        .Add(2, "10.0.0.9:47808", "10.0.0.6:47808", IpAnalyzerTests.Unicast(IpAnalyzerTests.ReadPv(2)))
        .Frames);

    private async Task<JsonElement> AnalyzeAsync(object request, string state = "succeeded")
    {
        var response = await _http.PostAsJsonAsync("analyzers", request);
        var job = await JsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.Accepted, job.GetRawText());
        var id = job.GetProperty("id").GetString();
        var until = DateTime.UtcNow.AddSeconds(30);
        while (job.GetProperty("state").GetString() == "running")
        {
            Assert.True(DateTime.UtcNow < until, "the analysis did not end");
            await Task.Delay(20);
            job = await JsonAsync(await _http.GetAsync($"jobs/{id}"));
        }

        Assert.True(job.GetProperty("state").GetString() == state, job.GetRawText());
        var analyzer = await JsonAsync(await _http.GetAsync($"analyzers/{id}"));
        Assert.Equal(state, analyzer.GetProperty("state").GetString());
        return analyzer;
    }

    [Fact]
    public async Task An_ip_capture_gives_findings_devices_and_transactions()
    {
        var a = await AnalyzeAsync(new { kind = "ip", name = "site.pcapng", file = IpCapture() });
        var id = a.GetProperty("id").GetString();
        var ip = a.GetProperty("ip");
        Assert.Equal((6, 6), (ip.GetProperty("packets").GetInt32(), ip.GetProperty("bacnet").GetInt32()));
        var duplicate = Assert.Single(ip.GetProperty("findings").EnumerateArray(), f => f.GetProperty("kind").GetString() == "duplicate-instance");
        Assert.Equal(("problem", "5"), (duplicate.GetProperty("severity").GetString(), duplicate.GetProperty("who").GetString()));
        var device = Assert.Single(ip.GetProperty("devices").EnumerateArray(), d => d.GetProperty("address").GetString() == "10.0.0.5:47808");
        Assert.Equal(5, device.GetProperty("instance").GetInt32());
        Assert.Equal(20, device.GetProperty("latencyMs").GetProperty("median").GetDouble(), 1);
        Assert.Empty(a.GetProperty("notes").EnumerateArray());

        var all = await JsonAsync(await _http.GetAsync($"analyzers/{id}/transactions"));
        Assert.Equal(2, all.GetProperty("total").GetInt32());
        var problems = await JsonAsync(await _http.GetAsync($"analyzers/{id}/transactions?problems=true"));
        var timeout = Assert.Single(problems.GetProperty("items").EnumerateArray());
        Assert.Equal(("timeout", "10.0.0.6:47808", "read-property"), (timeout.GetProperty("outcome").GetString(), timeout.GetProperty("server").GetString(), timeout.GetProperty("service").GetString()));
        var page = await JsonAsync(await _http.GetAsync($"analyzers/{id}/transactions?server=10.0.0.5:47808&offset=1&limit=5"));
        Assert.Equal((1, 0), (page.GetProperty("total").GetInt32(), page.GetProperty("items").GetArrayLength()));
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync($"analyzers/{id}/transactions?limit=0")).StatusCode);

        Assert.Contains("site.pcapng", await _http.GetStringAsync($"jobs/{id}/report"), StringComparison.Ordinal);
        Assert.Equal("%PDF"u8.ToArray(), (await _http.GetByteArrayAsync($"jobs/{id}/report?format=pdf"))[..4]);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync($"jobs/{id}/report?format=junit")).StatusCode);

        // The list leaves the results out; a removed one is gone.
        Assert.False(Assert.Single((await JsonAsync(await _http.GetAsync("analyzers"))).EnumerateArray()).TryGetProperty("ip", out _));
        Assert.Equal(HttpStatusCode.OK, (await _http.DeleteAsync($"analyzers/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync($"analyzers/{id}")).StatusCode);
    }

    [Fact]
    public async Task An_mstp_capture_and_a_raw_log_give_the_ring_and_its_faults()
    {
        var options = new MstpTrafficOptions { Duration = TimeSpan.FromSeconds(10), SlowReplier = 3, RequestProbability = 0.5 };
        var frames = MstpTrafficGenerator.Generate(options);
        var clock = new CaptureClock(new DateTime(2026, 12, 5, 12, 0, 0, DateTimeKind.Utc), 0);
        var a = await AnalyzeAsync(new { kind = "mstp", file = File(LinkTypes.BacnetMsTp, frames.Select(f => (clock.ToUtc(f.End), f.Octets))) });
        var mstp = a.GetProperty("mstp");
        Assert.Equal([1, 2, 3, 5], mstp.GetProperty("ring").EnumerateArray().Select(m => m.GetInt32()));
        Assert.True(mstp.GetProperty("tokenLoopMs").GetProperty("median").GetDouble() > 0);
        Assert.Contains(a.GetProperty("notes").EnumerateArray(), n => n.GetString()!.Contains("38400", StringComparison.Ordinal));
        Assert.Contains(mstp.GetProperty("hints").EnumerateArray(), h => h.GetString()!.StartsWith("Node 3 replied late", StringComparison.Ordinal));

        // Every request the analyzer counted as answered or unanswered is listed, with its latency.
        var nodes = mstp.GetProperty("nodes").EnumerateArray().ToList();
        var items = (await JsonAsync(await _http.GetAsync($"analyzers/{a.GetProperty("id").GetString()}/transactions?limit=10000"))).GetProperty("items").EnumerateArray().ToList();
        Assert.NotEmpty(items);
        Assert.Equal(nodes.Sum(n => n.GetProperty("repliesSent").GetInt32() + n.GetProperty("repliesPostponed").GetInt32() + n.GetProperty("requestsUnanswered").GetInt32()), items.Count);
        Assert.Contains(items, t => t.GetProperty("server").GetString() == "3" && t.GetProperty("latencyMs").GetDouble() > 350);

        // The same traffic as a raw log, which knows its own baud rate; cut short, it says so.
        var path = Path.Combine(Path.GetTempPath(), $"bactb-api-{Guid.NewGuid():N}.bactbraw");
        byte[] log;
        try
        {
            await using (var w = new OctetLogWriter(path, options.BaudRate, TimestampSource.Exact, clock))
            {
                foreach (var (octets, timestamp) in MstpTrafficGenerator.ToChunks(frames, options.BaudRate, 16, TimeSpan.Zero))
                {
                    w.Write(new SerialChunk(octets, timestamp, SerialLineErrors.None));
                }
            }

            log = await System.IO.File.ReadAllBytesAsync(path);
        }
        finally
        {
            System.IO.File.Delete(path);
        }

        var raw = await AnalyzeAsync(new { kind = "mstp", file = log });
        Assert.True(raw.GetProperty("mstp").GetProperty("fineTiming").GetBoolean());
        Assert.Equal([1, 2, 3, 5], raw.GetProperty("mstp").GetProperty("ring").EnumerateArray().Select(m => m.GetInt32()));
        Assert.Empty(raw.GetProperty("notes").EnumerateArray());
        var cut = await AnalyzeAsync(new { kind = "mstp", file = log[..^5] });
        Assert.Contains("ends in the middle", Assert.Single(cut.GetProperty("notes").EnumerateArray()).GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wrong_damaged_and_empty_captures_are_told_apart()
    {
        var good = IpCapture();
        foreach (var bad in new object[]
        {
            new { kind = "ip" },
            new { kind = "bus", file = good },
            new { file = good },
            new { kind = "ip", file = "not base64!" },
            new { kind = "ip", file = Encoding.ASCII.GetBytes("a text file") },
            new { kind = "ip", file = good, baud = 9600 },
            new { kind = "mstp", file = good, baud = 0 },
            new { kind = "ip", file = Encoding.ASCII.GetBytes("BACTBRAW and more") },
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("analyzers", bad)).StatusCode);
        }

        // Cut off in the last packet: the ones before it still count.
        var cut = await AnalyzeAsync(new { kind = "ip", file = good[..^10] });
        Assert.Equal(5, cut.GetProperty("ip").GetProperty("packets").GetInt32());
        Assert.Contains("only the 5 packets", Assert.Single(cut.GetProperty("notes").EnumerateArray()).GetString(), StringComparison.Ordinal);

        // A block length that cannot be right.
        var damaged = await AnalyzeAsync(new { kind = "ip", name = "x.pcapng", file = (byte[])[.. good, 6, 0, 0, 0, 1, 0, 0, 0] }, "failed");
        Assert.StartsWith("x.pcapng is damaged", damaged.GetProperty("error").GetString(), StringComparison.Ordinal);

        // The wrong kind is not an error, but it says so.
        var none = await AnalyzeAsync(new { kind = "mstp", file = good, baud = 38400 });
        Assert.Contains("No MS/TP packets", Assert.Single(none.GetProperty("notes").EnumerateArray()).GetString(), StringComparison.Ordinal);

        // Only the last eight are kept.
        for (var i = 0; i < ApiAnalyzers.Kept; i++)
        {
            await AnalyzeAsync(new { kind = "ip", file = good });
        }

        Assert.Equal(ApiAnalyzers.Kept, (await JsonAsync(await _http.GetAsync("analyzers"))).GetArrayLength());
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync($"jobs/{none.GetProperty("id").GetString()}/report")).StatusCode);
    }

    [Fact]
    public async Task A_capture_over_the_usual_request_limit_is_accepted()
    {
        // 30 MB is the web server's default limit for a body; as base64 this is about 43 MB.
        var filler = new byte[64_000];
        var t = new DateTime(2026, 12, 5, 12, 0, 0, DateTimeKind.Utc);
        var a = await AnalyzeAsync(new { kind = "ip", file = File(LinkTypes.Ethernet, Enumerable.Range(0, 500).Select(i => (t.AddMilliseconds(i), filler))) });
        Assert.Equal(500, a.GetProperty("ip").GetProperty("packets").GetInt32());
        Assert.Contains("No BACnet/IP packets among 500", Assert.Single(a.GetProperty("notes").EnumerateArray()).GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Mcp_analyzes_a_capture()
    {
        using var mcp = new HttpClient(new InProcessHandler(_server)) { BaseAddress = _server.Url };
        mcp.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", Token);
        string? session = null;
        async Task<JsonElement> RpcAsync(string method, object @params)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, "mcp") { Content = JsonContent.Create(new { jsonrpc = "2.0", id = 1, method, @params }) };
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.Accept.ParseAdd("text/event-stream");
            if (session is not null)
            {
                request.Headers.Add("Mcp-Session-Id", session);
            }

            var response = await mcp.SendAsync(request);
            session ??= response.Headers.GetValues("Mcp-Session-Id").First();
            return (await JsonAsync(response)).GetProperty("result");
        }

        async Task<JsonElement> CallAsync(string name, object arguments)
        {
            var result = await RpcAsync("tools/call", new { name, arguments });
            Assert.False(result.GetProperty("isError").GetBoolean(), result.GetRawText());
            return JsonElement.Parse(result.GetProperty("content")[0].GetProperty("text").GetString()!);
        }

        await RpcAsync("initialize", new { protocolVersion = "2025-06-18", capabilities = new { }, clientInfo = new { name = "tests", version = "1" } });
        var tools = (await RpcAsync("tools/list", new { })).GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToList();
        Assert.All(Tools, t => Assert.Contains(t, tools));

        var id = (await CallAsync("analyze_capture", new { kind = "ip", file = Convert.ToBase64String(IpCapture()) })).GetProperty("id").GetString();
        var clock = Stopwatch.StartNew();
        while ((await CallAsync("get_analyzer", new { id })).GetProperty("state").GetString() == "running" && clock.Elapsed < TimeSpan.FromSeconds(20))
        {
            await Task.Delay(20);
        }

        Assert.True((await CallAsync("get_analyzer", new { id })).GetProperty("ip").GetProperty("findings").GetArrayLength() > 0);
        Assert.Equal(1, (await CallAsync("get_analyzer_transactions", new { id, problems = true })).GetProperty("total").GetInt32());
        Assert.Equal(1, (await CallAsync("list_analyzers", new { })).GetArrayLength());
        await CallAsync("remove_analyzer", new { id });
        Assert.Equal(0, (await CallAsync("list_analyzers", new { })).GetArrayLength());
    }
}
