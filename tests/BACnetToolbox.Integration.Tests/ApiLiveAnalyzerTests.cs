using System.Net;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using BACnetToolbox.Agent;
using BACnetToolbox.Api;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Hosting;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Transport.Pcap;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Live sources analyzed through the API and MCP (M18b): simulated trunks, a loopback agent and supplied packets. No hardware is opened.</summary>
public sealed class ApiLiveAnalyzerTests : IAsyncLifetime
{
    private const string Token = "live-analyzer-token-0123456789";
    private const string AgentToken = "agent-token-0123456789";
    private readonly ToolboxSession _session = new();
    private readonly string _known = Path.Combine(Directory.CreateTempSubdirectory("bactb-live").FullName, "known-agents.json");
    private ApiServer _server = null!;
    private HttpClient _http = null!;

    public async Task InitializeAsync()
    {
        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, KnownAgentsPath = _known, AgentToken = AgentToken }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "live-test");
    }

    public async Task DisposeAsync()
    {
        _http.Dispose();
        await _server.DisposeAsync();
        await _session.DisposeAsync();
        Directory.Delete(Path.GetDirectoryName(_known)!, true);
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    private Task<JsonElement> GetAsync(string path) => GetAsync(_http, path);

    private static async Task<JsonElement> GetAsync(HttpClient http, string path) => await JsonAsync(await http.GetAsync(path));

    private async Task<string> StartAsync(object request)
    {
        var response = await _http.PostAsJsonAsync("analyzers", request);
        var job = await JsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.Accepted, job.GetRawText());
        return job.GetProperty("id").GetString()!;
    }

    private async Task<JsonElement> UntilAsync(string path, Func<JsonElement, bool> done)
    {
        var until = DateTime.UtcNow.AddSeconds(30);
        while (true)
        {
            var now = await GetAsync(path);
            if (done(now))
            {
                return now;
            }

            Assert.True(DateTime.UtcNow < until, now.GetRawText());
            await Task.Delay(50);
        }
    }

    private Task<JsonElement> EndAsync(string id) => UntilAsync($"jobs/{id}", j => j.GetProperty("state").GetString() != "running");

    private static string? State(JsonElement e) => e.GetProperty("state").GetString();

    private static SimulatedOctetSource Trunk(byte? duplicate = null, double? seconds = null) => new(new MstpTrafficOptions
    {
        DuplicateMac = duplicate,
        RequestProbability = 0.5,
        Duration = seconds is { } s ? TimeSpan.FromSeconds(s) : Timeout.InfiniteTimeSpan,
    });

    /// <summary>Yields what it is given at once, then waits.</summary>
    private sealed class FixedSource(int baud, byte[] octets) : IOctetSource
    {
        public string Name => "fixed";

        public int BaudRate => baud;

        public TimestampSource TimestampSource => TimestampSource.Exact;

        public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            yield return new SerialChunk(octets, 0, SerialLineErrors.None);
            await Task.Delay(Timeout.Infinite, cancellationToken);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [Fact]
    public async Task A_live_trunk_gives_results_and_finding_events_until_it_is_stopped()
    {
        _server.Analyzers.Opener = r => LiveSource.Of(r.Source!, Trunk(duplicate: 5));
        using var events = PoolHandler.Client(_server.Url, Token, "live-events");
        events.Timeout = Timeout.InfiniteTimeSpan;
        using var stream = await events.GetStreamAsync("events");
        using var reader = new StreamReader(stream, Encoding.UTF8);

        var id = await StartAsync(new { kind = "mstp", source = "trunk", name = "Floor 3" });
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        string? type = null;
        JsonElement? found = null;
        while (found is null && await reader.ReadLineAsync(limit.Token) is { } line)
        {
            if (line.StartsWith("event: ", StringComparison.Ordinal))
            {
                type = line["event: ".Length..];
            }
            else if (type == "finding" && line.StartsWith("data: ", StringComparison.Ordinal))
            {
                var data = JsonElement.Parse(line["data: ".Length..]).GetProperty("data");
                found = data.GetProperty("finding").GetProperty("kind").GetString() == "duplicate-mac" ? data : null;
            }
        }

        Assert.Equal((id, "mstp", "Floor 3"), (found!.Value.GetProperty("analyzer").GetString(), found.Value.GetProperty("kind").GetString(), found.Value.GetProperty("source").GetString()));
        Assert.Equal(("problem", "5"), (found.Value.GetProperty("finding").GetProperty("severity").GetString(), found.Value.GetProperty("finding").GetProperty("who").GetString()));

        // Results and transactions while it listens; the same source is not opened twice.
        var now = await UntilAsync($"analyzers/{id}", a => a.GetProperty("transactions").GetInt32() > 0);
        Assert.True(now.GetProperty("live").GetBoolean());
        Assert.Equal("running", State(now));
        Assert.True(now.GetProperty("mstp").GetProperty("validFrames").GetInt32() > 0);
        Assert.True((await GetAsync($"analyzers/{id}/transactions")).GetProperty("total").GetInt32() > 0);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("analyzers", new { kind = "mstp", source = "TRUNK" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.GetAsync($"jobs/{id}/report")).StatusCode);

        // Stopping its job keeps what was heard.
        Assert.Equal(HttpStatusCode.Accepted, (await _http.DeleteAsync($"jobs/{id}")).StatusCode);
        Assert.Equal("succeeded", State(await EndAsync(id)));
        var ended = await GetAsync($"analyzers/{id}");
        Assert.Equal("succeeded", State(ended));
        Assert.Contains(ended.GetProperty("mstp").GetProperty("findings").EnumerateArray(), f => f.GetProperty("kind").GetString() == "duplicate-mac" && f.GetProperty("count").GetInt64() > 0);
        Assert.Contains("Floor 3", await _http.GetStringAsync($"jobs/{id}/report"), StringComparison.Ordinal);

        // And the source is free again; removing a running one stops it.
        var second = await StartAsync(new { kind = "mstp", source = "trunk" });
        Assert.Equal(HttpStatusCode.OK, (await _http.DeleteAsync($"analyzers/{second}")).StatusCode);
        await EndAsync(second);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync($"analyzers/{second}")).StatusCode);
    }

    [Fact]
    public async Task Live_packets_are_analyzed_for_the_time_given()
    {
        var packets = Channel.CreateUnbounded<CapturedPacket>();
        _server.Analyzers.Opener = r => new LiveSource { Name = "span port", Packets = packets.Reader, Dropped = () => 3 };

        // The request without an answer went out ten seconds ago, so it has timed out with no later packet.
        var t = DateTime.UtcNow.AddSeconds(-10);
        foreach (var f in new IpAnalyzerTests.Capture()
            .Add(0, "10.0.0.5:47808", "10.0.0.255:47808", IpAnalyzerTests.Broadcast(IpAnalyzerTests.IAm(5)))
            .Add(0.1, "10.0.0.6:47808", "10.0.0.255:47808", IpAnalyzerTests.Broadcast(IpAnalyzerTests.IAm(5)))
            .Add(0.2, "10.0.0.5:47808", "10.0.0.255:47808", IpAnalyzerTests.Broadcast(IpAnalyzerTests.IAm(5)))
            .Add(0.3, "10.0.0.9:47808", "10.0.0.6:47808", IpAnalyzerTests.Unicast(IpAnalyzerTests.ReadPv(2)))
            .Frames.Select((f, i) => new CapturedPacket(t.AddMilliseconds(100 * i), f.Frame, LinkTypes.Ethernet)))
        {
            packets.Writer.TryWrite(f);
        }

        var id = await StartAsync(new { kind = "ip", source = "eth", duration = "2s" });
        Assert.Equal("succeeded", State(await EndAsync(id)));
        var a = await GetAsync($"analyzers/{id}");
        Assert.Equal("span port", a.GetProperty("source").GetString());
        Assert.Equal(4, a.GetProperty("ip").GetProperty("bacnet").GetInt32());
        Assert.Contains(a.GetProperty("ip").GetProperty("findings").EnumerateArray(), f => f.GetProperty("kind").GetString() == "duplicate-instance");
        Assert.StartsWith("3 packets were dropped", Assert.Single(a.GetProperty("notes").EnumerateArray()).GetString(), StringComparison.Ordinal);
        var only = Assert.Single((await GetAsync($"analyzers/{id}/transactions")).GetProperty("items").EnumerateArray());
        Assert.Equal("timeout", only.GetProperty("outcome").GetString());
    }

    [Fact]
    public async Task A_source_that_ends_by_itself_fails_but_keeps_its_results()
    {
        _server.Analyzers.Opener = r => LiveSource.Of("unplugged", Trunk(seconds: 1.5));
        var id = await StartAsync(new { kind = "mstp", source = "x" });
        var job = await EndAsync(id);
        Assert.Equal("failed", State(job));
        Assert.Contains("unplugged stopped", job.GetProperty("error").GetString(), StringComparison.Ordinal);
        Assert.True((await GetAsync($"analyzers/{id}")).GetProperty("mstp").GetProperty("validFrames").GetInt32() > 0);
        Assert.Equal(HttpStatusCode.OK, (await _http.GetAsync($"jobs/{id}/report")).StatusCode);
    }

    [Fact]
    public async Task Wrong_live_requests_are_refused_before_anything_is_opened()
    {
        foreach (var bad in new object[]
        {
            new { kind = "mstp", source = "" },
            new { source = "sim" },
            new { kind = "mstp", source = "sim", file = new byte[] { 1 } },
            new { kind = "mstp", source = "sim", duration = "0s" },
            new { kind = "mstp", source = "sim", duration = "25h" },
            new { kind = "mstp", source = "sim", duration = "soon" },
            new { kind = "mstp", source = "sim", baud = 10 },
            new { kind = "mstp", source = "sim", filter = "udp" },
            new { kind = "mstp", source = "sim", agentToken = "x" },
            new { kind = "mstp", source = "agent://127.0.0.1", baud = 9600 },
            new { kind = "mstp", source = "agent://127.0.0.1", fingerprint = "00" },
            new { kind = "ip", source = "agent://127.0.0.1" },
            new { kind = "ip", source = "x", baud = 9600 },
            new { kind = "mstp", file = new byte[] { 1 }, duration = "1m" },
        })
        {
            var response = await _http.PostAsJsonAsync("analyzers", bad);
            Assert.True(response.StatusCode == HttpStatusCode.BadRequest, $"{JsonSerializer.Serialize(bad)}: {response.StatusCode}");
        }

        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("analyzers", new { kind = "mstp", source = "no-such-port" })).StatusCode);
        Assert.Empty((await GetAsync("analyzers")).EnumerateArray());

        var sources = await GetAsync("analyzers/sources");
        Assert.True(sources.TryGetProperty("npcap", out _) || sources.TryGetProperty("npcapProblem", out _));
        Assert.Equal(JsonValueKind.Array, sources.GetProperty("serialPorts").ValueKind);

        // A name that fits two interfaces is not picked from.
        PcapDevice a = new("dev-a", "Intel Ethernet", [IPAddress.Parse("10.0.0.1")], false, true), b = new("dev-b", "Intel Ethernet #2", [], false, true);
        Assert.Same(a, LiveSource.Device("DEV-A", [a, b]));
        Assert.Same(a, LiveSource.Device("10.0.0.1", [a, b]));
        Assert.Same(b, LiveSource.Device("#2", [a, b]));
        Assert.Throws<ArgumentException>(() => LiveSource.Device("Intel", [a, b]));
        Assert.Throws<KeyNotFoundException>(() => LiveSource.Device("Realtek", [a, b]));
        Assert.Equal("COM3", LiveSource.SerialPortNamed("com3", ["COM1", "COM3"]));
    }

    [Fact]
    public async Task Only_so_many_listen_at_once_and_all_close_with_the_api()
    {
        var open = 0;
        _server.Analyzers.Opener = r =>
        {
            Interlocked.Increment(ref open);
            return new LiveSource { Name = r.Source!, Packets = Channel.CreateUnbounded<CapturedPacket>().Reader, Close = () => { Interlocked.Decrement(ref open); return ValueTask.CompletedTask; } };
        };
        for (var i = 0; i < ApiAnalyzers.MaxLive; i++)
        {
            await StartAsync(new { kind = "ip", source = $"if{i}" });
        }

        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("analyzers", new { kind = "ip", source = "one-more" })).StatusCode);

        // A capture file is still analyzed beside them.
        var file = await StartAsync(new { kind = "ip", file = ApiAnalyzerTests.IpCapture() });
        Assert.Equal("succeeded", State(await EndAsync(file)));
        await _server.DisposeAsync();

        // One more was opened for the refused request by this test's opener; the API itself claims before it opens.
        Assert.Equal(1, open);
    }

    [Fact]
    public async Task An_agent_must_be_known_or_its_fingerprint_given()
    {
        var bus = new VirtualMstpBus(38400);
        await using var a = MstpPort.Start(bus.Attach("a"), new MstpNodeOptions { Mac = 1, MaxMaster = 4 });
        await using var b = MstpPort.Start(bus.Attach("b"), new MstpNodeOptions { Mac = 3, MaxMaster = 4 });
        var config = new AgentConfig { Name = "test agent", Listen = "127.0.0.1", Port = 0, Token = AgentToken, Active = new AgentActiveConfig { Allowed = false, Mac = 9, MaxMaster = 10 } };
        var agent = new AgentServer(config, bus.Attach("agent"), X509CertificateLoader.LoadPkcs12(AgentConfig.NewCertificate("test agent"), null));
        await using var closing = agent;
        agent.Start();
        var at = $"agent://127.0.0.1:{agent.LocalEndPoint!.Port}";

        // Not known: refused before a token is sent, naming the certificate; nothing is remembered.
        var refused = await _http.PostAsJsonAsync("analyzers", new { kind = "mstp", source = at, acceptIntercepted = true });
        Assert.Equal(HttpStatusCode.BadGateway, refused.StatusCode);
        Assert.Contains("not known on this PC", (await JsonAsync(refused)).GetProperty("error").GetString(), StringComparison.Ordinal);
        Assert.False(File.Exists(_known));

        // With its fingerprint (what this PC sees: an antivirus may re-sign it) and token.
        string seen;
        await using (var probe = await AgentConnection.ConnectAsync(at, new AgentClientOptions { Token = AgentToken, KnownAgentsPath = _known, AcceptIntercepted = true }))
        {
            seen = probe.Fingerprint;
        }

        File.Move(_known, _known + ".aside");
        var wrong = await _http.PostAsJsonAsync("analyzers", new { kind = "mstp", source = at, agentToken = "not the agent's token", fingerprint = seen, acceptIntercepted = true });
        Assert.Equal(HttpStatusCode.BadGateway, wrong.StatusCode);
        var given = await StartAsync(new { kind = "mstp", source = at, agentToken = AgentToken, fingerprint = seen, acceptIntercepted = true, duration = "2s" });
        Assert.Equal("succeeded", State(await EndAsync(given)));
        Assert.Equal([1, 3], (await GetAsync($"analyzers/{given}")).GetProperty("mstp").GetProperty("ring").EnumerateArray().Select(m => m.GetInt32()).Order());
        Assert.False(File.Exists(_known));

        // Known on this PC: the server's own token is enough. The agent going away ends it.
        File.Move(_known + ".aside", _known);
        var known = await StartAsync(new { kind = "mstp", source = at, acceptIntercepted = true });
        await UntilAsync($"analyzers/{known}", x => x.TryGetProperty("mstp", out var m) && m.GetProperty("validFrames").GetInt32() > 0);
        await agent.DisposeAsync();
        var job = await EndAsync(known);
        Assert.Equal("failed", State(job));
        Assert.DoesNotContain(AgentToken, job.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_baud_rate_is_found_by_listening()
    {
        var frames = MstpTrafficGenerator.Generate(new MstpTrafficOptions { Duration = TimeSpan.FromSeconds(2) });
        var good = frames.SelectMany(f => f.Octets).ToArray();
        var garbled = good.Select(o => (byte)(o * 7 + 3)).ToArray();
        var tried = new List<int>();
        var best = await MstpBaudDetector.DetectAsync(r => new FixedSource(r, r == 76800 ? good : garbled), TimeSpan.FromMilliseconds(100), s => tried.Add(s.BaudRate), CancellationToken.None);
        Assert.Equal(76800, best!.BaudRate);
        Assert.Equal(MstpBaudDetector.StandardRates, tried);
        Assert.Null(await MstpBaudDetector.DetectAsync(r => new FixedSource(r, garbled), TimeSpan.FromMilliseconds(50), null, CancellationToken.None));
    }

    [Fact]
    public async Task Mcp_listens_to_a_simulated_trunk()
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
        Assert.Equal(JsonValueKind.Array, (await CallAsync("list_capture_sources", new { })).GetProperty("interfaces").ValueKind);
        var id = (await CallAsync("start_analyzer", new { kind = "mstp", source = "sim", duration = "1m" })).GetProperty("id").GetString()!;
        await UntilAsync($"analyzers/{id}", a => a.TryGetProperty("mstp", out var m) && m.GetProperty("ring").GetArrayLength() == 4);
        await CallAsync("cancel_job", new { id });
        Assert.Equal("succeeded", State(await EndAsync(id)));
        Assert.True((await CallAsync("get_analyzer", new { id })).GetProperty("mstp").GetProperty("validFrames").GetInt32() > 0);
    }
}
