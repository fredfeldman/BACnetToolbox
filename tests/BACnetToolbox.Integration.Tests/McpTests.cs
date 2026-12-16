using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// MCP (M10e): JSON-RPC at /api/v1/mcp and over stdio (<c>bactb mcp</c>, on its own and with --url), with the tools
/// running the API's routes, so the level, the person's approval and the audit file apply to assistants too.
/// </summary>
public sealed class McpTests : IAsyncLifetime
{
    private const string Token = "mcp-token-0123456789-abcdefgh";
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-mcp-audit-{Guid.NewGuid():N}.jsonl");
    private readonly List<ApiChange> _asked = [];
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private int _simUdp;
    private bool _allow;

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
        var profile = SimProfile.FromCounts("av:2,bo:1", new SimDeviceOptions { Instance = 4201, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });
    }

    public async Task DisposeAsync()
    {
        _http?.Dispose();
        if (_server is not null)
        {
            await _server.DisposeAsync();
        }

        await _session.DisposeAsync();
        await _sim.DisposeAsync();
        File.Delete(_auditPath);
    }

    private async Task StartAsync(ApiLevel level, bool withApprover = false)
    {
        _server = await ApiServer.StartAsync(_session, new ApiOptions
        {
            Port = 0,
            Token = Token,
            Level = level,
            Audit = new AuditFile(_auditPath),
            Approve = withApprover ? (change, _) =>
            {
                lock (_asked)
                {
                    _asked.Add(change);
                }

                return Task.FromResult(_allow);
            }
            : null,
        }, _ => { });
        _http = InProcess(Token);
    }

    /// <summary>
    /// The MCP endpoint is driven in process: on the development PC a security product rewrites loopback HTTP whose
    /// path ends in /mcp (Content-Length replaced by a chunked header over an unchunked body), so clients hang.
    /// </summary>
    private HttpClient InProcess(string token)
    {
        var client = new HttpClient(new InProcessHandler(_server!)) { BaseAddress = _server!.Url };
        client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        client.DefaultRequestHeaders.Add("X-Client-Name", "mcp-http");
        return client;
    }

    private sealed record Rpc(HttpStatusCode Status, JsonElement? Body, string? Session);

    private async Task<Rpc> PostAsync(string json, string? session = null, HttpClient? via = null, string? origin = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, "mcp") { Content = new StringContent(json, Encoding.UTF8, "application/json") };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        if (session is not null)
        {
            request.Headers.Add("Mcp-Session-Id", session);
        }

        if (origin is not null)
        {
            request.Headers.Add("Origin", origin);
        }

        using var response = await (via ?? _http).SendAsync(request);
        var text = await response.Content.ReadAsStringAsync();
        return new Rpc(response.StatusCode, text.Length > 0 ? JsonElement.Parse(text) : null,
            response.Headers.TryGetValues("Mcp-Session-Id", out var ids) ? ids.First() : null);
    }

    private static string Initialize(int id, string name, string version = "2025-06-18") =>
        $$"""{"jsonrpc":"2.0","id":{{id}},"method":"initialize","params":{"protocolVersion":"{{version}}","capabilities":{},"clientInfo":{"name":"{{name}}","version":"1"} } }""";

    private static string Call(int id, string tool, object arguments) =>
        JsonSerializer.Serialize(new { jsonrpc = "2.0", id, method = "tools/call", @params = new { name = tool, arguments } });

    /// <summary>A tool's answer: whether it failed and its text.</summary>
    private static (bool Failed, string Text) Tool(JsonElement answer)
    {
        var result = answer.GetProperty("result");
        return (result.GetProperty("isError").GetBoolean(), result.GetProperty("content")[0].GetProperty("text").GetString()!);
    }

    private async Task<(bool Failed, string Text)> CallAsync(string session, string tool, object arguments)
    {
        var r = await PostAsync(Call(7, tool, arguments), session);
        Assert.Equal(HttpStatusCode.OK, r.Status);
        return Tool(r.Body!.Value);
    }

    private static List<string> ToolNames(JsonElement answer) =>
        [.. answer.GetProperty("result").GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()!)];

    private List<JsonElement> Audit() => File.Exists(_auditPath) ? [.. File.ReadAllLines(_auditPath).Select(l => JsonElement.Parse(l))] : [];

    [Fact]
    public async Task Mcp_over_http_offers_the_read_tools_and_runs_them()
    {
        await StartAsync(ApiLevel.Read);
        using (var stranger = InProcess("wrong-token-0123456789"))
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await PostAsync(Initialize(1, "x"), via: stranger)).Status);
        }

        var init = await PostAsync(Initialize(1, "test-assistant"));
        Assert.Equal(HttpStatusCode.OK, init.Status);
        Assert.NotNull(init.Session);
        var result = init.Body!.Value.GetProperty("result");
        Assert.Equal("2025-06-18", result.GetProperty("protocolVersion").GetString());
        Assert.Equal("bactb", result.GetProperty("serverInfo").GetProperty("name").GetString());
        Assert.True(result.GetProperty("capabilities").TryGetProperty("tools", out _));
        var session = init.Session!;

        var unknownVersion = await PostAsync(Initialize(2, "other", "1999-01-01"));
        Assert.Equal(McpServer.ProtocolVersions[0], unknownVersion.Body!.Value.GetProperty("result").GetProperty("protocolVersion").GetString());

        Assert.Equal(HttpStatusCode.Accepted, (await PostAsync("""{"jsonrpc":"2.0","method":"notifications/initialized"}""", session)).Status);
        Assert.Equal(JsonValueKind.Object, (await PostAsync("""{"jsonrpc":"2.0","id":3,"method":"ping"}""", session)).Body!.Value.GetProperty("result").ValueKind);

        var list = (await PostAsync("""{"jsonrpc":"2.0","id":4,"method":"tools/list"}""", session)).Body!.Value;
        var names = ToolNames(list);
        Assert.Contains("discover", names);
        Assert.Contains("read_property", names);
        Assert.DoesNotContain("write_property", names);
        Assert.DoesNotContain("reinitialize_device", names);
        var read = list.GetProperty("result").GetProperty("tools").EnumerateArray().First(t => t.GetProperty("name").GetString() == "read_property");
        Assert.True(read.GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
        Assert.Contains("property", read.GetProperty("inputSchema").GetProperty("required").EnumerateArray().Select(e => e.GetString()));

        // discover waits for its job and returns the devices.
        var (failed, text) = await CallAsync(session, "discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" });
        Assert.False(failed, text);
        var job = JsonElement.Parse(text);
        Assert.Equal("succeeded", job.GetProperty("state").GetString());
        Assert.Contains(job.GetProperty("result").GetProperty("devices").EnumerateArray(), d => d.GetProperty("instance").GetUInt32() == 4201);

        (failed, text) = await CallAsync(session, "read_property", new { device = 4201, @object = "av:1", property = "present-value" });
        Assert.False(failed, text);
        Assert.Equal("real", JsonElement.Parse(text).GetProperty("values")[0].GetProperty("type").GetString());

        // Wrong arguments and refusals are the tool's answer, for the assistant to read.
        (failed, text) = await CallAsync(session, "read_property", new { device = 4201, @object = "av:1" });
        Assert.True(failed);
        Assert.Contains("property is required", text, StringComparison.Ordinal);
        (failed, text) = await CallAsync(session, "read_property", new { device = 4201, @object = "../status", property = "pv" });
        Assert.True(failed);
        (failed, text) = await CallAsync(session, "write_property", new { device = 4201, @object = "av:1", property = "pv", value = 5, priority = 8 });
        Assert.True(failed);
        Assert.Contains("--allow-writes", text, StringComparison.Ordinal);
        var refused = Assert.Single(Audit());
        Assert.Equal("refused: level", refused.GetProperty("outcome").GetString());
        Assert.Equal("test-assistant (MCP)", refused.GetProperty("client").GetString());

        // Protocol errors.
        Assert.Equal(-32602, (await PostAsync(Call(8, "no_such_tool", new { }), session)).Body!.Value.GetProperty("error").GetProperty("code").GetInt32());
        Assert.Equal(-32601, (await PostAsync("""{"jsonrpc":"2.0","id":9,"method":"resources/list"}""", session)).Body!.Value.GetProperty("error").GetProperty("code").GetInt32());
        var bad = await PostAsync("{not json", session);
        Assert.Equal(HttpStatusCode.BadRequest, bad.Status);
        Assert.Equal(-32700, bad.Body!.Value.GetProperty("error").GetProperty("code").GetInt32());
        var batch = (await PostAsync("""[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":11,"method":"ping"}]""", session)).Body!.Value;
        Assert.Equal(2, batch.GetArrayLength());

        // Sessions, web pages and the client list.
        Assert.Equal(HttpStatusCode.Forbidden, (await PostAsync(Initialize(12, "page"), origin: "http://evil.example")).Status);
        Assert.Equal(HttpStatusCode.NotFound, (await PostAsync("""{"jsonrpc":"2.0","id":13,"method":"ping"}""", "no-such-session")).Status);
        Assert.Contains(_server!.Clients.List(), c => c.Name == "test-assistant (MCP)" && c.Requests >= 5);
        using (var end = new HttpRequestMessage(HttpMethod.Delete, "mcp"))
        {
            end.Headers.Add("Mcp-Session-Id", session);
            Assert.Equal(HttpStatusCode.NoContent, (await _http.SendAsync(end)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.NotFound, (await PostAsync("""{"jsonrpc":"2.0","id":14,"method":"ping"}""", session)).Status);
    }

    [Fact]
    public async Task Mcp_device_management_tools_follow_the_levels()
    {
        await StartAsync(ApiLevel.DeviceControl);
        var session = (await PostAsync(Initialize(1, "test-assistant"))).Session!;
        var names = ToolNames((await PostAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session)).Body!.Value);
        Assert.Subset(names.ToHashSet(), new HashSet<string> { "who_has", "read_range", "listen_who_am_i", "time_sync", "create_object", "send_text_message", "delete_object", "time_sync_all", "send_text_message_all", "you_are" });
        Assert.False((await CallAsync(session, "discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" })).Failed);

        var (failed, text) = await CallAsync(session, "who_has", new { name = "AV-2", seconds = 0.5 });
        Assert.False(failed, text);
        Assert.Equal("analog-value,2", Assert.Single(JsonElement.Parse(text).GetProperty("result").EnumerateArray()).GetProperty("object").GetString());

        (failed, text) = await CallAsync(session, "create_object", new { device = 4201, type = "analog-value", name = "From MCP", values = new Dictionary<string, object> { ["present-value"] = 12.5 } });
        Assert.False(failed, text);
        var id = JsonElement.Parse(text).GetProperty("id").GetString()!;
        (failed, text) = await CallAsync(session, "read_property", new { device = 4201, @object = id, property = "present-value" });
        Assert.Equal(12.5, JsonElement.Parse(text).GetProperty("values")[0].GetProperty("value").GetDouble());

        (failed, text) = await CallAsync(session, "delete_object", new { device = 4201, @object = id });
        Assert.True(failed);
        Assert.Contains("confirm", text, StringComparison.Ordinal);
        (failed, text) = await CallAsync(session, "delete_object", new { device = 4201, @object = id, confirm = true });
        Assert.False(failed, text);
        Assert.Empty(_sim.TextMessages);
        (failed, text) = await CallAsync(session, "send_text_message", new { device = 4201, message = "Hello from MCP", @class = "test" });
        Assert.False(failed, text);
        Assert.Equal("Hello from MCP", Assert.Single(_sim.TextMessages).Message);
        (failed, text) = await CallAsync(session, "read_range", new { device = 4201, @object = "av:1", property = "present-value" });
        Assert.True(failed);
    }

    [Fact]
    public async Task Mcp_read_level_offers_only_the_read_only_management_tools()
    {
        await StartAsync(ApiLevel.Read);
        var session = (await PostAsync(Initialize(1, "test-assistant"))).Session!;
        var names = ToolNames((await PostAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session)).Body!.Value);
        Assert.Contains("who_has", names);
        Assert.Contains("read_range", names);
        Assert.Contains("listen_who_am_i", names);
        Assert.DoesNotContain("create_object", names);
        Assert.DoesNotContain("time_sync", names);
        Assert.DoesNotContain("delete_object", names);
        Assert.DoesNotContain("you_are", names);
    }

    [Fact]
    public async Task Mcp_changes_need_the_level_and_the_person_at_the_app()
    {
        await StartAsync(ApiLevel.Write, withApprover: true);
        var session = (await PostAsync(Initialize(1, "test-assistant"))).Session!;
        var names = ToolNames((await PostAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session)).Body!.Value);
        Assert.Contains("write_property", names);
        Assert.Contains("subscribe_cov", names);
        Assert.DoesNotContain("device_communication_control", names);
        Assert.False((await CallAsync(session, "discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" })).Failed);

        var write = new { device = 4201, @object = "av:1", property = "present-value", value = 42.5, priority = 8 };
        _allow = false;
        var (failed, text) = await CallAsync(session, "write_property", write);
        Assert.True(failed);
        Assert.Contains("Refused by the person at the app", text, StringComparison.Ordinal);
        Assert.Equal("test-assistant (MCP)", Assert.Single(_asked).Client);

        _allow = true;
        (failed, text) = await CallAsync(session, "write_property", write);
        Assert.False(failed, text);
        (_, text) = await CallAsync(session, "read_property", new { device = 4201, @object = "av:1", property = "pv" });
        Assert.Equal(42.5f, JsonElement.Parse(text).GetProperty("values")[0].GetProperty("value").GetSingle());
        (failed, text) = await CallAsync(session, "relinquish", new { device = 4201, @object = "av:1", priority = 8 });
        Assert.False(failed, text);

        (failed, text) = await CallAsync(session, "device_communication_control", new { device = 4201, state = "disable", minutes = 1, confirm = true });
        Assert.True(failed);
        Assert.Contains("--allow-device-control", text, StringComparison.Ordinal);

        var outcomes = Audit().Select(a => a.GetProperty("outcome").GetString()).ToList();
        Assert.Equal(["refused by the person at the app", "ok", "ok", "refused: level"], outcomes);
        Assert.All(Audit(), a => Assert.Equal("test-assistant (MCP)", a.GetProperty("client").GetString()));
    }

    /// <summary>Runs bactb mcp, sends the lines, closes stdin and returns the answers by id and stderr.</summary>
    private static async Task<(Dictionary<int, JsonElement> Answers, string Err, int Exit)> StdioAsync(string[] args, string[] lines, string? token = null)
    {
        var psi = new ProcessStartInfo("dotnet")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
        };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        psi.ArgumentList.Add("mcp");
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        if (token is not null)
        {
            psi.Environment["BACTB_API_TOKEN"] = token;
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        foreach (var line in lines)
        {
            await process.StandardInput.WriteLineAsync(line);
        }

        await process.StandardInput.FlushAsync();
        process.StandardInput.Close();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        var answers = new Dictionary<int, JsonElement>();
        foreach (var line in (await stdout).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var e = JsonElement.Parse(line);
            answers[e.GetProperty("id").GetInt32()] = e;
        }

        return (answers, await stderr, process.ExitCode);
    }

    [Fact]
    public async Task Bactb_mcp_serves_the_tools_over_stdio()
    {
        var (answers, err, exit) = await StdioAsync([],
        [
            Initialize(1, "stdio-test"),
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            """{"jsonrpc":"2.0","id":2,"method":"tools/list"}""",
            Call(3, "get_status", new { }),
            Call(4, "write_property", new { device = 1, @object = "av:1", property = "pv", value = 1, priority = 8 }),
        ]);
        Assert.True(exit == 0, err);
        Assert.Equal(4, answers.Count);
        Assert.Contains("not on the network", err, StringComparison.Ordinal);
        Assert.Equal("bactb", answers[1].GetProperty("result").GetProperty("serverInfo").GetProperty("name").GetString());
        Assert.DoesNotContain("write_property", ToolNames(answers[2]));
        var status = JsonElement.Parse(Tool(answers[3]).Text);
        Assert.Equal("read", status.GetProperty("level").GetString());
        Assert.False(status.GetProperty("connected").GetBoolean());
        var (failed, text) = Tool(answers[4]);
        Assert.True(failed);
        Assert.Contains("--allow-writes", text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bactb_mcp_url_passes_messages_to_a_running_api()
    {
        await StartAsync(ApiLevel.Read);
        var (answers, err, exit) = await StdioAsync(["--url", _server!.Url.ToString()],
        [
            Initialize(1, "bridge-test"),
            """{"jsonrpc":"2.0","method":"notifications/initialized"}""",
            Call(2, "get_status", new { }),
            Call(3, "discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" }),
        ], Token);
        Assert.True(exit == 0, err);
        Assert.Equal(3, answers.Count);
        Assert.True(JsonElement.Parse(Tool(answers[2]).Text).GetProperty("connected").GetBoolean());
        Assert.False(Tool(answers[3]).Failed, Tool(answers[3]).Text);
        Assert.Contains(_session.Devices, d => d.Instance == 4201);
        Assert.Contains(_server.Clients.List(), c => c.Name == "bridge-test (MCP)");
        Assert.DoesNotContain(Token, err, StringComparison.Ordinal);

        (_, err, exit) = await StdioAsync(["--url", _server.Url.ToString()], [Initialize(1, "x")], "wrong-token-0123456789");
        Assert.NotEqual(0, exit);
        Assert.Contains("401", err, StringComparison.Ordinal);
    }
}
