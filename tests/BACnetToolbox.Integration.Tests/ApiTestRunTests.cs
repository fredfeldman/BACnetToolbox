using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The compliance check and test sequences through the API and MCP (M16a) against a simulated device with a DCC password.
/// </summary>
public sealed class ApiTestRunTests : IAsyncLifetime
{
    private const string Token = "test-token-0123456789-abcdef";
    private const string Password = "test-password-7";
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private BacnetAddress _simAddress = null!;
    private int _simUdp;
    private int _clientUdp;
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-tests-{Guid.NewGuid():N}.jsonl");

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        _simAddress = new BacnetAddress(simPort.LocalMac);
        var profile = SimProfile.FromCounts("av:2,bv:1", new SimDeviceOptions { Instance = 4504, Password = Password, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Read }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "test-run");
        var job = await JobAsync(await _http.PostAsJsonAsync("discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" }));
        Assert.Equal("succeeded", job.GetProperty("state").GetString());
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

    /// <summary>Restart the API at another level (the session and its connection stay).</summary>
    private async Task RestartAsync(ApiLevel level)
    {
        _http.Dispose();
        await _server!.DisposeAsync();
        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = level, Audit = new AuditFile(_auditPath) }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "test-run");
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    private async Task<JsonElement> JobAsync(HttpResponseMessage accepted)
    {
        Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode);
        var id = (await JsonAsync(accepted)).GetProperty("id").GetString();
        var until = DateTime.UtcNow.AddSeconds(40);
        while (true)
        {
            var job = await JsonAsync(await _http.GetAsync($"jobs/{id}"));
            if (job.GetProperty("state").GetString() != "running" || DateTime.UtcNow > until)
            {
                return job;
            }

            await Task.Delay(50);
        }
    }

    private async Task<JsonElement> GetAsync(string path)
    {
        var response = await _http.GetAsync(path);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await JsonAsync(response);
    }

    private async Task<JsonElement> ReadAsync(string obj, string property = "present-value") =>
        (await GetAsync($"devices/4504/objects/{obj}/properties/{property}")).GetProperty("values")[0].GetProperty("value");

    private Task<HttpResponseMessage> SequenceAsync(string json) =>
        _http.PostAsync("devices/4504/test-sequence", new StringContent(json, Encoding.UTF8, "application/json"));

    [Fact]
    public async Task Compliance_needs_write_and_its_changing_tests_need_device_control()
    {
        var requests = _sim.RequestsReceived;
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4504/compliance", new { })).StatusCode);
        await RestartAsync(ApiLevel.Write);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4504/compliance", new { writeTests = true, confirm = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4504/compliance", new { dccTest = true, confirm = true })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4504/compliance", new { wait = 0 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4504/compliance", new { maxObjects = 0 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4504/compliance", new { ede = "#nothing" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("devices/9999/compliance", new { })).StatusCode);
        Assert.Equal(requests, _sim.RequestsReceived);

        var job = await JobAsync(await _http.PostAsJsonAsync("devices/4504/compliance", new { wait = 0.5 }));
        Assert.True(job.GetProperty("state").GetString() == "succeeded", job.GetRawText());
        var result = job.GetProperty("result");
        Assert.True(result.GetProperty("passed").GetBoolean(), result.GetRawText());
        Assert.False(result.TryGetProperty("source", out _));
        var checks = result.GetProperty("results").EnumerateArray().ToDictionary(r => r.GetProperty("id").GetString()!, r => r.GetProperty("status").GetString());
        Assert.Equal("pass", checks["device.required-properties"]);
        Assert.Equal("skip", checks["commandable.priority-array"]);
        Assert.Equal("skip", checks["dcc.disable-enable"]);
        Assert.Equal(checks.Count(c => c.Value == "pass"), result.GetProperty("pass").GetInt32());

        var id = job.GetProperty("id").GetString();
        var junit = await _http.GetAsync($"jobs/{id}/report");
        Assert.Equal("application/xml", junit.Content.Headers.ContentType!.MediaType);
        var suites = System.Xml.Linq.XDocument.Parse(await junit.Content.ReadAsStringAsync()).Root!;
        Assert.Equal(("testsuites", "0"), (suites.Name.LocalName, suites.Attribute("failures")!.Value));
        Assert.Contains("<!DOCTYPE html>", await _http.GetStringAsync($"jobs/{id}/report?format=html"), StringComparison.Ordinal);
        Assert.Equal("%PDF"u8.ToArray(), (await _http.GetByteArrayAsync($"jobs/{id}/report?format=pdf"))[..4]);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync($"jobs/{id}/report?format=doc")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("jobs/compliance-999/report")).StatusCode);
    }

    [Fact]
    public async Task Cancelling_the_dcc_test_still_enables_the_device()
    {
        await RestartAsync(ApiLevel.DeviceControl);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4504/compliance", new { writeTests = true })).StatusCode);
        var started = await _http.PostAsJsonAsync("devices/4504/compliance", new { writeTests = true, dccTest = true, password = Password, wait = 0.5, confirm = true });
        var id = (await JsonAsync(started)).GetProperty("id").GetString();

        // After the wrong-password check comes disable, then a read that goes unanswered for 2 s.
        var until = DateTime.UtcNow.AddSeconds(40);
        while (!(await GetAsync($"jobs/{id}")).GetProperty("message").GetString()!.Contains("dcc.wrong-password", StringComparison.Ordinal))
        {
            Assert.True(DateTime.UtcNow < until, "the DCC test was not reached");
            await Task.Delay(20);
        }

        Assert.Equal(HttpStatusCode.Conflict, (await _http.GetAsync($"jobs/{id}/report")).StatusCode);
        await Task.Delay(300);
        Assert.Equal(HttpStatusCode.Accepted, (await _http.DeleteAsync($"jobs/{id}")).StatusCode);
        Assert.Equal("cancelled", (await JobAsync(started)).GetProperty("state").GetString());
        Assert.Equal(JsonValueKind.Number, (await ReadAsync("av:1")).ValueKind); // answers at once, not after DCC's minute

        var audit = File.ReadAllText(_auditPath);
        Assert.Contains("with write tests", audit, StringComparison.Ordinal);
        Assert.Contains("cancelled", audit, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Sequences_need_the_level_of_their_steps()
    {
        // Reading only: the read level. A failed step is in the result, not a failed job.
        var read = await JobAsync(await SequenceAsync("""{"sequence":{"name":"smoke","variables":{"id":"av:9"},"steps":[{"read":"av:1 pv"},{"read":"${id} pv","expect":{"error":"unknown-object"}},{"name":"too-big","read":"av:1 pv","expect":{"min":100000}}]},"variables":{"id":"av:999"}}"""));
        Assert.True(read.GetProperty("state").GetString() == "succeeded", read.GetRawText());
        var result = read.GetProperty("result");
        Assert.False(result.GetProperty("passed").GetBoolean());
        Assert.Equal((2, 1), (result.GetProperty("pass").GetInt32(), result.GetProperty("fail").GetInt32()));
        Assert.Contains("too-big", await _http.GetStringAsync($"jobs/{read.GetProperty("id").GetString()}/report"), StringComparison.Ordinal);

        var requests = _sim.RequestsReceived;
        const string Cov = """{"sequence":{"steps":[{"waitCov":"av:1"}]}}""";
        const string Write = """{"yaml":"name: cmd\nvariables: { sp: 21.5 }\nsteps:\n  - repeat: 1\n    steps:\n      - write: av:2 pv\n        value: ${sp}\n        priority: 12\n      - read: av:2 pv\n        expect: { value: 21.5, tolerance: 0.01 }\n","confirm":CONFIRM}""";
        Assert.Equal(HttpStatusCode.Forbidden, (await SequenceAsync(Cov)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SequenceAsync(Write.Replace("CONFIRM", "true", StringComparison.Ordinal))).StatusCode);
        await RestartAsync(ApiLevel.Write);
        Assert.Equal(HttpStatusCode.Forbidden, (await SequenceAsync(Write.Replace("CONFIRM", "true", StringComparison.Ordinal))).StatusCode);
        await RestartAsync(ApiLevel.DeviceControl);
        foreach (var bad in new[]
        {
            Write.Replace("CONFIRM", "false", StringComparison.Ordinal), "{}", """{"sequence":{"name":"x"}}""", """{"sequence":{"steps":[]}}""",
            """{"yaml":"a: &a [1]\nb: *a\nsteps: [ { wait: 1s } ]"}""", """{"yaml":"steps: ["}""", """{"yaml":"DEEP"}""".Replace("DEEP", new string('[', 60), StringComparison.Ordinal),
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await SequenceAsync(bad)).StatusCode);
        }

        Assert.Equal(requests, _sim.RequestsReceived);
        var cov = await JobAsync(await SequenceAsync(Cov));
        Assert.True(cov.GetProperty("result").GetProperty("passed").GetBoolean(), cov.GetRawText());
        var write = await JobAsync(await SequenceAsync(Write.Replace("CONFIRM", "true", StringComparison.Ordinal)));
        Assert.True(write.GetProperty("result").GetProperty("passed").GetBoolean(), write.GetRawText());
        Assert.Equal(21.5, (await ReadAsync("av:2")).GetDouble());
        Assert.Contains("which writes av:2 pv = ${sp} at priority 12 (with sp = 21.5)", File.ReadAllText(_auditPath), StringComparison.Ordinal);

        // A null value relinquishes, from JSON and from YAML; a write step without a value is still an error.
        foreach (var relinquish in new[]
        {
            """{"sequence":{"steps":[{"write":"av:2 pv","value":21.5,"priority":12},{"write":"av:2 pv","value":null,"priority":12}]},"confirm":true}""",
            """{"yaml":"steps:\n  - { write: av:2 pv, value: 21.5, priority: 12 }\n  - { write: av:2 pv, value: null, priority: 12 }\n","confirm":true}""",
        })
        {
            var job = await JobAsync(await SequenceAsync(relinquish));
            Assert.True(job.GetProperty("result").GetProperty("passed").GetBoolean(), job.GetRawText());
            Assert.NotEqual(21.5, (await ReadAsync("av:2")).GetDouble());
        }

        Assert.Contains("av:2 pv = null at priority 12", File.ReadAllText(_auditPath), StringComparison.Ordinal);
        var missing = await JobAsync(await SequenceAsync("""{"sequence":{"steps":[{"write":"av:2 pv","priority":12}]},"confirm":true}"""));
        Assert.False(missing.GetProperty("result").GetProperty("passed").GetBoolean());
    }

    [Fact]
    public async Task Mcp_runs_both()
    {
        await RestartAsync(ApiLevel.Write);
        using var mcp = new HttpClient(new InProcessHandler(_server!)) { BaseAddress = _server!.Url };
        mcp.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", Token);

        async Task<(HttpResponseMessage Response, JsonElement Body)> RpcAsync(string json, string? session)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, "mcp") { Content = new StringContent(json, Encoding.UTF8, "application/json") };
            request.Headers.Accept.ParseAdd("application/json");
            request.Headers.Accept.ParseAdd("text/event-stream");
            if (session is not null)
            {
                request.Headers.Add("Mcp-Session-Id", session);
            }

            var response = await mcp.SendAsync(request);
            return (response, JsonElement.Parse(await response.Content.ReadAsStringAsync()));
        }

        var (init, _) = await RpcAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"tests","version":"1"} } }""", null);
        var session = init.Headers.GetValues("Mcp-Session-Id").First();
        var (_, list) = await RpcAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session);
        var tools = list.GetProperty("result").GetProperty("tools").EnumerateArray().Select(t => t.GetProperty("name").GetString()).ToList();
        Assert.Contains("run_compliance_check", tools);
        Assert.Contains("run_test_sequence", tools);

        async Task<JsonElement> CallAsync(string tool, object arguments)
        {
            var (_, answer) = await RpcAsync(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = tool, arguments } }), session);
            var result = answer.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean(), result.GetRawText());
            return JsonElement.Parse(result.GetProperty("content")[0].GetProperty("text").GetString()!);
        }

        foreach (var job in new[]
        {
            await CallAsync("run_test_sequence", new { device = 4504, sequence = new { steps = new[] { new { read = "av:1 pv" } } } }),
            await CallAsync("run_compliance_check", new { device = 4504, max_objects = 2 }),
        })
        {
            var id = job.GetProperty("id").GetString();
            var until = DateTime.UtcNow.AddSeconds(40);
            JsonElement now;
            while ((now = await CallAsync("get_job", new { id })).GetProperty("state").GetString() == "running" && DateTime.UtcNow < until)
            {
                await Task.Delay(50);
            }

            Assert.True(now.GetProperty("result").GetProperty("passed").GetBoolean(), now.GetRawText());
        }
    }
}
