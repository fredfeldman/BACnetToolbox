using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Simulated devices started, changed and stopped through the API and MCP (M17a). Every simulator here is on
/// loopback; the tests for other interfaces only check that they are refused before anything is opened.
/// </summary>
public sealed class ApiSimulatorTests : IAsyncLifetime
{
    private const string Token = "sim-token-0123456789-abcdef";
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-sim-{Guid.NewGuid():N}.jsonl");

    public async Task InitializeAsync()
    {
        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = LoopbackDevice.FreePort(), ReuseAddress = false });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });
        await RestartAsync(ApiLevel.Read);
    }

    public async Task DisposeAsync()
    {
        _http?.Dispose();
        if (_server is not null)
        {
            await _server.DisposeAsync();
        }

        await _session.DisposeAsync();
        File.Delete(_auditPath);
    }

    private async Task RestartAsync(ApiLevel level)
    {
        _http?.Dispose();
        if (_server is not null)
        {
            await _server.DisposeAsync();
        }

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = level, Audit = new AuditFile(_auditPath) }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "sim-test");
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    private async Task<JsonElement> StartAsync(object body)
    {
        var response = await _http.PostAsJsonAsync("simulators", body);
        var json = await JsonAsync(response);
        Assert.True(response.StatusCode == HttpStatusCode.Created, json.GetRawText());
        return json;
    }

    /// <summary>Who-Is to the simulator's own address, as a client would find it; true when it answered.</summary>
    private async Task<bool> DiscoverAsync(string address, uint instance) => (await FoundAsync(new { seconds = 0.5, address })).Contains(instance);

    private async Task<List<uint>> FoundAsync(object request)
    {
        var accepted = await JsonAsync(await _http.PostAsJsonAsync("discover", request));
        var id = accepted.GetProperty("id").GetString();
        JsonElement job;
        do
        {
            await Task.Delay(50);
            job = await JsonAsync(await _http.GetAsync($"jobs/{id}"));
        }
        while (job.GetProperty("state").GetString() == "running");

        return [.. job.GetProperty("result").GetProperty("devices").EnumerateArray().Select(d => d.GetProperty("instance").GetUInt32())];
    }

    private async Task<JsonElement> ReadAsync(uint device, string obj) =>
        await JsonAsync(await _http.GetAsync($"devices/{device}/objects/{obj}/properties/present-value"));

    [Fact]
    public async Task A_simulator_on_loopback_is_started_found_changed_and_stopped_at_the_read_level()
    {
        // The interface is always named; any other than loopback needs device control, refused before anything opens.
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("simulators", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("simulators", new { @interface = "0.0.0.0" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("simulators", new { @interface = "192.0.2.1" })).StatusCode);
        foreach (var bad in new object[]
        {
            new { @interface = "127.0.0.1", objects = "xx:1" }, new { @interface = "127.0.0.1", faults = new[] { "explode" } },
            new { @interface = "127.0.0.1", objects = "av:1", profile = new { } }, new { @interface = "127.0.0.1", instance = 4194303 },
            new { @interface = "127.0.0.1", port = 70000 }, new { @interface = "127.0.0.1", objects = "av:6000" },
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("simulators", bad)).StatusCode);
        }

        var sim = await StartAsync(new { @interface = "127.0.0.1", instance = 4610, name = "Bench AHU", objects = "av:2,bv:1" });
        var id = sim.GetProperty("id").GetString()!;
        var address = sim.GetProperty("address").GetString()!;
        Assert.Equal(("read", 4, "Bench AHU"), (sim.GetProperty("level").GetString(), sim.GetProperty("objects").GetInt32(), sim.GetProperty("name").GetString()));
        Assert.True(await DiscoverAsync(address, 4610));
        Assert.Equal(21f, (await ReadAsync(4610, "av:1")).GetProperty("values")[0].GetProperty("value").GetSingle());

        // A value set inside it, as its program would; then faults, replaced and removed.
        var set = await _http.PutAsJsonAsync($"simulators/{id}/objects/av:1/properties/present-value", new { value = 55.5 });
        Assert.Equal(HttpStatusCode.OK, set.StatusCode);
        Assert.Equal(55.5f, (await ReadAsync(4610, "av:1")).GetProperty("values")[0].GetProperty("value").GetSingle());
        Assert.Equal(HttpStatusCode.NotFound, (await _http.PutAsJsonAsync($"simulators/{id}/objects/av:9/properties/pv", new { value = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PutAsJsonAsync($"simulators/{id}/objects/av:1/properties/pv", new { value = "warm" })).StatusCode);

        var faulted = await _http.PutAsJsonAsync($"simulators/{id}/faults", new { faults = UnknownProperty });
        Assert.Equal(HttpStatusCode.OK, faulted.StatusCode);
        Assert.Equal("unknown-property", (await ReadAsync(4610, "av:1")).GetProperty("error").GetProperty("code").GetString());
        Assert.Equal(HttpStatusCode.OK, (await _http.PutAsJsonAsync($"simulators/{id}/faults", new { faults = Array.Empty<string>(), iamMaxApdu = 480, iamSegmentation = "no-segmentation" })).StatusCode);
        Assert.Equal(55.5f, (await ReadAsync(4610, "av:1")).GetProperty("values")[0].GetProperty("value").GetSingle());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PutAsJsonAsync($"simulators/{id}/faults", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PutAsJsonAsync($"simulators/{id}/faults", new { ipFaults = "loud" })).StatusCode);

        var view = await JsonAsync(await _http.GetAsync($"simulators/{id}"));
        Assert.Equal((480u, "no-segmentation", 1L), (view.GetProperty("iamMaxApdu").GetUInt32(), view.GetProperty("iamSegmentation").GetString(), view.GetProperty("faultsInjected").GetInt64()));
        Assert.Contains(view.GetProperty("log").EnumerateArray(), l => l.GetString()!.Contains("unknown-property", StringComparison.Ordinal));

        // Off line: no answer at all, then back.
        Assert.Equal(HttpStatusCode.OK, (await _http.PutAsJsonAsync($"simulators/{id}/faults", new { offline = true })).StatusCode);
        Assert.Equal(HttpStatusCode.GatewayTimeout, (await _http.GetAsync("devices/4610/objects/av:1/properties/present-value")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await _http.PutAsJsonAsync($"simulators/{id}/faults", new { offline = false })).StatusCode);
        Assert.Equal(55.5f, (await ReadAsync(4610, "av:1")).GetProperty("values")[0].GetProperty("value").GetSingle());

        // Its profile starts a copy, without the stand-in password.
        var profile = await _http.GetStringAsync($"simulators/{id}/profile");
        Assert.DoesNotContain("password", profile, StringComparison.OrdinalIgnoreCase);
        var copy = await StartAsync(new { @interface = "127.0.0.1", instance = 4611, profile = JsonElement.Parse(profile) });
        Assert.Equal(4, copy.GetProperty("objects").GetInt32());
        Assert.Equal(2, (await JsonAsync(await _http.GetAsync("simulators"))).GetArrayLength());

        Assert.Equal(HttpStatusCode.OK, (await _http.DeleteAsync($"simulators/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync($"simulators/{id}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.DeleteAsync($"simulators/{id}")).StatusCode);
        Assert.False(await DiscoverAsync(address, 4610));

        var audit = File.ReadAllText(_auditPath);
        Assert.Contains("start simulated device 4610 \\u0022Bench AHU\\u0022 on 127.0.0.1:a free port", audit, StringComparison.Ordinal);
        Assert.Contains("refused: level", audit, StringComparison.Ordinal);
        Assert.Contains($"stop {id}", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_emulated_device_and_a_whole_site_run_without_scripts()
    {
        DeviceProfile template;
        await using (var real = await EmulationTests.Host.SimulatorAsync("av:2,bv:1", 9100))
        {
            template = await real.CloneAsync(new CloneOptions { LatencySamples = 0 });
        }

        template.Behaviour!.LatencyMs = null;
        var json = JsonElement.Parse(template.ToJson());
        var emulated = await StartAsync(new { @interface = "127.0.0.1", instance = 4630, name = "Copy of 9100", emulation = json });
        var id = emulated.GetProperty("id").GetString();
        Assert.Equal(("emulated device", 4630u, "Copy of 9100"), (emulated.GetProperty("kind").GetString(), emulated.GetProperty("instance").GetUInt32(), emulated.GetProperty("name").GetString()));
        Assert.True(await DiscoverAsync(emulated.GetProperty("address").GetString()!, 4630));
        Assert.Equal(21f, (await ReadAsync(4630, "av:1")).GetProperty("values")[0].GetProperty("value").GetSingle());
        Assert.Contains("\"instance\": 4630", await _http.GetStringAsync($"simulators/{id}/profile"), StringComparison.Ordinal);

        // Scripts never run here, and the forms do not mix.
        var scripted = template.Copy();
        scripted.Script = "Log(\"hi\");";
        foreach (var bad in new object[]
        {
            new { @interface = "127.0.0.1", emulation = JsonElement.Parse(scripted.ToJson()) },
            new { @interface = "127.0.0.1", emulation = json, objects = "av:1" },
            new { @interface = "127.0.0.1", emulation = json, replay = "first" },
            new { @interface = "127.0.0.1", emulation = json, password = "x" },
            new { @interface = "127.0.0.1", emulation = "text" },
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("simulators", bad)).StatusCode);
        }

        // A site: one router on a free port, two networks of copies; found through the router.
        var site = new SiteProject
        {
            Name = "Bench site",
            Announce = false,
            Routers = [new SiteRouter { Port = 0, Networks = [
                new SiteNetwork { Network = 200, Copies = [new SiteCopies { Profile = "vav", Count = 3, FirstInstance = 4700, Name = "VAV {instance}" }] },
                new SiteNetwork { Network = 201, Devices = ["vav"] }] }],
        };
        var siteJson = JsonElement.Parse(System.Text.Json.JsonSerializer.Serialize(site, SiteProject.Json));
        var profiles = new Dictionary<string, JsonElement> { ["vav"] = json };
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("sites", new { @interface = "192.0.2.1", site = siteJson, profiles })).StatusCode);
        foreach (var bad in new object[]
        {
            new { @interface = "127.0.0.1", site = siteJson },
            new { @interface = "127.0.0.1", site = siteJson, profiles = new Dictionary<string, JsonElement> { ["vav"] = JsonElement.Parse(scripted.ToJson()) } },
            new { @interface = "127.0.0.1", site = JsonElement.Parse("""{"routers":[{"port":0,"networks":[{"network":5,"kind":"serial","devices":["vav"]}]}]}"""), profiles },
            new { @interface = "127.0.0.1", site = JsonElement.Parse("""{"routers":[]}"""), profiles },
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("sites", bad)).StatusCode);
        }

        var started = await _http.PostAsJsonAsync("sites", new { @interface = "127.0.0.1", site = siteJson, profiles });
        var running = await JsonAsync(started);
        Assert.True(started.StatusCode == HttpStatusCode.Created, running.GetRawText());
        var siteId = running.GetProperty("id").GetString();
        var router = running.GetProperty("routers")[0].GetProperty("address").GetString()!;
        Assert.Equal([4700u, 4701u, 4702u, 9100u], running.GetProperty("devices").EnumerateArray().Select(d => d.GetProperty("instance").GetUInt32()).Order());
        Assert.Equal([4700u, 4701u, 4702u, 9100u], (await FoundAsync(new { seconds = 1, address = router, network = 65535 })).Order());
        Assert.Equal([9100u], await FoundAsync(new { seconds = 1, address = router, network = 201 }));
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("discover", new { network = 0 })).StatusCode);

        var set = await _http.PutAsJsonAsync($"sites/{siteId}/devices/4701/objects/av:2/properties/present-value", new { value = 33 });
        Assert.Equal(HttpStatusCode.OK, set.StatusCode);
        Assert.Equal(33f, (await ReadAsync(4701, "av:2")).GetProperty("values")[0].GetProperty("value").GetSingle());
        Assert.Equal(HttpStatusCode.NotFound, (await _http.PutAsJsonAsync($"sites/{siteId}/devices/4799/objects/av:2/properties/pv", new { value = 1 })).StatusCode);
        Assert.True((await JsonAsync(await _http.GetAsync($"sites/{siteId}"))).GetProperty("requests").GetInt64() > 0);

        Assert.Equal(HttpStatusCode.OK, (await _http.DeleteAsync($"sites/{siteId}")).StatusCode);
        Assert.Equal(0, (await JsonAsync(await _http.GetAsync("sites"))).GetArrayLength());
        Assert.Empty(await FoundAsync(new { seconds = 0.5, address = router, network = 65535 }));
        Assert.Contains("start emulated site \\u0022Bench site\\u0022 on 127.0.0.1: 4 devices behind 1 router(s)", File.ReadAllText(_auditPath), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Simulators_stop_with_the_api()
    {
        await RestartAsync(ApiLevel.DeviceControl);
        var sim = await StartAsync(new { @interface = "127.0.0.1", objects = "av:1" });
        var port = int.Parse(sim.GetProperty("address").GetString()!.Split(':')[1], System.Globalization.CultureInfo.InvariantCulture);

        // Device control does not change what loopback needs; another interface still needs confirm.
        Assert.Equal("read", sim.GetProperty("level").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("simulators", new { @interface = "192.0.2.1" })).StatusCode);

        await RestartAsync(ApiLevel.Read);
        Assert.Equal(0, (await JsonAsync(await _http.GetAsync("simulators"))).GetArrayLength());
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
    }

    [Fact]
    public async Task Mcp_starts_changes_and_stops_one()
    {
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
        Assert.All(Tools, t => Assert.Contains(t, tools));

        async Task<JsonElement> CallAsync(string tool, object arguments, bool error = false)
        {
            var (_, answer) = await RpcAsync(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = tool, arguments } }), session);
            var result = answer.GetProperty("result");
            Assert.True(result.GetProperty("isError").GetBoolean() == error, result.GetRawText());
            var text = result.GetProperty("content")[0].GetProperty("text").GetString()!;
            return error ? JsonElement.Parse(JsonSerializer.Serialize(text)) : JsonElement.Parse(text);
        }

        var sim = await CallAsync("start_simulator", new { @interface = "127.0.0.1", instance = 4620, objects = "ai:1", faults = Delay });
        var id = sim.GetProperty("id").GetString();
        Assert.Contains("403", (await CallAsync("start_simulator", new { @interface = "192.0.2.1" }, error: true)).GetString(), StringComparison.Ordinal);
        Assert.Equal(1, (await CallAsync("list_simulators", new { })).GetArrayLength());
        Assert.Equal(12.5f, (await CallAsync("set_simulator_value", new { id, @object = "ai:1", property = "pv", value = 12.5 })).GetProperty("values")[0].GetProperty("value").GetSingle());
        Assert.True((await CallAsync("set_simulator_faults", new { id, offline = true })).GetProperty("offline").GetBoolean());
        Assert.Equal(id, (await CallAsync("get_simulator", new { id })).GetProperty("id").GetString());
        await CallAsync("stop_simulator", new { id });
        Assert.Equal(0, (await CallAsync("list_simulators", new { })).GetArrayLength());
        Assert.Equal(0, (await CallAsync("list_sites", new { })).GetArrayLength());
    }

    private static readonly string[] UnknownProperty = ["service=read-property object=av:1 error=property:unknown-property"];
    private static readonly string[] Delay = ["service=read-property every=2 delay=10"];
    private static readonly string[] Tools = ["list_sites", "get_site", "start_site", "set_site_value", "stop_site", "list_simulators", "get_simulator", "start_simulator", "set_simulator_faults", "set_simulator_value", "stop_simulator"];
}
