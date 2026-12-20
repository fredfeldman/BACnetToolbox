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
using BACnetToolbox.Project.Export;
using BACnetToolbox.Project.Model;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The inventory with its comparison, EDE export and soak runs through the API and MCP (M16b).
/// </summary>
public sealed class ApiSiteTests : IAsyncLifetime
{
    private const string Token = "site-token-0123456789-abcdef";
    private const string Password = "test-password-7";
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private BacnetAddress _simAddress = null!;
    private int _simUdp;
    private int _clientUdp;
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-site-{Guid.NewGuid():N}.jsonl");

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        _simAddress = new BacnetAddress(simPort.LocalMac);
        var profile = SimProfile.FromCounts("av:2,bv:1", new SimDeviceOptions { Instance = 4505, Password = Password, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Read }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "site-test");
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
        _http = PoolHandler.Client(_server.Url, Token, "site-test");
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

    private static readonly string[] Points = ["av:1", "av:2 status-flags", "av:99"];
    private static readonly string[] Cov = ["av:1"];
    private static readonly string[] Tools = ["take_inventory", "export_ede", "run_soak_test"];

    private async Task<JsonElement> InventoryAsync(string json)
    {
        var job = await JobAsync(await _http.PostAsync("inventory", new StringContent(json, Encoding.UTF8, "application/json")));
        Assert.True(job.GetProperty("state").GetString() == "succeeded", job.GetRawText());
        return job;
    }

    [Fact]
    public async Task Inventory_reads_the_devices_and_compares_with_an_earlier_one()
    {
        var first = await InventoryAsync("{}");
        var id = first.GetProperty("id").GetString();
        var result = first.GetProperty("result");
        Assert.False(result.TryGetProperty("changes", out _));
        var device = Assert.Single(result.GetProperty("devices").EnumerateArray());
        Assert.Equal(4505, device.GetProperty("instance").GetInt32());
        Assert.Equal(4, device.GetProperty("objectCount").GetInt32());
        var firmware = device.GetProperty("firmware").GetString()!;
        Assert.NotEmpty(firmware);

        Assert.Empty((await InventoryAsync($$"""{"previousJob":"{{id}}"}""")).GetProperty("result").GetProperty("changes").EnumerateArray());

        // The same inventory as JSON, with another firmware and a device that is gone.
        var old = result.Deserialize<SiteSnapshot>(JsonSerializerOptions.Web)!;
        old.Devices[0].Firmware = "0.1-old";
        old.Devices.Add(new SiteDevice { Instance = 7777, Name = "Gone" });
        var previous = JsonSerializer.Serialize(old, JsonSerializerOptions.Web);
        var changes = (await InventoryAsync($$"""{"previous":{{previous}}}""")).GetProperty("result").GetProperty("changes").EnumerateArray().ToList();
        Assert.Equal(["changed", "missing"], changes.Select(c => c.GetProperty("change").GetString()));
        Assert.Equal(("Firmware", "0.1-old", firmware), (changes[0].GetProperty("field").GetString(), changes[0].GetProperty("before").GetString(), changes[0].GetProperty("after").GetString()));
        Assert.Equal("Device 7777 \"Gone\": not heard", changes[1].GetProperty("text").GetString());

        // A range leaves out devices on both sides.
        var ranged = (await InventoryAsync($$"""{"low":7000,"high":8000,"previous":{{previous}}}""")).GetProperty("result");
        Assert.Empty(ranged.GetProperty("devices").EnumerateArray());
        Assert.Equal(7777, Assert.Single(ranged.GetProperty("changes").EnumerateArray()).GetProperty("instance").GetInt32());

        foreach (var (bad, status) in new[]
        {
            ("""{"low":1}""", HttpStatusCode.BadRequest), ("""{"low":5,"high":1}""", HttpStatusCode.BadRequest), ("""{"previous":{}}""", HttpStatusCode.BadRequest),
            ("""{"previous":{"devices":[null]}}""", HttpStatusCode.BadRequest), ("""{"previousJob":"discover-1"}""", HttpStatusCode.BadRequest), ("""{"previousJob":"inventory-99"}""", HttpStatusCode.NotFound),
        })
        {
            Assert.Equal(status, (await _http.PostAsync("inventory", new StringContent(bad, Encoding.UTF8, "application/json"))).StatusCode);
        }

        var csv = await _http.GetStringAsync($"jobs/{id}/report");
        Assert.StartsWith("Instance,Name", csv.TrimStart('\uFEFF'), StringComparison.Ordinal);
        Assert.Contains(firmware, csv, StringComparison.Ordinal);
        Assert.Equal("PK"u8.ToArray(), (await _http.GetByteArrayAsync($"jobs/{id}/report?format=xlsx"))[..2]);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync($"jobs/{id}/report?format=junit")).StatusCode);
    }

    [Fact]
    public void Comparison_does_not_call_unread_fields_changes()
    {
        SiteDevice Device(uint instance, string problem = "") => new()
        {
            Instance = instance, Name = problem.Length > 0 ? "" : "AHU", Address = "10.0.0.5", Model = problem.Length > 0 ? "" : "X1", ObjectCount = problem.Length > 0 ? null : 12, Problem = problem,
        };
        var silent = InventoryComparison.Compare([Device(1)], [Device(1, "no answer")]);
        Assert.Equal(new InventoryChange(1, "AHU", InventoryChangeKind.NoAnswer, After: "no answer"), Assert.Single(silent));
        Assert.Empty(InventoryComparison.Compare([Device(1, "no answer")], [Device(1)]));

        var moved = Device(1, "no answer");
        moved.Address = "10.0.0.6";
        Assert.Equal([InventoryChangeKind.NoAnswer, InventoryChangeKind.Changed], InventoryComparison.Compare([Device(1)], [moved]).Select(c => c.Kind));

        // An emptied field on a device that answered is a change.
        var cleared = Device(1);
        cleared.Model = "";
        Assert.Equal(("Model", "X1", ""), InventoryComparison.Compare([Device(1)], [cleared]).Select(c => (c.Field!, c.Before!, c.After!)).Single());
        Assert.Equal(InventoryChangeKind.Added, Assert.Single(InventoryComparison.Compare([], [Device(2)])).Kind);
    }

    [Fact]
    public async Task Ede_lists_the_points()
    {
        var response = await _http.GetAsync("devices/4505/ede?project=Site%20A");
        Assert.Equal("text/csv", response.Content.Headers.ContentType!.MediaType);
        var text = await response.Content.ReadAsStringAsync();
        Assert.Contains("PROJECT_NAME;Site A", text, StringComparison.Ordinal);
        var rows = EdeFile.Read(new StringReader(text));
        Assert.Equal(4, rows.Count);
        Assert.Equal(2, rows.Count(r => r.ObjectType == ObjectType.AnalogValue));
        Assert.All(rows, r => Assert.Equal(4505u, r.DeviceInstance));
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("devices/9999/ede")).StatusCode);
    }

    [Fact]
    public async Task Soak_counts_and_keeps_the_numbers_when_cancelled()
    {
        var requests = _sim.RequestsReceived;
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4505/soak", new { duration = "1s", cov = Cov })).StatusCode);
        foreach (var bad in new object[] { new { duration = "0s" }, new { duration = "25h" }, new { duration = "x" }, new { interval = "1ms" }, new { minSuccess = 2 }, new { points = new[] { "" } } })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4505/soak", bad)).StatusCode);
        }

        Assert.Equal(requests, _sim.RequestsReceived);

        // av:99 does not exist: one in three is refused, so it does not pass at 0.9.
        var job = await JobAsync(await _http.PostAsJsonAsync("devices/4505/soak", new { duration = "1.2s", interval = "0.5s", points = Points, minSuccess = 0.9 }));
        Assert.True(job.GetProperty("state").GetString() == "succeeded", job.GetRawText());
        var result = job.GetProperty("result");
        Assert.False(result.GetProperty("passed").GetBoolean());
        Assert.False(result.GetProperty("stoppedEarly").GetBoolean());
        Assert.Equal(result.GetProperty("requests").GetInt32(), result.GetProperty("ok").GetInt32() + result.GetProperty("errors").GetInt32());
        Assert.Equal(result.GetProperty("errors").GetInt32(), result.GetProperty("errorCounts").GetProperty("error object:unknown-object").GetInt32());
        Assert.Equal("analog-value:2 status-flags", result.GetProperty("points")[1].GetString());
        var id = job.GetProperty("id").GetString();
        Assert.Contains("failures=\"1\"", await _http.GetStringAsync($"jobs/{id}/report"), StringComparison.Ordinal);
        Assert.StartsWith("minute,", await _http.GetStringAsync($"jobs/{id}/report?format=csv"), StringComparison.Ordinal);
        Assert.Contains("<html", await _http.GetStringAsync($"jobs/{id}/report?format=html"), StringComparison.Ordinal);
        Assert.Equal("%PDF"u8.ToArray(), (await _http.GetByteArrayAsync($"jobs/{id}/report?format=pdf"))[..4]);

        // An hour's run: other requests still get through, a second run is refused, and cancelling keeps the numbers.
        await RestartAsync(ApiLevel.Write);
        var started = await _http.PostAsJsonAsync("devices/4505/soak", new { duration = "1h", interval = "0.5s", cov = Cov });
        var running = (await JsonAsync(started)).GetProperty("id").GetString();
        await Task.Delay(800);
        Assert.Equal(HttpStatusCode.OK, (await _http.GetAsync("devices/4505/objects/av:1/properties/pv")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("devices/4505/soak", new { duration = "1s" })).StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, (await _http.DeleteAsync($"jobs/{running}")).StatusCode);
        var stopped = (await JobAsync(started)).GetProperty("result");
        Assert.True(stopped.GetProperty("stoppedEarly").GetBoolean());
        Assert.True(stopped.GetProperty("passed").GetBoolean(), stopped.GetRawText());
        Assert.True(stopped.GetProperty("covNotifications").GetInt32() >= 1);
        Assert.Contains("with COV subscriptions to", File.ReadAllText(_auditPath), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Mcp_has_the_tools()
    {
        await RestartAsync(ApiLevel.Read);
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

        async Task<string> CallAsync(string tool, object arguments)
        {
            var (_, answer) = await RpcAsync(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = tool, arguments } }), session);
            var result = answer.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean(), result.GetRawText());
            return result.GetProperty("content")[0].GetProperty("text").GetString()!;
        }

        Assert.Contains("inventory-", await CallAsync("take_inventory", new { }), StringComparison.Ordinal);
        Assert.Contains("PROJECT_NAME;Mcp", await CallAsync("export_ede", new { device = 4505, project = "Mcp" }), StringComparison.Ordinal);
        var soak = JsonElement.Parse(await CallAsync("run_soak_test", new { device = 4505, duration = "0.5s", min_success = 0.5 })).GetProperty("id").GetString();
        var until = DateTime.UtcNow.AddSeconds(20);
        JsonElement now;
        while ((now = JsonElement.Parse(await CallAsync("get_job", new { id = soak }))).GetProperty("state").GetString() == "running" && DateTime.UtcNow < until)
        {
            await Task.Delay(50);
        }

        Assert.True(now.GetProperty("result").GetProperty("passed").GetBoolean(), now.GetRawText());
    }
}
