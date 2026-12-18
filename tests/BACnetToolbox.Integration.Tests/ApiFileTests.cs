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
/// File objects, backup through the API and MCP (M15a) against a simulated device with two configuration files, a
/// Reinitialize password and a small Max_APDU, so files are read in several chunks.
/// </summary>
public sealed class ApiFileTests : IAsyncLifetime
{
    private const string Token = "file-token-0123456789-abcdef";
    private const string Password = "test-password-7";
    private static readonly string[] ReadTools = ["list_files", "read_file"];
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private BacnetAddress _simAddress = null!;
    private int _simUdp;
    private int _clientUdp;
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-files-{Guid.NewGuid():N}.jsonl");

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        _simAddress = new BacnetAddress(simPort.LocalMac);
        var profile = SimProfile.FromCounts("bv:1,file:2", new SimDeviceOptions { Instance = 4503, Password = Password, MaxApduAccepted = 128, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Read }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "file-test");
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
        _http = PoolHandler.Client(_server.Url, Token, "file-test");
    }

    private async Task<JsonElement> PutAsync(string path, string json, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var response = await _http.PutAsync(path, new StringContent(json, Encoding.UTF8, "application/json"));
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(expected == response.StatusCode, $"{response.StatusCode}: {body}");
        return JsonElement.Parse(body);
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    private async Task<JsonElement> JobAsync(HttpResponseMessage accepted)
    {
        Assert.Equal(HttpStatusCode.Accepted, accepted.StatusCode);
        var id = (await JsonAsync(accepted)).GetProperty("id").GetString();
        var until = DateTime.UtcNow.AddSeconds(20);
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

    [Fact]
    public async Task Files_list_and_read_at_the_read_level()
    {
        var list = await GetAsync("devices/4503/files");
        Assert.True(list.GetProperty("backupAndRestore").GetBoolean());
        var files = list.GetProperty("files").EnumerateArray().ToList();
        Assert.Equal(["file,1", "file,2"], files.Select(f => f.GetProperty("object").GetString()));
        Assert.All(files, f =>
        {
            Assert.Equal("stream", f.GetProperty("access").GetString());
            Assert.True(f.GetProperty("configuration").GetBoolean());
            Assert.True(f.GetProperty("size").GetInt64() > 128);
        });

        var content = await GetAsync("devices/4503/files/file:1");
        var data = Convert.FromBase64String(content.GetProperty("data").GetString()!);
        Assert.Equal(files[0].GetProperty("size").GetInt64(), data.LongLength);
        Assert.Equal(Encoding.UTF8.GetString(data), content.GetProperty("text").GetString());
        var raw = await _http.GetAsync("devices/4503/files/file%3A1?format=raw");
        Assert.Equal("application/octet-stream", raw.Content.Headers.ContentType!.MediaType);
        Assert.Equal(data, await raw.Content.ReadAsByteArrayAsync());

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4503/files/file:1?format=xml")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4503/files/bv:1")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("devices/9999/files")).StatusCode);
    }

    [Fact]
    public async Task Backup_needs_device_control_confirm_and_the_password()
    {
        var requests = _sim.RequestsReceived;
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4503/backup", new { password = Password, confirm = true })).StatusCode);
        Assert.Equal(requests, _sim.RequestsReceived);

        await RestartAsync(ApiLevel.DeviceControl);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4503/backup", new { password = Password })).StatusCode);
        Assert.Equal(requests, _sim.RequestsReceived);

        var wrong = await JobAsync(await _http.PostAsJsonAsync("devices/4503/backup", new { password = "wrong", confirm = true }));
        Assert.Equal("failed", wrong.GetProperty("state").GetString());
        Assert.Contains("password", wrong.GetProperty("error").GetString()!, StringComparison.OrdinalIgnoreCase);

        var job = await JobAsync(await _http.PostAsJsonAsync("devices/4503/backup", new { password = Password, confirm = true }));
        Assert.Equal("succeeded", job.GetProperty("state").GetString());
        var backup = job.GetProperty("result");
        Assert.Equal(4503u, backup.GetProperty("device").GetUInt32());
        var saved = backup.GetProperty("files").EnumerateArray().ToList();
        Assert.Equal(["file:1", "file:2"], saved.Select(f => f.GetProperty("object").GetString()));
        Assert.Equal((await GetAsync("devices/4503/files/file:2")).GetProperty("data").GetString(), saved[1].GetProperty("data").GetString());

        // The result is the file bactb backup saves, and the device is out of backup mode again.
        var asFile = System.Text.Json.JsonSerializer.Deserialize<DeviceBackup>(backup.GetRawText(), DeviceBackup.Json)!;
        Assert.Equal(2, asFile.Files.Count);
        Assert.Equal(0, (await GetAsync("devices/4503/objects/device:4503/properties/backup-and-restore-state")).GetProperty("values")[0].GetProperty("value").GetInt32()); // idle

        var audit = File.ReadAllText(_auditPath);
        Assert.Contains("back up device 4503", audit, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, audit, StringComparison.Ordinal);
        Assert.DoesNotContain("wrong", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Mcp_tools_list_read_and_back_up()
    {
        await RestartAsync(ApiLevel.DeviceControl);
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

        var (init, _) = await RpcAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"files","version":"1"} } }""", null);
        var session = init.Headers.GetValues("Mcp-Session-Id").First();
        var (_, list) = await RpcAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session);
        var tools = list.GetProperty("result").GetProperty("tools").EnumerateArray().ToDictionary(t => t.GetProperty("name").GetString()!);
        foreach (var name in ReadTools)
        {
            Assert.True(tools[name].GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
        }

        async Task<string> CallAsync(string tool, object arguments)
        {
            var (_, answer) = await RpcAsync(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = tool, arguments } }), session);
            var result = answer.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean(), result.GetRawText());
            return result.GetProperty("content")[0].GetProperty("text").GetString()!;
        }

        Assert.False(tools["backup_device"].GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
        Assert.Contains("file,2", await CallAsync("list_files", new { device = 4503 }), StringComparison.Ordinal);
        Assert.Contains("\"text\"", await CallAsync("read_file", new { device = 4503, @object = "file:2" }), StringComparison.Ordinal);
        var job = JsonElement.Parse(await CallAsync("backup_device", new { device = 4503, password = Password, confirm = true }));
        Assert.Equal("backup", job.GetProperty("kind").GetString());
    }
}
