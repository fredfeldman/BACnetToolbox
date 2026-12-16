using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Device management through the API (M11c) against simulated devices on loopback: read-level Who-Has, ReadRange
/// and Who-Am-I; write-level time sync, CreateObject and text messages; device-control DeleteObject, You-Are and
/// broadcasts, each with its level, "confirm" and the audit file.
/// </summary>
public sealed class ApiManageTests : IAsyncLifetime
{
    private const string Token = "manage-token-0123456789-abcdef";
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-manage-{Guid.NewGuid():N}.jsonl");
    private SimulatedDevice _sim = null!;
    private SimulatedDevice? _newDevice;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private int _simUdp;
    private int _clientUdp;

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        var profile = SimProfile.FromCounts("av:2,tl:1", new SimDeviceOptions { Instance = 4301, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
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
        if (_newDevice is not null)
        {
            await _newDevice.DisposeAsync();
        }

        File.Delete(_auditPath);
    }

    private async Task StartAsync(ApiLevel level)
    {
        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = level, Audit = new AuditFile(_auditPath) }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "manage-test");
        var job = await JobAsync(await _http.PostAsJsonAsync("discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" }));
        Assert.Equal("succeeded", job.GetProperty("state").GetString());
        Assert.Contains(_session.Devices, d => d.Instance == 4301);
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    /// <summary>Waits for the job a 202 answer names.</summary>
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

    private List<(string Level, string Action, string Outcome)> Audit() => File.Exists(_auditPath)
        ? [.. File.ReadAllLines(_auditPath).Select(l => JsonElement.Parse(l)).Select(a => (a.GetProperty("level").GetString()!, a.GetProperty("action").GetString()!, a.GetProperty("outcome").GetString()!))]
        : [];

    private async Task<List<string>> ObjectsAsync() =>
        [.. (await JsonAsync(await _http.GetAsync("devices/4301/objects?names=false"))).EnumerateArray().Select(o => o.GetProperty("id").GetString()!)];

    private static async Task WaitUntilAsync(Func<bool> condition)
    {
        var until = DateTime.UtcNow.AddSeconds(5);
        while (!condition() && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        Assert.True(condition());
    }

    [Fact]
    public async Task The_read_level_finds_objects_and_reads_ranges_but_changes_nothing()
    {
        await StartAsync(ApiLevel.Read);

        var byName = await JobAsync(await _http.PostAsJsonAsync("who-has", new { name = "AV-2", seconds = 0.5 }));
        var found = Assert.Single(byName.GetProperty("result").EnumerateArray());
        Assert.Equal((4301u, "analog-value,2"), (found.GetProperty("device").GetUInt32(), found.GetProperty("object").GetString()));
        var byId = await JobAsync(await _http.PostAsJsonAsync("who-has", new { @object = "av:1", seconds = 0.5, address = $"127.0.0.1:{_simUdp}" }));
        Assert.Equal("AV-1", Assert.Single(byId.GetProperty("result").EnumerateArray()).GetProperty("name").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("who-has", new { @object = "av:1", name = "AV-1" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("who-has", new { name = "AV-1", low = 5 })).StatusCode);

        var whole = await _http.GetAsync("devices/4301/objects/tl:1/properties/log-buffer/range");
        Assert.True(whole.IsSuccessStatusCode, await whole.Content.ReadAsStringAsync());
        var range = await JsonAsync(whole);
        Assert.Equal("log-buffer", range.GetProperty("property").GetString());
        Assert.Equal(range.GetProperty("itemCount").GetInt32(), range.GetProperty("items").GetArrayLength());
        if (range.GetProperty("itemCount").GetInt32() > 0)
        {
            Assert.Equal("BACnetLogRecord", range.GetProperty("items")[0].GetProperty("type").GetString());
        }
        Assert.True((await _http.GetAsync("devices/4301/objects/tl:1/properties/log-buffer/range?position=1&count=5")).IsSuccessStatusCode);
        Assert.True((await _http.GetAsync("devices/4301/objects/tl:1/properties/log-buffer/range?time=2020-01-01T00:00:00&count=5")).IsSuccessStatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4301/objects/tl:1/properties/log-buffer/range?position=1&sequence=2")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4301/objects/tl:1/properties/log-buffer/range?position=1&count=0")).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4301/time-sync", new { time = "2030-01-02T03:04:05" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4301/objects", new { type = "analog-value", name = "X" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4301/text-message", new { message = "hi" })).StatusCode);
        var delete = await _http.DeleteAsync("devices/4301/objects/av:1?confirm=true");
        Assert.Equal(HttpStatusCode.Forbidden, delete.StatusCode);
        Assert.Contains("--allow-device-control", (await JsonAsync(delete)).GetProperty("error").GetString(), StringComparison.Ordinal);
        Assert.Empty(_sim.TextMessages);
        Assert.Equal(4, (await ObjectsAsync()).Count); // device, av:1, av:2, tl:1
        Assert.Equal(4, Audit().Count(a => a.Outcome == "refused: level"));
    }

    [Fact]
    public async Task The_write_level_sets_the_clock_creates_objects_and_sends_text()
    {
        await StartAsync(ApiLevel.Write);

        var t = await _http.PostAsJsonAsync("devices/4301/time-sync", new { time = "2030-01-02T03:04:05" });
        Assert.True(t.IsSuccessStatusCode, await t.Content.ReadAsStringAsync());
        await WaitUntilAsync(() => Math.Abs((_sim.Now - new DateTime(2030, 1, 2, 3, 4, 5)).TotalSeconds) < 5);
        Assert.True((await _http.PostAsJsonAsync("devices/4301/time-sync", new { time = "2031-06-07T08:09:10Z", utc = true })).IsSuccessStatusCode);
        await WaitUntilAsync(() => Math.Abs((_sim.Now - new DateTime(2031, 6, 7, 8, 9, 10, DateTimeKind.Utc).ToLocalTime()).TotalSeconds) < 5);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4301/time-sync", new { time = "tomorrow" })).StatusCode);

        var c = await _http.PostAsJsonAsync("devices/4301/objects", new { type = "analog-value", name = "Spare setpoint", values = new Dictionary<string, object> { ["units"] = "degrees-fahrenheit", ["present-value"] = 19.5 } });
        Assert.Equal(HttpStatusCode.Created, c.StatusCode);
        var created = await JsonAsync(c);
        Assert.Equal("Spare setpoint", created.GetProperty("name").GetString());
        var id = created.GetProperty("id").GetString()!;
        Assert.Contains(id, await ObjectsAsync());
        var pv = await JsonAsync(await _http.GetAsync($"devices/4301/objects/{id}/properties/present-value"));
        Assert.Equal(19.5f, pv.GetProperty("values")[0].GetProperty("value").GetSingle());
        var units = await JsonAsync(await _http.GetAsync($"devices/4301/objects/{id}/properties/units"));
        Assert.StartsWith("degrees-fahrenheit", units.GetProperty("values")[0].GetProperty("text").GetString(), StringComparison.Ordinal);

        // The CLI's text form, and an instance of its own.
        var text = await _http.PostAsJsonAsync("devices/4301/objects", new { type = "bv", instance = 7, values = "object-name=Pump on; pv=active" });
        Assert.Equal(HttpStatusCode.Created, text.StatusCode);
        Assert.Equal("binary-value,7", (await JsonAsync(text)).GetProperty("id").GetString());

        // The device's refusals and bad input.
        var twice = await _http.PostAsJsonAsync("devices/4301/objects", new { type = "bv", instance = 7 });
        Assert.Equal(HttpStatusCode.BadGateway, twice.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4301/objects", new { type = "device" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4301/objects", new { type = "av:3" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4301/objects", new { type = "av", name = "A", values = new Dictionary<string, object> { ["object-name"] = "B" } })).StatusCode);

        var m = await _http.PostAsJsonAsync("devices/4301/text-message", new { message = "Filter change due", urgent = true, @class = 3 });
        Assert.True(m.IsSuccessStatusCode, await m.Content.ReadAsStringAsync());
        Assert.True((await _http.PostAsJsonAsync("devices/4301/text-message", new { message = "FYI", @class = "maintenance", confirmed = false })).IsSuccessStatusCode);
        await WaitUntilAsync(() => _sim.TextMessages.Count == 2);
        Assert.Equal("Filter change due", _sim.TextMessages[0].Message);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4301/text-message", new { message = " " })).StatusCode);

        // Deleting and broadcasting need device control.
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.DeleteAsync($"devices/4301/objects/{id}?confirm=true")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("time-sync", new { confirm = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("text-message", new { message = "all", confirm = true })).StatusCode);
        Assert.Contains(id, await ObjectsAsync());

        var audit = Audit();
        Assert.Contains(audit, a => a.Outcome == "ok" && a.Action.Contains("CreateObject a new analog-value with object-name = \"Spare setpoint\", units = degrees-fahrenheit (64), present-value = 19.5", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Outcome == "ok" && a.Action.Contains("TimeSynchronization 2030-01-02 03:04:05 to device 4301", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Outcome.StartsWith("failed:", StringComparison.Ordinal) && a.Action.Contains("binary-value,7", StringComparison.Ordinal));
        Assert.Equal(3, audit.Count(a => a.Outcome == "refused: level"));
    }

    [Fact]
    public async Task Device_control_deletes_assigns_instances_and_broadcasts_with_confirm()
    {
        await StartAsync(ApiLevel.DeviceControl);

        var id = (await JsonAsync(await _http.PostAsJsonAsync("devices/4301/objects", new { type = "av" }))).GetProperty("id").GetString()!;
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.DeleteAsync($"devices/4301/objects/{id}")).StatusCode);
        Assert.Contains(id, await ObjectsAsync());
        var d = await _http.DeleteAsync($"devices/4301/objects/{id}?confirm=true");
        Assert.True(d.IsSuccessStatusCode, await d.Content.ReadAsStringAsync());
        Assert.DoesNotContain(id, await ObjectsAsync());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.DeleteAsync("devices/4301/objects/device:4301?confirm=true")).StatusCode);
        Assert.Equal(HttpStatusCode.BadGateway, (await _http.DeleteAsync("devices/4301/objects/av:1?confirm=true")).StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("time-sync", new { time = "2032-02-03T04:05:06" })).StatusCode);
        var all = await _http.PostAsJsonAsync("time-sync", new { time = "2032-02-03T04:05:06", confirm = true });
        Assert.True(all.IsSuccessStatusCode, await all.Content.ReadAsStringAsync());
        Assert.Equal("every device (global broadcast)", (await JsonAsync(all)).GetProperty("to").GetString());
        await WaitUntilAsync(() => Math.Abs((_sim.Now - new DateTime(2032, 2, 3, 4, 5, 6)).TotalSeconds) < 5);
        Assert.True((await _http.PostAsJsonAsync("text-message", new { message = "Fire drill at 10:00", confirm = true })).IsSuccessStatusCode);
        await WaitUntilAsync(() => _sim.TextMessages.Count == 1);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("text-message", new { message = "x", network = 0, confirm = true })).StatusCode);

        // A device without an instance: heard by Who-Am-I, given one by You-Are.
        var newUdp = LoopbackDevice.FreePort();
        var newPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = newUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        var profile = SimProfile.FromCounts("av:1", new SimDeviceOptions
        {
            Instance = 4002, Unconfigured = true, SerialNumber = "SN-API-1", ModelName = "Box", VendorId = 999,
            WhoAmIInterval = TimeSpan.FromMilliseconds(200), Seed = 2,
        });
        var (objs, _) = profile.Build();
        _newDevice = new SimulatedDevice(new NetworkLayer(newPort), profile.Device, objs);
        await _newDevice.StartAsync();

        var heard = await JobAsync(await _http.PostAsJsonAsync("who-am-i", new { seconds = 1 }));
        var row = Assert.Single(heard.GetProperty("result").EnumerateArray());
        Assert.Equal(("SN-API-1", "Box", 999), (row.GetProperty("serial").GetString(), row.GetProperty("model").GetString(), row.GetProperty("vendorId").GetInt32()));

        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("you-are", new { serial = "SN-OTHER", instance = 4302, confirm = true })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("you-are", new { serial = "SN-API-1", instance = 4302 })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("you-are", new { serial = "SN-API-1", instance = 4301, confirm = true })).StatusCode);
        Assert.True(_newDevice.IsUnconfigured);

        var y = await _http.PostAsJsonAsync("you-are", new { serial = "SN-API-1", instance = 4302, confirm = true });
        Assert.True(y.IsSuccessStatusCode, await y.Content.ReadAsStringAsync());
        Assert.True((await JsonAsync(y)).GetProperty("answered").GetBoolean());
        Assert.False(_newDevice.IsUnconfigured);
        Assert.Contains(_session.Devices, dev => dev.Instance == 4302);

        var audit = Audit();
        Assert.Equal(3, audit.Count(a => a.Outcome == "refused: not confirmed"));
        Assert.Contains(audit, a => a.Level == "device-control" && a.Outcome == "ok" && a.Action.StartsWith("You-Are device 4302", StringComparison.Ordinal));
        Assert.Contains(audit, a => a.Level == "device-control" && a.Outcome == "ok" && a.Action.Contains($"DeleteObject {id}", StringComparison.Ordinal));
        Assert.DoesNotContain(audit, a => a.Action.Contains(Token, StringComparison.Ordinal));
    }

    [Fact]
    public void Time_text_without_an_offset_is_sent_as_written_and_with_one_is_converted()
    {
        Assert.Equal(new DateTime(2030, 1, 2, 3, 4, 5), ManageEndpoints.Time("2030-01-02T03:04:05", utc: false));
        Assert.Equal(new DateTime(2030, 1, 2, 3, 4, 5), ManageEndpoints.Time("2030-01-02T03:04:05", utc: true));
        Assert.Equal(DateTimeKind.Utc, ManageEndpoints.Time("2030-01-02T03:04:05", utc: true).Kind);
        Assert.Equal(new DateTime(2030, 1, 2, 3, 4, 5, DateTimeKind.Utc).ToLocalTime(), ManageEndpoints.Time("2030-01-02T03:04:05Z", utc: false));
        Assert.Equal(new DateTime(2030, 1, 2, 1, 4, 5), ManageEndpoints.Time("2030-01-02T03:04:05+02:00", utc: true));
        Assert.Throws<FormatException>(() => ManageEndpoints.Time("soon", utc: false));
    }
}
