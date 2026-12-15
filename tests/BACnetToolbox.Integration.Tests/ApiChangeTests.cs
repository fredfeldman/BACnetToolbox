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
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The API's write and device-control levels (M10d) against a simulated device on loopback: level checks,
/// "confirm": true, the person at the app refusing, and the audit file (never a password or the token).
/// </summary>
public sealed class ApiChangeTests : IAsyncLifetime
{
    private const string Token = "change-token-0123456789-abcdef";
    private const string SimPassword = "sim-pass-1";
    private readonly List<string> _log = [];
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-audit-{Guid.NewGuid():N}.jsonl");
    private readonly List<ApiChange> _asked = [];
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private int _simUdp;

    /// <summary>What the approver answers (null: no approver, as in bactb serve).</summary>
    private Func<ApiChange, bool>? _answer;

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, clientUdp) });
        var profile = SimProfile.FromCounts("av:2,bo:1", new SimDeviceOptions { Instance = 4101, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1, Password = SimPassword });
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

                return Task.FromResult(_answer!(change));
            }
            : null,
        }, m => { lock (_log) { _log.Add(m); } });
        _http = PoolHandler.Client(_server.Url, Token, "change-test");

        var r = await _http.PostAsJsonAsync("discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" });
        var id = (await JsonAsync(r)).GetProperty("id").GetString();
        var until = DateTime.UtcNow.AddSeconds(10);
        while ((await JsonAsync(await _http.GetAsync($"jobs/{id}"))).GetProperty("state").GetString() == "running" && DateTime.UtcNow < until)
        {
            await Task.Delay(50);
        }

        Assert.Contains(_session.Devices, d => d.Instance == 4101);
    }

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response) => JsonElement.Parse(await response.Content.ReadAsStringAsync());

    private async Task<float> PresentValueAsync(string obj)
    {
        var p = await JsonAsync(await _http.GetAsync($"devices/4101/objects/{obj}/properties/present-value"));
        return p.GetProperty("values")[0].GetProperty("value").GetSingle();
    }

    private List<JsonElement> Audit() => File.Exists(_auditPath) ? [.. File.ReadAllLines(_auditPath).Select(l => JsonElement.Parse(l))] : [];

    private string Everything()
    {
        lock (_log)
        {
            return string.Join("\n", _log) + "\n" + (File.Exists(_auditPath) ? File.ReadAllText(_auditPath) : "");
        }
    }

    [Fact]
    public async Task The_read_level_refuses_changes_and_records_the_refusal()
    {
        await StartAsync(ApiLevel.Read);
        var before = await PresentValueAsync("av:1");
        var r = await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { value = 42.5, priority = 8 });
        Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
        Assert.Contains("--allow-writes", (await JsonAsync(r)).GetProperty("error").GetString(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("subscriptions", new { device = 4101, @object = "av:1" })).StatusCode);
        var dcc = await _http.PostAsJsonAsync("devices/4101/communication-control", new { state = "disable", minutes = 1, confirm = true });
        Assert.Contains("--allow-device-control", (await JsonAsync(dcc)).GetProperty("error").GetString(), StringComparison.Ordinal);
        Assert.Equal(before, await PresentValueAsync("av:1"));

        var audit = Audit();
        Assert.Equal(3, audit.Count);
        Assert.All(audit, a => Assert.Equal("refused: level", a.GetProperty("outcome").GetString()));
        Assert.Equal("change-test", audit[0].GetProperty("client").GetString());
        Assert.Equal("127.0.0.1", audit[0].GetProperty("address").GetString());
        Assert.Contains("write analog-value,1 present-value = 42.5 at priority 8 on device 4101", audit[0].GetProperty("action").GetString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_write_level_writes_relinquishes_and_subscribes()
    {
        await StartAsync(ApiLevel.Write);
        var w = await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { value = 42.5, priority = 8 });
        Assert.True(w.IsSuccessStatusCode, await w.Content.ReadAsStringAsync());
        var written = await JsonAsync(w);
        Assert.Equal(8, written.GetProperty("priority").GetInt32());
        Assert.Equal("real", written.GetProperty("value").GetProperty("type").GetString());
        Assert.Equal(42.5f, await PresentValueAsync("av:1"));

        // {type, value} and the CLI's text form are accepted too.
        Assert.True((await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { value = new { type = "real", value = "7.25" }, priority = 9 })).IsSuccessStatusCode);
        Assert.True((await _http.PutAsJsonAsync("devices/4101/objects/bo:1/properties/present-value", new { value = "active", priority = 8 })).IsSuccessStatusCode);
        Assert.Equal(42.5f, await PresentValueAsync("av:1"));

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.DeleteAsync("devices/4101/objects/av:1/properties/present-value")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { value = 1, priority = 17 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { priority = 8 })).StatusCode);
        Assert.True((await _http.DeleteAsync("devices/4101/objects/av:1/properties/present-value?priority=8")).IsSuccessStatusCode);
        Assert.Equal(7.25f, await PresentValueAsync("av:1"));

        // A device's own refusal comes back as its BACnet error.
        var bad = await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/object-type", new { value = 3 });
        Assert.Equal(HttpStatusCode.BadGateway, bad.StatusCode);
        Assert.True((await JsonAsync(bad)).TryGetProperty("bacnet", out _));

        var s = await _http.PostAsJsonAsync("subscriptions", new { device = 4101, @object = "av:2", lifetime = 120 });
        Assert.Equal(HttpStatusCode.Created, s.StatusCode);
        var sub = await JsonAsync(s);
        var id = sub.GetProperty("id").GetUInt32();
        Assert.Equal(id, Assert.Single((await JsonAsync(await _http.GetAsync("subscriptions"))).EnumerateArray()).GetProperty("id").GetUInt32());
        Assert.Equal(HttpStatusCode.NotFound, (await _http.DeleteAsync($"subscriptions/{id + 1000}")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await _http.DeleteAsync($"subscriptions/{id}")).StatusCode);
        Assert.Empty((await JsonAsync(await _http.GetAsync("subscriptions"))).EnumerateArray());

        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4101/reinitialize", new { state = "warmstart", confirm = true })).StatusCode);

        var outcomes = Audit().Select(a => (a.GetProperty("level").GetString(), a.GetProperty("outcome").GetString())).ToList();
        Assert.Equal(6, outcomes.Count(o => o == ("write", "ok")));
        Assert.Contains(outcomes, o => o.Item2!.StartsWith("failed:", StringComparison.Ordinal));
        Assert.Contains(outcomes, o => o == ("device-control", "refused: level"));
        Assert.DoesNotContain(Token, Everything(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Device_control_needs_confirm_and_minutes_and_keeps_passwords_out()
    {
        await StartAsync(ApiLevel.DeviceControl);
        const string Dcc = "devices/4101/communication-control";
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync(Dcc, new { state = "disable", minutes = 1, password = SimPassword })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync(Dcc, new { state = "disable", password = SimPassword, confirm = true })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync(Dcc, new { state = "sleep", minutes = 1, confirm = true })).StatusCode);
        Assert.Equal(EnableDisable.Enable, _sim.Communication);

        var wrong = await _http.PostAsJsonAsync(Dcc, new { state = "disable", minutes = 1, password = "not-it", confirm = true });
        Assert.Equal(HttpStatusCode.BadGateway, wrong.StatusCode);
        Assert.Equal(EnableDisable.Enable, _sim.Communication);

        var ok = await _http.PostAsJsonAsync(Dcc, new { state = "disable", minutes = 1, password = SimPassword, confirm = true });
        Assert.True(ok.IsSuccessStatusCode, await ok.Content.ReadAsStringAsync());
        Assert.Equal(EnableDisable.Disable, _sim.Communication);
        Assert.True((await _http.PostAsJsonAsync(Dcc, new { state = "enable", password = SimPassword, confirm = true })).IsSuccessStatusCode);
        Assert.Equal(EnableDisable.Enable, _sim.Communication);

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4101/reinitialize", new { state = "start-restore", password = SimPassword, confirm = true })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4101/reinitialize", new { state = "warmstart", password = SimPassword })).StatusCode);

        var audit = Audit();
        Assert.Contains(audit, a => a.GetProperty("outcome").GetString() == "refused: not confirmed");
        Assert.Contains(audit, a => a.GetProperty("action").GetString()!.Contains("(with a password)", StringComparison.Ordinal) && a.GetProperty("outcome").GetString()!.StartsWith("failed:", StringComparison.Ordinal));
        Assert.Equal(2, audit.Count(a => a.GetProperty("outcome").GetString() == "ok"));
        var all = Everything();
        Assert.DoesNotContain(SimPassword, all, StringComparison.Ordinal);
        Assert.DoesNotContain("not-it", all, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, all, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_person_at_the_app_is_asked_and_can_refuse()
    {
        _answer = c => !c.Action.Contains("42.5", StringComparison.Ordinal);
        await StartAsync(ApiLevel.Write, withApprover: true);
        Assert.Empty(_asked);

        var refused = await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { value = 42.5, priority = 8 });
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Contains("Refused by the person at the app", (await JsonAsync(refused)).GetProperty("error").GetString(), StringComparison.Ordinal);
        Assert.NotEqual(42.5f, await PresentValueAsync("av:1"));

        Assert.True((await _http.PutAsJsonAsync("devices/4101/objects/av:1/properties/present-value", new { value = 3.5, priority = 8 })).IsSuccessStatusCode);
        Assert.Equal(3.5f, await PresentValueAsync("av:1"));

        // Reads and the level's own refusals never ask.
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4101/reinitialize", new { state = "warmstart", confirm = true })).StatusCode);
        Assert.Equal(2, _asked.Count);
        Assert.All(_asked, c => Assert.Equal(("change-test", ApiLevel.Write), (c.Client, c.Level)));
        Assert.Contains(Audit(), a => a.GetProperty("outcome").GetString() == "refused by the person at the app");
    }

    [Fact]
    public async Task Changes_need_an_audit_file()
    {
        var e = await Assert.ThrowsAsync<ArgumentException>(() => ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Write }, _ => { }));
        Assert.Contains("audit", e.Message, StringComparison.Ordinal);
    }
}
