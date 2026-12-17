using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Audit logs through the API and MCP (M12c) against a simulated device with an Audit Log on loopback: finding the
/// logs, AuditLogQuery by target and by source with filters and paging, listening for notifications (job and
/// "audit" events), all at the read level.
/// </summary>
public sealed class ApiAuditTests : IAsyncLifetime
{
    private const string Token = "audit-token-0123456789-abcdef";
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly string[] Write = ["write"];
    private static readonly string[] Delete = ["delete"];
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-audit-{Guid.NewGuid():N}.jsonl");
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private int _simUdp;
    private int _clientUdp;
    private byte[] _clientMac = null!;
    private readonly List<string> _log = [];

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        var profile = SimProfile.FromCounts("av:2,al:1", new SimDeviceOptions { Instance = 4401, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _clientMac = bip.LocalMac;
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Read, Audit = new AuditFile(_auditPath) }, m => { lock (_log) { _log.Add(m); } });
        _http = PoolHandler.Client(_server.Url, Token, "audit-test");
        var job = await JobAsync(await _http.PostAsJsonAsync("discover", new { seconds = 0.5, address = $"127.0.0.1:{_simUdp}" }));
        Assert.Equal("succeeded", job.GetProperty("state").GetString());

        // Changes made by this session's client (not through the API, which is read only here): two writes that
        // work and one the device refuses.
        var client = _session.ConnectedClient;
        var sim = new BacnetAddress(simPort.LocalMac);
        await client.WritePropertyAsync(sim, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(42.5f)], 8);
        await client.WritePropertyAsync(sim, new ObjectIdentifier(ObjectType.AnalogValue, 2), PropertyIdentifier.PresentValue, [BacnetValue.Real(7f)], 9);
        await Assert.ThrowsAsync<BacnetServiceException>(() => client.WritePropertyAsync(sim, Av1, PropertyIdentifier.ObjectType, [BacnetValue.Enumerated(3)], null));
        var until = DateTime.UtcNow.AddSeconds(5);
        while (_sim.AuditRecords.Count < 3 && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        Assert.Equal(3, _sim.AuditRecords.Count);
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

    private async Task<JsonElement> QueryAsync(object body)
    {
        var response = await _http.PostAsJsonAsync("devices/4401/audit-logs/query", body);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await JsonAsync(response);
    }

    private static List<JsonElement> Records(JsonElement answer) => [.. answer.GetProperty("records").EnumerateArray()];

    [Fact]
    public async Task The_read_level_finds_the_log_and_queries_it_by_target_and_source_with_filters_and_paging()
    {
        var logs = await JsonAsync(await _http.GetAsync("devices/4401/audit-logs"));
        var log = Assert.Single(logs.EnumerateArray());
        Assert.Equal("audit-log,1", log.GetProperty("id").GetString());
        Assert.Equal("AL-1", log.GetProperty("name").GetString());

        // Everything, oldest first: the refused write is marked.
        var all = await QueryAsync(new { });
        Assert.Equal("audit-log,1", all.GetProperty("log").GetString());
        Assert.True(all.GetProperty("complete").GetBoolean());
        Assert.False(all.TryGetProperty("next", out _));
        var records = Records(all);
        Assert.Equal(3, records.Count);
        Assert.All(records, r => Assert.Equal("write", r.GetProperty("operation").GetString()));
        Assert.Equal([false, false, true], records.Select(r => r.GetProperty("failed").GetBoolean()));
        Assert.Equal("analog-value,1 present-value @8", records[0].GetProperty("target").GetString());
        Assert.Equal("42.5", records[0].GetProperty("value").GetString());
        Assert.StartsWith("failed", records[2].GetProperty("result").GetString(), StringComparison.Ordinal);

        // Filters: object, operations as a list or text, successful only, priority.
        Assert.Single(Records(await QueryAsync(new { @object = "av:1", operations = Write, successful = true })));
        Assert.Equal(2, Records(await QueryAsync(new { operations = "write, create", successful = true })).Count);
        Assert.Empty(Records(await QueryAsync(new { operations = Delete })));
        Assert.Equal("analog-value,2 present-value @9", Assert.Single(Records(await QueryAsync(new { priority = 9, log = "al:1" }))).GetProperty("target").GetString());

        // Paging: one at a time, carrying on from next.
        var first = await QueryAsync(new { count = 1 });
        Assert.False(first.GetProperty("complete").GetBoolean());
        var next = first.GetProperty("next").GetUInt64();
        Assert.Equal(Records(first)[0].GetProperty("sequence").GetUInt64() + 1, next);
        var rest = await QueryAsync(new { start = next, count = 5 });
        Assert.True(rest.GetProperty("complete").GetBoolean());
        Assert.Equal(2, Records(rest).Count);

        // By source: this client's address asked for all three; another address for none.
        Assert.Equal(3, Records(await QueryAsync(new { sourceAddress = $"127.0.0.1:{_clientUdp}" })).Count);
        Assert.Empty(Records(await QueryAsync(new { sourceAddress = $"127.0.0.1:{_simUdp}" })));

        // Mistakes are 400s with a reason; a device without a log is a 404.
        foreach (var bad in new object[]
        {
            new { priority = 0 },
            new { count = 0 },
            new { count = 1001 },
            new { log = "av:1" },
            new { operations = new[] { "sneeze" } },
            new { operations = 3 },
            new { sourceDevice = 5, property = "pv" },
        })
        {
            var response = await _http.PostAsJsonAsync("devices/4401/audit-logs/query", bad);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        Assert.Equal(HttpStatusCode.NotFound, (await _http.PostAsJsonAsync("devices/999/audit-logs/query", new { })).StatusCode);

        // Reading is not a change: nothing reaches the API's own audit file, and the device logged no more.
        Assert.False(File.Exists(_auditPath) && File.ReadAllLines(_auditPath).Any(l => l.Contains("audit-logs", StringComparison.Ordinal)));
        Assert.Equal(3, _sim.AuditRecords.Count);
    }

    [Fact]
    public async Task Listening_hears_notifications_as_a_job_and_as_audit_events()
    {
        using var events = PoolHandler.Client(_server!.Url, Token, "audit-events");
        events.Timeout = Timeout.InfiniteTimeSpan;
        using var stream = await events.GetStreamAsync("events");
        using var reader = new StreamReader(stream, Encoding.UTF8);

        var accepted = await _http.PostAsJsonAsync("audit-notifications/listen", new { seconds = 2 });
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("audit-notifications/listen", new { seconds = 1 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("audit-notifications/listen", new { seconds = 61 })).StatusCode);

        var otherUdp = LoopbackDevice.FreePort();
        await using var other = new BacnetClient(new NetworkLayer(await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = otherUdp, ReuseAddress = false })),
            new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(500), Retries = 1 });
        var me = new BacnetAddress(_clientMac);
        var note = new AuditNotification(BacnetRecipient.OfDevice(new ObjectIdentifier(ObjectType.Device, 5)), AuditOperation.Write, BacnetRecipient.OfDevice(new ObjectIdentifier(ObjectType.Device, 77)))
        {
            TargetObject = Av1, SourceComment = BacnetCharacterString.Utf8("from the BMS"),
        };
        await Task.Delay(200);
        await other.SendUnconfirmedAsync(me, UnconfirmedService.UnconfirmedAuditNotification, new AuditNotificationRequest([note]));
        await other.SendConfirmedAsync(me, ConfirmedService.ConfirmedAuditNotification, ServiceCodec.Encode(new AuditNotificationRequest([note with { Operation = AuditOperation.Create }])));

        var job = await JobAsync(accepted);
        Assert.Equal("succeeded", job.GetProperty("state").GetString());
        var heard = job.GetProperty("result").EnumerateArray().ToList();
        Assert.Equal(["write", "create"], heard.Select(h => h.GetProperty("operation").GetString()));
        Assert.Equal([false, true], heard.Select(h => h.GetProperty("confirmed").GetBoolean()));
        Assert.Equal($"127.0.0.1:{otherUdp}", heard[0].GetProperty("from").GetString());
        Assert.Equal("from the BMS", heard[0].GetProperty("comment").GetString());

        // The same two came as "audit" events.
        var types = new List<string>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        while (types.Count(t => t == "audit") < 2 && await reader.ReadLineAsync(cts.Token) is { } line)
        {
            if (line.StartsWith("event: ", StringComparison.Ordinal))
            {
                types.Add(line["event: ".Length..]);
            }
        }

        Assert.Equal(2, types.Count(t => t == "audit"));

        // Listening is logged (it acknowledges what it hears), like Who-Am-I.
        lock (_log)
        {
            Assert.Contains(_log, l => l.Contains("listen for audit notifications, 2 s", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Mcp_tools_query_the_log_at_the_read_level()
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

        var (init, _) = await RpcAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"audit","version":"1"} } }""", null);
        var session = init.Headers.GetValues("Mcp-Session-Id").First();
        var (_, list) = await RpcAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session);
        var tools = list.GetProperty("result").GetProperty("tools").EnumerateArray().ToDictionary(t => t.GetProperty("name").GetString()!);
        foreach (var name in new[] { "list_audit_logs", "query_audit_log", "listen_audit_notifications" })
        {
            Assert.True(tools[name].GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
        }

        string Call(string tool, object arguments) => JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = tool, arguments } });
        var (_, answer) = await RpcAsync(Call("query_audit_log", new { device = 4401, @object = "av:1", operations = Write, successful = true }), session);
        var result = answer.GetProperty("result");
        Assert.False(result.GetProperty("isError").GetBoolean());
        var query = JsonElement.Parse(result.GetProperty("content")[0].GetProperty("text").GetString()!);
        Assert.Equal("42.5", Assert.Single(query.GetProperty("records").EnumerateArray()).GetProperty("value").GetString());

        var (_, bySource) = await RpcAsync(Call("query_audit_log", new { device = 4401, source_address = $"127.0.0.1:{_clientUdp}", count = 2 }), session);
        var page = JsonElement.Parse(bySource.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!);
        Assert.Equal(2, page.GetProperty("records").GetArrayLength());
        Assert.False(page.GetProperty("complete").GetBoolean());

        var (_, logs) = await RpcAsync(Call("list_audit_logs", new { device = 4401 }), session);
        Assert.Contains("audit-log,1", logs.GetProperty("result").GetProperty("content")[0].GetProperty("text").GetString()!, StringComparison.Ordinal);
    }
}
