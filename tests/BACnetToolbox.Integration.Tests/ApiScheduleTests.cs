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
/// Schedules, calendars and trend logs through the API and MCP (M14a) against a simulated device on loopback: the
/// simulator's office-hours schedule and holiday calendar, and a trend log read as JSON and CSV.
/// </summary>
public sealed class ApiScheduleTests : IAsyncLifetime
{
    private const string Token = "schedule-token-0123456789-abcdef";
    private static readonly ObjectIdentifier Tl1 = new(ObjectType.TrendLog, 1);
    private static readonly string[] WriteTools = ["set_weekly_schedule", "set_schedule_exceptions", "set_calendar_dates"];
    private static readonly string[] ReversedDays = ["sunday", "saturday", "friday", "thursday", "wednesday", "tuesday", "monday"];
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private BacnetAddress _simAddress = null!;
    private int _simUdp;
    private int _clientUdp;
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-schedules-{Guid.NewGuid():N}.jsonl");

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        _simAddress = new BacnetAddress(simPort.LocalMac);
        var profile = SimProfile.FromCounts("av:1,bv:1,tl:1,sch:1,cal:1", new SimDeviceOptions { Instance = 4502, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Read }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "schedule-test");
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
        _http = PoolHandler.Client(_server.Url, Token, "schedule-test");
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
    public async Task A_schedule_reads_as_days_and_exceptions_and_a_calendar_as_dates()
    {
        var s = await GetAsync("devices/4502/schedules/sch:1");
        Assert.Equal("schedule,1", s.GetProperty("object").GetString());
        Assert.Equal("enumerated", s.GetProperty("valueType").GetString());
        var week = s.GetProperty("weekly").EnumerateArray().ToList();
        Assert.Equal(["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"], week.Select(d => d.GetProperty("day").GetString()));
        var monday = week[0].GetProperty("entries").EnumerateArray().ToList();
        Assert.Equal(["07:00", "18:00"], monday.Select(e => e.GetProperty("time").GetString()));
        Assert.Equal("enumerated", monday[0].GetProperty("value").GetProperty("type").GetString());
        Assert.Equal(1, monday[0].GetProperty("value").GetProperty("value").GetInt32());
        Assert.Empty(week[5].GetProperty("entries").EnumerateArray());
        var christmas = Assert.Single(s.GetProperty("exceptions").EnumerateArray());
        Assert.Equal(10, christmas.GetProperty("priority").GetInt32());
        Assert.Equal("*-12-25 (*)", christmas.GetProperty("date").GetString());
        Assert.Equal("00:00", Assert.Single(christmas.GetProperty("entries").EnumerateArray()).GetProperty("time").GetString());
        Assert.Equal("*-*-* (*)", s.GetProperty("effectivePeriod").GetProperty("from").GetString());
        Assert.Equal(0, s.GetProperty("default").GetProperty("value").GetInt32());

        var c = await GetAsync("devices/4502/calendars/cal:1");
        var dates = c.GetProperty("dates").EnumerateArray().ToList();
        Assert.Equal(["*-01-01 (*)", "*-12-25 (*)"], dates.Take(2).Select(d => d.GetProperty("date").GetString()));
        var memorial = dates[2].GetProperty("weekNDay");
        Assert.Equal((5, 6, 1), (memorial.GetProperty("month").GetInt32(), memorial.GetProperty("week").GetInt32(), memorial.GetProperty("day").GetInt32()));
        Assert.Contains(c.GetProperty("presentValue").ValueKind, new[] { JsonValueKind.True, JsonValueKind.False });

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4502/schedules/av:1")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4502/calendars/sch:1")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("devices/9999/schedules/sch:1")).StatusCode);
    }

    [Fact]
    public async Task A_trend_log_reads_as_json_or_csv_oldest_or_newest()
    {
        var tl = _sim.Find(Tl1)!;
        tl.Trend!.Interval = TimeSpan.FromMilliseconds(20);
        tl.Trend.NextSample = DateTime.Now;
        var until = DateTime.UtcNow.AddSeconds(5);
        while (tl.Trend.Records.Count < 30 && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        tl.Trend.Enabled = false;
        var all = await GetAsync("devices/4502/trend-logs/tl:1/records");
        var records = all.GetProperty("records").EnumerateArray().ToList();
        Assert.True(records.Count >= 30, $"{records.Count} records");
        Assert.Equal(records.Count, all.GetProperty("count").GetInt32());
        Assert.Matches(@"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d\d$", records[0].GetProperty("time").GetString()!);
        Assert.Equal("0000", records[0].GetProperty("statusFlags").GetString());

        var first = (await GetAsync("devices/4502/trend-logs/tl:1/records?count=5")).GetProperty("records").EnumerateArray().ToList();
        var last = (await GetAsync("devices/4502/trend-logs/tl:1/records?count=5&newest=true")).GetProperty("records").EnumerateArray().ToList();
        Assert.Equal(records.Take(5).Select(r => r.GetRawText()), first.Select(r => r.GetRawText()));
        Assert.Equal(records.TakeLast(5).Select(r => r.GetRawText()), last.Select(r => r.GetRawText()));

        var csv = await _http.GetAsync("devices/4502/trend-logs/tl:1/records?count=3&format=csv");
        Assert.Equal("text/csv", csv.Content.Headers.ContentType!.MediaType);
        var lines = (await csv.Content.ReadAsStringAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(4, lines.Length);
        Assert.StartsWith(records[0].GetProperty("time").GetString()!, lines[1], StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4502/trend-logs/tl:1/records?count=0")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4502/trend-logs/tl:1/records?format=xml")).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4502/trend-logs/sch:1/records")).StatusCode);
    }

    [Fact]
    public async Task Mcp_tools_read_schedules_calendars_and_trend_logs()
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

        var (init, _) = await RpcAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"schedules","version":"1"} } }""", null);
        var session = init.Headers.GetValues("Mcp-Session-Id").First();
        var (_, list) = await RpcAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session);
        var tools = list.GetProperty("result").GetProperty("tools").EnumerateArray().ToDictionary(t => t.GetProperty("name").GetString()!);
        foreach (var name in new[] { "get_schedule", "get_calendar", "get_trend_log" })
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

        Assert.Contains("18:00", await CallAsync("get_schedule", new { device = 4502, @object = "sch:1" }), StringComparison.Ordinal);
        Assert.Contains("weekNDay", await CallAsync("get_calendar", new { device = 4502, @object = "cal:1" }), StringComparison.Ordinal);
        var trend = JsonElement.Parse(await CallAsync("get_trend_log", new { device = 4502, @object = "tl:1", count = 2, newest = true }));
        Assert.Equal("trend-log,1", trend.GetProperty("object").GetString());
        Assert.True(trend.GetProperty("count").GetInt32() <= 2);
    }

    [Fact]
    public async Task The_read_level_refuses_schedule_and_calendar_writes_before_any_traffic()
    {
        var requests = _sim.RequestsReceived;
        await PutAsync("devices/4502/schedules/sch:1/weekly", """{"weekly":[]}""", HttpStatusCode.Forbidden);
        await PutAsync("devices/4502/schedules/sch:1/exceptions", """{"exceptions":[]}""", HttpStatusCode.Forbidden);
        await PutAsync("devices/4502/calendars/cal:1/dates", """{"dates":[]}""", HttpStatusCode.Forbidden);
        Assert.Equal(requests, _sim.RequestsReceived);
    }

    [Fact]
    public async Task The_write_level_replaces_the_week_and_the_exceptions()
    {
        await RestartAsync(ApiLevel.Write);

        // Read, change Monday, write back the same shape.
        var read = System.Text.Json.Nodes.JsonNode.Parse((await GetAsync("devices/4502/schedules/sch:1")).GetRawText())!;
        read["weekly"]![0]!["entries"] = System.Text.Json.Nodes.JsonNode.Parse("""[{"time":"17:30","value":"inactive"},{"time":"8:00","value":1}]""");
        var written = await PutAsync("devices/4502/schedules/sch:1/weekly", new System.Text.Json.Nodes.JsonObject { ["weekly"] = read["weekly"]!.DeepClone() }.ToJsonString());
        var monday = written.GetProperty("weekly")[0].GetProperty("entries").EnumerateArray().ToList();
        Assert.Equal(["08:00", "17:30"], monday.Select(e => e.GetProperty("time").GetString()));
        Assert.Equal([1, 0], monday.Select(e => e.GetProperty("value").GetProperty("value").GetInt32()));
        Assert.Equal(["07:00", "18:00"], written.GetProperty("weekly")[1].GetProperty("entries").EnumerateArray().Select(e => e.GetProperty("time").GetString()));
        var audit = File.ReadAllLines(_auditPath);
        Assert.Contains(audit, l => l.Contains("Weekly_Schedule of schedule,1", StringComparison.Ordinal) && l.Contains("was Mon 07:00=", StringComparison.Ordinal) && l.Contains("now Mon 08:00=", StringComparison.Ordinal));

        // Days by name, in any order.
        var byName = string.Join(",", ReversedDays.Select(d => $$"""{"day":"{{d}}","entries":[{"time":"06:00","value":"active"}]}"""));
        Assert.All((await PutAsync("devices/4502/schedules/sch:1/weekly", $$"""{"weekly":[{{byName}}]}""")).GetProperty("weekly").EnumerateArray(),
            d => Assert.Equal("06:00", Assert.Single(d.GetProperty("entries").EnumerateArray()).GetProperty("time").GetString()));

        var six = string.Join(",", Enumerable.Repeat("""{"entries":[]}""", 6));
        await PutAsync("devices/4502/schedules/sch:1/weekly", $$"""{"weekly":[{{six}}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/schedules/sch:1/weekly", $$"""{"weekly":[{{six}},{"entries":[{"time":"25:00","value":1}]}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/schedules/sch:1/weekly", $$"""{"weekly":[{{six}},{"entries":[{"time":"09:00","value":"warm"}]}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/schedules/sch:1/weekly", $$"""{"weekly":[{"day":"monday"},{"day":"monday"},{{string.Join(",", Enumerable.Repeat("{}", 5))}}]}""", HttpStatusCode.BadRequest);

        // Exceptions: a dated holiday and a calendar.
        var ex = await PutAsync("devices/4502/schedules/sch:1/exceptions", """
            {"exceptions":[
              {"date":"2027-07-04","priority":5,"entries":[{"time":"00:00","value":"inactive"}]},
              {"calendar":"cal:1","priority":8,"entries":[]},
              {"date":"*-12-25 (*)","entries":[{"time":"00:00","value":null}]}]}
            """);
        var events = ex.GetProperty("exceptions").EnumerateArray().ToList();
        Assert.Equal("2027-07-04", events[0].GetProperty("date").GetString());
        Assert.Equal(5, events[0].GetProperty("priority").GetInt32());
        Assert.Equal("calendar,1", events[1].GetProperty("calendar").GetString());
        Assert.Equal(("*-12-25 (*)", 16, "null"), (events[2].GetProperty("date").GetString(), events[2].GetProperty("priority").GetInt32(),
            events[2].GetProperty("entries")[0].GetProperty("value").GetProperty("type").GetString()));
        await PutAsync("devices/4502/schedules/sch:1/exceptions", """{"exceptions":[{"date":"2027-07-04","priority":0}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/schedules/sch:1/exceptions", """{"exceptions":[{"calendar":"sch:1"}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/schedules/sch:1/exceptions", """{"exceptions":[{"priority":3}]}""", HttpStatusCode.BadRequest);
        Assert.Empty((await PutAsync("devices/4502/schedules/sch:1/exceptions", """{"exceptions":[]}""")).GetProperty("exceptions").EnumerateArray());
    }

    [Fact]
    public async Task The_write_level_replaces_a_calendars_dates()
    {
        await RestartAsync(ApiLevel.Write);
        var c = await PutAsync("devices/4502/calendars/cal:1/dates", """
            {"dates":[{"date":"2027-01-01"},{"from":"2027-12-24","to":"2027-12-31"},{"weekNDay":{"month":11,"week":4,"day":4}},{"date":"*-07-04"},{"date":"*-*-last"}]}
            """);
        var dates = c.GetProperty("dates").EnumerateArray().ToList();
        Assert.Equal("2027-01-01", dates[0].GetProperty("date").GetString());
        Assert.Equal(("2027-12-24", "2027-12-31"), (dates[1].GetProperty("from").GetString(), dates[1].GetProperty("to").GetString()));
        Assert.Equal(11, dates[2].GetProperty("weekNDay").GetProperty("month").GetInt32());
        Assert.Equal("*-07-04 (*)", dates[3].GetProperty("date").GetString());
        Assert.Equal("*-*-last (*)", dates[4].GetProperty("date").GetString());
        Assert.Contains(File.ReadAllLines(_auditPath), l => l.Contains("Date_List of calendar,1", StringComparison.Ordinal) && l.Contains("was *-01-01 (*)", StringComparison.Ordinal));

        await PutAsync("devices/4502/calendars/cal:1/dates", """{"dates":[{"date":"2027-02-30"}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/calendars/cal:1/dates", """{"dates":[{"date":"2027-01-01","from":"2027-01-02"}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/calendars/cal:1/dates", """{"dates":[{"from":"2027-01-02"}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/calendars/cal:1/dates", """{"dates":[{"weekNDay":{"month":0,"week":1,"day":1}}]}""", HttpStatusCode.BadRequest);
        await PutAsync("devices/4502/calendars/cal:1/dates", """{"dates":[{"date":"Christmas"}]}""", HttpStatusCode.BadRequest);
        Assert.Equal(5, (await GetAsync("devices/4502/calendars/cal:1")).GetProperty("dates").GetArrayLength());
    }

    [Fact]
    public async Task Mcp_tools_write_schedules_and_calendars_at_the_write_level()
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

        var (init, _) = await RpcAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"schedules","version":"1"} } }""", null);
        var session = init.Headers.GetValues("Mcp-Session-Id").First();
        var (_, list) = await RpcAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session);
        var tools = list.GetProperty("result").GetProperty("tools").EnumerateArray().ToDictionary(t => t.GetProperty("name").GetString()!);
        foreach (var name in WriteTools)
        {
            Assert.False(tools[name].GetProperty("annotations").GetProperty("readOnlyHint").GetBoolean());
            Assert.True(tools[name].GetProperty("annotations").GetProperty("destructiveHint").GetBoolean());
        }

        async Task<string> CallAsync(string tool, object arguments)
        {
            var (_, answer) = await RpcAsync(JsonSerializer.Serialize(new { jsonrpc = "2.0", id = 3, method = "tools/call", @params = new { name = tool, arguments } }), session);
            var result = answer.GetProperty("result");
            Assert.False(result.GetProperty("isError").GetBoolean(), result.GetRawText());
            return result.GetProperty("content")[0].GetProperty("text").GetString()!;
        }

        var days = Enumerable.Range(0, 7).Select(_ => new { entries = new[] { new { time = "09:00", value = (object)"active" } } }).ToArray();
        Assert.Contains("09:00", await CallAsync("set_weekly_schedule", new { device = 4502, @object = "sch:1", weekly = days }), StringComparison.Ordinal);
        Assert.Contains("2027-04-01", await CallAsync("set_schedule_exceptions", new { device = 4502, @object = "sch:1", exceptions = new[] { new { date = "2027-04-01", priority = 3 } } }), StringComparison.Ordinal);
        var dates = JsonElement.Parse(await CallAsync("set_calendar_dates", new { device = 4502, @object = "cal:1", dates = new[] { new { date = "2027-05-01" } } }));
        Assert.Equal("2027-05-01", Assert.Single(dates.GetProperty("dates").EnumerateArray()).GetProperty("date").GetString());
    }
}
