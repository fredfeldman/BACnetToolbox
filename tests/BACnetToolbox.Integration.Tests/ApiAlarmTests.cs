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
/// Alarms and events through the API and MCP (M13a) against a simulated device with intrinsic reporting on loopback:
/// GetEventInformation, GetAlarmSummary, GetEnrollmentSummary with filters, an Event Enrollment, and notifications
/// heard by the session's listener arriving as "event" events, all at the read level.
/// </summary>
public sealed class ApiAlarmTests : IAsyncLifetime
{
    private const string Token = "alarm-token-0123456789-abcdef";
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ObjectIdentifier Nc1 = new(ObjectType.NotificationClass, 1);
    private SimulatedDevice _sim = null!;
    private ToolboxSession _session = null!;
    private ApiServer? _server;
    private HttpClient _http = null!;
    private BacnetAddress _simAddress = null!;
    private int _simUdp;
    private int _clientUdp;
    private readonly string _auditPath = Path.Combine(Path.GetTempPath(), $"bactb-api-alarms-{Guid.NewGuid():N}.jsonl");

    public async Task InitializeAsync()
    {
        _simUdp = LoopbackDevice.FreePort();
        _clientUdp = LoopbackDevice.FreePort();
        var simPort = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _simUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _clientUdp) });
        _simAddress = new BacnetAddress(simPort.LocalMac);
        var profile = SimProfile.FromCounts("av:1,bv:1,msv:1,nc:1,ee:1", new SimDeviceOptions { Instance = 4501, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 1 });
        var (objs, rules) = profile.Build();
        _sim = new SimulatedDevice(new NetworkLayer(simPort), profile.Device, objs);
        _sim.Faults.AddRange(rules);
        await _sim.StartAsync();

        _session = new ToolboxSession();
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = _clientUdp, ReuseAddress = false, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, _simUdp) });
        _session.Attach(bip, new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });

        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Level = ApiLevel.Read }, _ => { });
        _http = PoolHandler.Client(_server.Url, Token, "alarm-test");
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
        _http = PoolHandler.Client(_server.Url, Token, "alarm-test");
    }

    private async Task<List<JsonElement>> RecipientsAsync()
    {
        var response = await _http.GetAsync("devices/4501/notification-classes/nc:1/recipients");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return [.. (await JsonAsync(response)).EnumerateArray()];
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

    private async Task<List<string>> EnrolledAsync(object filter)
    {
        var response = await _http.PostAsJsonAsync("devices/4501/enrollments", filter);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return [.. (await JsonAsync(response)).EnumerateArray().Select(e => e.GetProperty("object").GetString()!)];
    }

    /// <summary>Puts AV-1 above its high limit, with this session in NC-1's Recipient_List (process 77, confirmed).</summary>
    private async Task RaiseAlarmAsync()
    {
        var client = _session.ConnectedClient;
        var alarms = new DeviceAlarms(client);
        await alarms.EnrolAsync(_simAddress, Nc1, DeviceAlarms.Everything(alarms.Me, 77, confirmed: true));
        await client.WritePropertyAsync(_simAddress, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(35)], 8);
        var until = DateTime.UtcNow.AddSeconds(5);
        while ((await alarms.EventsAsync(_simAddress)).Count == 0 && DateTime.UtcNow < until)
        {
            await Task.Delay(25);
        }
    }

    [Fact]
    public async Task The_read_level_lists_events_alarms_and_enrollments_with_filters()
    {
        Assert.Empty((await GetAsync("devices/4501/events")).EnumerateArray());
        Assert.Equal(["analog-value,1", "binary-value,1", "event-enrollment,1"], await EnrolledAsync(new { }));

        await RaiseAlarmAsync();
        var e = Assert.Single((await GetAsync("devices/4501/events")).EnumerateArray());
        Assert.Equal(("analog-value,1", "high-limit", "alarm", 100u), (e.GetProperty("object").GetString(), e.GetProperty("state").GetString(), e.GetProperty("notifyType").GetString(), e.GetProperty("priority").GetUInt32()));
        Assert.Equal(["to-offnormal"], e.GetProperty("unacknowledged").EnumerateArray().Select(t => t.GetString()));
        var transitions = e.GetProperty("transitions").EnumerateArray().ToList();
        Assert.Equal(["to-offnormal", "to-fault", "to-normal"], transitions.Select(t => t.GetProperty("transition").GetString()));
        Assert.Equal([false, true, true], transitions.Select(t => t.GetProperty("acknowledged").GetBoolean()));
        Assert.Equal(e.GetProperty("since").GetString(), transitions[0].GetProperty("timeStamp").GetString());

        var alarm = Assert.Single((await GetAsync("devices/4501/alarm-summary")).EnumerateArray());
        Assert.Equal(("analog-value,1", "high-limit"), (alarm.GetProperty("object").GetString(), alarm.GetProperty("state").GetString()));

        // GetEnrollmentSummary's filters.
        Assert.Equal(["analog-value,1"], await EnrolledAsync(new { state = "offnormal" }));
        Assert.Equal(["analog-value,1"], await EnrolledAsync(new { acknowledgment = "not-acked" }));
        Assert.Equal(["analog-value,1"], await EnrolledAsync(new { priorityLow = 0, priorityHigh = 150 }));
        Assert.Equal(["binary-value,1", "event-enrollment,1"], await EnrolledAsync(new { eventType = "change-of-state" }));
        Assert.Empty(await EnrolledAsync(new { notificationClass = 2 }));
        Assert.Equal(["analog-value,1", "binary-value,1", "event-enrollment,1"], await EnrolledAsync(new { recipientAddress = $"127.0.0.1:{_clientUdp}", process = 77 }));
        Assert.Empty(await EnrolledAsync(new { recipientAddress = $"127.0.0.1:{_clientUdp}", process = 78 }));
        foreach (var bad in new object[]
        {
            new { priorityLow = 5 },
            new { priorityLow = 9, priorityHigh = 3 },
            new { state = "sneezing" },
            new { acknowledgment = "maybe" },
            new { recipientAddress = $"127.0.0.1:{_clientUdp}" },
            new { recipientDevice = 1, recipientAddress = "127.0.0.1:1", process = 1 },
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4501/enrollments", bad)).StatusCode);
        }

        // An Event Enrollment: its algorithm and what it monitors.
        var ee = await GetAsync("devices/4501/enrollments/ee:1");
        Assert.Equal("event-enrollment,1", ee.GetProperty("object").GetString());
        Assert.StartsWith("multi-state-value,1 present-value", ee.GetProperty("monitors").GetString(), StringComparison.Ordinal);
        Assert.False(string.IsNullOrEmpty(ee.GetProperty("algorithm").GetString()));
        Assert.Equal("normal", ee.GetProperty("state").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4501/enrollments/av:1")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("devices/999/events")).StatusCode);
    }

    [Fact]
    public async Task Notifications_to_this_pc_arrive_as_event_events_and_are_acknowledged()
    {
        using var events = PoolHandler.Client(_server!.Url, Token, "alarm-events");
        events.Timeout = Timeout.InfiniteTimeSpan;
        using var stream = await events.GetStreamAsync("events");
        using var reader = new StreamReader(stream, Encoding.UTF8);

        // A second follower of the session (as the app's Alarms tab is) sees the same notifications.
        var followed = new List<EventReceived>();
        void Follow(EventReceived r)
        {
            lock (followed)
            {
                followed.Add(r);
            }
        }

        _session.EventHeard += Follow;
        try
        {
            await RaiseAlarmAsync();
            JsonElement? heard = null;
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            string? type = null;
            while (heard is null && await reader.ReadLineAsync(cts.Token) is { } line)
            {
                if (line.StartsWith("event: ", StringComparison.Ordinal))
                {
                    type = line["event: ".Length..];
                }
                else if (type == "event" && line.StartsWith("data: ", StringComparison.Ordinal))
                {
                    heard = JsonElement.Parse(line["data: ".Length..]).GetProperty("data");
                }
            }

            var n = Assert.NotNull(heard);
            Assert.Equal(("analog-value,1", "normal", "high-limit", "alarm"), (n.GetProperty("object").GetString(), n.GetProperty("fromState").GetString(), n.GetProperty("toState").GetString(), n.GetProperty("notifyType").GetString()));
            Assert.Equal((4501u, 100, 1u, 77u, true, true), (n.GetProperty("device").GetUInt32(), n.GetProperty("priority").GetInt32(), n.GetProperty("notificationClass").GetUInt32(),
                n.GetProperty("processId").GetUInt32(), n.GetProperty("confirmed").GetBoolean(), n.GetProperty("ackRequired").GetBoolean()));
            Assert.Equal($"127.0.0.1:{_simUdp}", n.GetProperty("from").GetString());

            lock (followed)
            {
                Assert.Contains(followed, r => r.Notification.ToState == EventState.HighLimit && r.Confirmed);
            }

            // The confirmed notification was acknowledged (once): the device sends no repeats.
            await Task.Delay(1500);
            lock (followed)
            {
                Assert.Single(followed, r => r.Notification.ToState == EventState.HighLimit);
            }
        }
        finally
        {
            _session.EventHeard -= Follow;
        }
    }

    [Fact]
    public async Task Mcp_tools_read_events_and_enrollments()
    {
        await RaiseAlarmAsync();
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

        var (init, _) = await RpcAsync("""{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"alarms","version":"1"} } }""", null);
        var session = init.Headers.GetValues("Mcp-Session-Id").First();
        var (_, list) = await RpcAsync("""{"jsonrpc":"2.0","id":2,"method":"tools/list"}""", session);
        var tools = list.GetProperty("result").GetProperty("tools").EnumerateArray().ToDictionary(t => t.GetProperty("name").GetString()!);
        foreach (var name in new[] { "get_events", "get_alarm_summary", "list_enrollments", "get_enrollment" })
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

        Assert.Contains("high-limit", await CallAsync("get_events", new { device = 4501 }), StringComparison.Ordinal);
        Assert.Contains("analog-value,1", await CallAsync("get_alarm_summary", new { device = 4501 }), StringComparison.Ordinal);
        var enrolled = JsonElement.Parse(await CallAsync("list_enrollments", new { device = 4501, state = "offnormal", priority_low = 0, priority_high = 150 }));
        Assert.Equal("analog-value,1", Assert.Single(enrolled.EnumerateArray()).GetProperty("object").GetString());
        Assert.Contains("multi-state-value,1", await CallAsync("get_enrollment", new { device = 4501, @object = "ee:1" }), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_read_level_refuses_acknowledging_and_enrolling_before_any_traffic()
    {
        await RaiseAlarmAsync();
        var requests = _sim.RequestsReceived;
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4501/objects/av:1/acknowledge", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.PostAsJsonAsync("devices/4501/notification-classes/nc:1/recipients", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await _http.DeleteAsync("devices/4501/notification-classes/1/recipients")).StatusCode);
        Assert.Equal(requests, _sim.RequestsReceived);
        Assert.Single(await RecipientsAsync(), r => r.GetProperty("process").GetUInt32() == 77 && r.GetProperty("thisPc").GetBoolean());
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.GetAsync("devices/4501/notification-classes/av:1/recipients")).StatusCode);
    }

    [Fact]
    public async Task The_write_level_acknowledges_alarms_and_adds_and_removes_this_pc()
    {
        await RestartAsync(ApiLevel.Write);

        // Enrol through the API: this PC, this API's process id, confirmed; remembered for removal.
        var added = await JsonAsync(await _http.PostAsJsonAsync("devices/4501/notification-classes/nc:1/recipients", new { confirmed = true }));
        var process = added.GetProperty("process").GetUInt32();
        Assert.True(added.GetProperty("thisPc").GetBoolean() && added.GetProperty("confirmed").GetBoolean());
        Assert.Equal(["to-offnormal", "to-fault", "to-normal"], added.GetProperty("transitions").EnumerateArray().Select(t => t.GetString()));
        Assert.NotEqual((uint)Environment.ProcessId, process);
        Assert.Single(await RecipientsAsync(), r => r.GetProperty("process").GetUInt32() == process);
        Assert.Single(_session.Enrolments, e => e.Entry.ProcessId == process && e.Owner == ApiServer.EnrolmentOwner);

        // Acknowledge the alarm: the first unacknowledged transition, as the source given.
        await RaiseAlarmAsync();
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("devices/4501/objects/av:1/acknowledge", new { transition = "sideways" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("devices/4501/objects/av:1/acknowledge", new { transition = "to-fault" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("devices/4501/objects/bv:1/acknowledge", new { })).StatusCode);
        var ack = await _http.PostAsJsonAsync("devices/4501/objects/av:1/acknowledge", new { source = "night shift" });
        Assert.Equal(HttpStatusCode.OK, ack.StatusCode);
        Assert.Contains("to-offnormal", (await JsonAsync(ack)).GetProperty("action").GetString()!, StringComparison.Ordinal);
        var e = Assert.Single((await GetAsync("devices/4501/events")).EnumerateArray());
        Assert.Empty(e.GetProperty("unacknowledged").EnumerateArray());
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("devices/4501/objects/av:1/acknowledge", new { })).StatusCode);
        Assert.Contains(File.ReadAllLines(_auditPath), l => l.Contains("AcknowledgeAlarm analog-value,1 to-offnormal", StringComparison.Ordinal) && l.Contains("night shift", StringComparison.Ordinal));

        // Remove by process: only this API's entry goes (the test's own, process 77, stays).
        var removed = await JsonAsync(await _http.DeleteAsync($"devices/4501/notification-classes/1/recipients?process={process}"));
        Assert.Equal(1, removed.GetProperty("removed").GetInt32());
        Assert.Equal([77u], (await RecipientsAsync()).Select(r => r.GetProperty("process").GetUInt32()));
        Assert.Empty(_session.Enrolments);

        // An entry added through the API goes when the API stops.
        Assert.Equal(HttpStatusCode.OK, (await _http.PostAsJsonAsync("devices/4501/notification-classes/nc:1/recipients", new { process = 5 })).StatusCode);
        Assert.Equal(2, (await RecipientsAsync()).Count);
        _http.Dispose();
        await _server!.DisposeAsync();
        _server = null;
        var left = await new DeviceAlarms(_session.ConnectedClient).RecipientsAsync(_simAddress, Nc1);
        Assert.Equal([77u], left.Select(d => d.ProcessId));
        Assert.Empty(_session.Enrolments);
    }

    [Fact]
    public async Task Disconnecting_removes_the_entries_the_api_added()
    {
        await RestartAsync(ApiLevel.Write);
        Assert.Equal(HttpStatusCode.OK, (await _http.PostAsJsonAsync("devices/4501/notification-classes/nc:1/recipients", new { process = 9 })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await _http.DeleteAsync("connection")).StatusCode);
        Assert.Empty(_session.Enrolments);

        // Look with a separate client: the device's list is empty again.
        await using var other = new BacnetClient(new NetworkLayer(await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = LoopbackDevice.FreePort(), ReuseAddress = false })),
            new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 1 });
        Assert.Empty(await new DeviceAlarms(other).RecipientsAsync(_simAddress, Nc1));
    }
}
