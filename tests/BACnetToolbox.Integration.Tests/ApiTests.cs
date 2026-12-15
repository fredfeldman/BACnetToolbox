using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using BACnetToolbox.Api;
using BACnetToolbox.Hosting;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The integration API (M10b), over real HTTP on 127.0.0.1 against a loopback device: the token, reads, jobs,
/// the event stream, the OpenAPI description, and <c>bactb serve</c>.
/// </summary>
public sealed class ApiTests : IAsyncLifetime
{
    private const string Token = "test-token-0123456789-abcdef";
    private readonly List<string> _log = [];
    private LoopbackDevice _device = null!;
    private ToolboxSession _session = null!;
    private ApiServer _server = null!;
    private HttpClient _http = null!;
    private int _clientUdp;

    public async Task InitializeAsync()
    {
        _clientUdp = LoopbackDevice.FreePort();
        _device = await LoopbackDevice.StartAsync(LoopbackDevice.FreePort(), new IPEndPoint(IPAddress.Loopback, _clientUdp), objectCount: 5);
        _session = new ToolboxSession();
        _server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token }, m => { lock (_log) { _log.Add(m); } });
        _http = PoolHandler.Client(_server.Url, Token, "api-test");
    }

    public async Task DisposeAsync()
    {
        _http.Dispose();
        await _server.DisposeAsync();
        await _session.DisposeAsync();
        await _device.DisposeAsync();
    }

    private string DeviceAddress => _device.Port.LocalAddress.ToString();

    private static async Task<JsonElement> JsonAsync(HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync();
        return JsonElement.Parse(text);
    }

    private async Task ConnectAsync()
    {
        var r = await _http.PostAsJsonAsync("connection", new { datalink = "bip", @interface = "127.0.0.1", port = _clientUdp });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
    }

    private async Task<JsonElement> WaitJobAsync(string id)
    {
        var until = DateTime.UtcNow.AddSeconds(15);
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

    private async Task<JsonElement> DiscoverAsync()
    {
        var r = await _http.PostAsJsonAsync("discover", new { seconds = 0.5, address = DeviceAddress });
        Assert.Equal(HttpStatusCode.Accepted, r.StatusCode);
        var job = await JsonAsync(r);
        Assert.EndsWith($"/jobs/{job.GetProperty("id").GetString()}", r.Headers.Location!.ToString(), StringComparison.Ordinal);
        return await WaitJobAsync(job.GetProperty("id").GetString()!);
    }

    [Fact]
    public async Task Every_request_needs_the_token()
    {
        using var anonymous = new HttpClient { BaseAddress = _server.Url };
        var none = await anonymous.GetAsync("status");
        Assert.Equal(HttpStatusCode.Unauthorized, none.StatusCode);
        Assert.Equal("Bearer", none.Headers.WwwAuthenticate.Single().Scheme);
        foreach (var path in new[] { "openapi.json", "devices", "events" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(path)).StatusCode);
        }

        anonymous.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token + "x");
        var wrong = await anonymous.GetAsync("status");
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.DoesNotContain(Token, await wrong.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        var status = await JsonAsync(await _http.GetAsync("status"));
        Assert.Equal("read", status.GetProperty("level").GetString());
        Assert.False(status.GetProperty("connected").GetBoolean());
        Assert.StartsWith("http://127.0.0.1:", _server.Url.ToString(), StringComparison.Ordinal);
        Assert.Null(_server.Fingerprint);
    }

    [Fact]
    public async Task A_client_connects_discovers_and_reads()
    {
        await ConnectAsync();
        var job = await DiscoverAsync();
        Assert.Equal("succeeded", job.GetProperty("state").GetString());
        Assert.Contains(job.GetProperty("result").GetProperty("devices").EnumerateArray(), d => d.GetProperty("instance").GetUInt32() == 1001);

        var devices = await JsonAsync(await _http.GetAsync("devices"));
        var device = Assert.Single(devices.EnumerateArray());
        Assert.Equal(DeviceAddress, device.GetProperty("address").GetString());
        Assert.Equal(999, device.GetProperty("vendorId").GetInt32());

        var info = await JsonAsync(await _http.GetAsync("devices/1001"));
        Assert.Equal("Loopback device", info.GetProperty("name").GetString());

        var objects = await JsonAsync(await _http.GetAsync("devices/1001/objects"));
        Assert.Contains(objects.EnumerateArray(), o => o.GetProperty("id").GetString() == "analog-value,1" && o.GetProperty("name").GetString() == "AV-1");
        var bare = await JsonAsync(await _http.GetAsync("devices/1001/objects?names=false"));
        Assert.All(bare.EnumerateArray(), o => Assert.False(o.TryGetProperty("name", out _)));

        var pv = await JsonAsync(await _http.GetAsync("devices/1001/objects/av:2/properties/pv"));
        Assert.Equal("present-value", pv.GetProperty("property").GetString());
        var value = Assert.Single(pv.GetProperty("values").EnumerateArray());
        Assert.Equal("real", value.GetProperty("type").GetString());
        Assert.Equal(2.0, value.GetProperty("value").GetDouble());
        Assert.Equal("2", value.GetProperty("text").GetString());

        var named = await JsonAsync(await _http.GetAsync("devices/1001/objects/analog-value%3A1/properties/object-name"));
        Assert.Equal("AV-1", named.GetProperty("values")[0].GetProperty("value").GetString());

        // A BACnet error is data: the request succeeds and the property carries the device's error.
        var missing = await _http.GetAsync("devices/1001/objects/av:1/properties/high-limit");
        Assert.Equal(HttpStatusCode.OK, missing.StatusCode);
        var error = (await JsonAsync(missing)).GetProperty("error");
        Assert.Equal("property", error.GetProperty("class").GetString());

        var all = await JsonAsync(await _http.GetAsync("devices/1001/objects/av:1/properties"));
        Assert.Contains(all.EnumerateArray(), p => p.GetProperty("property").GetString() == "present-value");

        Assert.Equal(HttpStatusCode.NotFound, (await _http.GetAsync("devices/999")).StatusCode);
        var bad = await _http.GetAsync("devices/1001/objects/nonsense:1/properties");
        Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        Assert.Contains("nonsense", (await JsonAsync(bad)).GetProperty("error").GetString(), StringComparison.Ordinal);

        // Changes are logged with the client's name; the token never is.
        lock (_log)
        {
            Assert.Contains(_log, m => m.StartsWith("API (api-test): connected: B/IP", StringComparison.Ordinal));
            Assert.Contains(_log, m => m.StartsWith("API (api-test): discover", StringComparison.Ordinal));
            Assert.DoesNotContain(_log, m => m.Contains(Token, StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task Events_stream_devices_jobs_and_the_connection()
    {
        using var stream = new HttpClient { BaseAddress = _server.Url, Timeout = Timeout.InfiniteTimeSpan };
        stream.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        using var response = await stream.GetAsync("events", HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal("text/event-stream", response.Content.Headers.ContentType!.MediaType);
        var lines = new List<string>();
        using var stop = new CancellationTokenSource();
        var reader = Task.Run(async () =>
        {
            using var r = new StreamReader(await response.Content.ReadAsStreamAsync(stop.Token));
            while (await r.ReadLineAsync(stop.Token) is { } line)
            {
                lock (lines)
                {
                    lines.Add(line);
                }
            }
        });

        // The subscription is made when the stream opens; wait for it before acting.
        var until = DateTime.UtcNow.AddSeconds(5);
        while (_server.Events.Subscribers == 0 && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        await ConnectAsync();
        await DiscoverAsync();
        until = DateTime.UtcNow.AddSeconds(5);
        bool Seen(Func<string, bool> match)
        {
            lock (lines)
            {
                return lines.Any(match);
            }
        }

        while (!(Seen(l => l == "event: device") && Seen(l => l.Contains("\"state\":\"succeeded\"", StringComparison.Ordinal))) && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reader);
        lock (lines)
        {
            Assert.Contains("event: connection", lines);
            Assert.Contains("event: device", lines);
            Assert.Contains(lines, l => l.StartsWith("data: {", StringComparison.Ordinal) && l.Contains("\"instance\":1001", StringComparison.Ordinal));
            Assert.Contains(lines, l => l.Contains("\"type\":\"job\"", StringComparison.Ordinal) && l.Contains("\"state\":\"succeeded\"", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task One_discovery_at_a_time_and_jobs_can_be_cancelled()
    {
        await ConnectAsync();
        var r = await _http.PostAsJsonAsync("discover", new { seconds = 30 });
        var id = (await JsonAsync(r)).GetProperty("id").GetString()!;
        var second = await _http.PostAsJsonAsync("discover", new { seconds = 1 });
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Contains(id, (await JsonAsync(second)).GetProperty("error").GetString(), StringComparison.Ordinal);

        Assert.Equal(HttpStatusCode.Accepted, (await _http.DeleteAsync($"jobs/{id}")).StatusCode);
        Assert.Equal("cancelled", (await WaitJobAsync(id)).GetProperty("state").GetString());
        Assert.Equal(HttpStatusCode.NotFound, (await _http.DeleteAsync("jobs/discover-999")).StatusCode);

        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("discover", new { low = 5 })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("discover", new { seconds = 1000 })).StatusCode);
    }

    [Fact]
    public async Task Only_bip_one_connection_and_nothing_without_one()
    {
        var mstp = await _http.PostAsJsonAsync("connection", new { datalink = "mstp" });
        Assert.Equal(HttpStatusCode.Forbidden, mstp.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.PostAsJsonAsync("discover", new { })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await _http.GetAsync("devices/1001")).StatusCode);

        await ConnectAsync();
        var again = await _http.PostAsJsonAsync("connection", new { @interface = "127.0.0.1", port = 0 });
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);

        var off = await JsonAsync(await _http.DeleteAsync("connection"));
        Assert.False(off.GetProperty("connected").GetBoolean());
        Assert.False((await JsonAsync(await _http.GetAsync("status"))).GetProperty("connected").GetBoolean());
        Assert.False(_session.IsConnected);
    }

    [Fact]
    public async Task The_decoder_and_an_openapi_description_that_matches_the_routes()
    {
        var decoded = await JsonAsync(await _http.PostAsJsonAsync("decode", new { hex = "810b000c0120ffff00ff1008" }));
        Assert.True(decoded.GetProperty("complete").GetBoolean());
        Assert.Contains(decoded.GetProperty("layers").EnumerateArray(), l => l.GetProperty("layer").GetString() == "BVLC");
        Assert.Equal(HttpStatusCode.BadRequest, (await _http.PostAsJsonAsync("decode", new { hex = "zz" })).StatusCode);

        var doc = await JsonAsync(await _http.GetAsync("openapi.json"));
        Assert.Equal("3.1.0", doc.GetProperty("openapi").GetString());
        var described = doc.GetProperty("paths").EnumerateObject()
            .SelectMany(p => p.Value.EnumerateObject().Select(m => $"{m.Name.ToUpperInvariant()} {ApiServer.BasePath}{p.Name}"))
            .Order(StringComparer.Ordinal).ToList();
        var mapped = _server.Routes.Select(r => r.Replace("{instance}", "{instance}", StringComparison.Ordinal)).Order(StringComparer.Ordinal).ToList();
        Assert.Equal(mapped, described);
    }

    [Fact]
    public async Task A_connection_host_opens_and_closes_the_connection_for_clients()
    {
        var host = new RecordingHost(_session);
        await using var server = await ApiServer.StartAsync(_session, new ApiOptions { Port = 0, Token = Token, Host = host, DisconnectWhenLost = false }, _ => { });
        using var http = new HttpClient { BaseAddress = server.Url };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        http.DefaultRequestHeaders.Add("X-Client-Name", "dashboard");

        var r = await http.PostAsJsonAsync("connection", new { @interface = "127.0.0.1", port = _clientUdp });
        Assert.True(r.IsSuccessStatusCode, await r.Content.ReadAsStringAsync());
        Assert.Equal("host link", (await JsonAsync(r)).GetProperty("link").GetString());
        Assert.Equal(("127.0.0.1", _clientUdp, "dashboard"), (host.Local!.ToString(), host.Port, host.Client!));
        Assert.True(_session.IsConnected);

        // The host's own refusal reaches the client as a conflict.
        Assert.Equal(HttpStatusCode.Conflict, (await http.PostAsJsonAsync("connection", new { @interface = "127.0.0.1", port = 0 })).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await http.DeleteAsync("connection")).StatusCode);
        Assert.Equal(1, host.Disconnects);
        Assert.False(_session.IsConnected);
    }

    [Fact]
    public async Task Clients_are_listed_and_their_event_streams_can_be_ended()
    {
        using var stream = new HttpClient { BaseAddress = _server.Url, Timeout = Timeout.InfiniteTimeSpan };
        stream.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        stream.DefaultRequestHeaders.Add("X-Client-Name", "grafana\tboard");
        using var response = await stream.GetAsync("events", HttpCompletionOption.ResponseHeadersRead);
        var body = await response.Content.ReadAsStreamAsync();
        await _http.GetAsync("status");
        await _http.GetAsync("devices");

        var clients = _server.Clients.List();
        var test = Assert.Single(clients, c => c.Name == "api-test");
        Assert.Equal(2, test.Requests);
        Assert.Equal("127.0.0.1", test.Address);
        var grafana = Assert.Single(clients, c => c.Name.StartsWith("grafana", StringComparison.Ordinal));
        Assert.Equal("grafanaboard", grafana.Name);
        Assert.Equal(1, grafana.OpenStreams);

        // Ending the client's streams closes its connection; the server keeps running.
        Assert.True(_server.Clients.Disconnect(grafana.Key));
        var read = Task.Run(async () =>
        {
            var buffer = new byte[256];
            while (await body.ReadAsync(buffer) > 0)
            {
            }
        });
        await Assert.ThrowsAnyAsync<Exception>(() => read.WaitAsync(TimeSpan.FromSeconds(5))).ContinueWith(_ => { });
        Assert.True(read.IsCompleted);
        var until = DateTime.UtcNow.AddSeconds(5);
        while (_server.Clients.List().Single(c => c.Key == grafana.Key).OpenStreams > 0 && DateTime.UtcNow < until)
        {
            await Task.Delay(20);
        }

        Assert.Equal(0, _server.Clients.List().Single(c => c.Key == grafana.Key).OpenStreams);
        Assert.False(_server.Clients.Disconnect("nobody|1.2.3.4"));
        Assert.Equal(HttpStatusCode.OK, (await _http.GetAsync("status")).StatusCode);
    }

    /// <summary>Stands in for the window: attaches the session itself and records what it was asked.</summary>
    private sealed class RecordingHost(ToolboxSession session) : IConnectionHost
    {
        public IPAddress? Local { get; private set; }

        public int Port { get; private set; }

        public string? Client { get; private set; }

        public int Disconnects { get; private set; }

        public async Task<string> ConnectBipAsync(IPAddress local, int port, IPEndPoint? bbmd, string client, CancellationToken ct)
        {
            if (session.IsConnected)
            {
                throw new InvalidOperationException("Already connected.");
            }

            (Local, Port, Client) = (local, port, client);
            var bip = await BACnetToolbox.Transport.Bip.BipPort.OpenAsync(new BACnetToolbox.Transport.Bip.BipPortOptions { LocalAddress = local, Port = port, ReuseAddress = false }, ct);
            session.Attach(bip, new BACnetToolbox.Engine.Application.ClientOptions());
            return "host link";
        }

        public async Task DisconnectAsync(string client)
        {
            Disconnects++;
            await session.DisconnectAsync();
        }
    }

    [Fact]
    public async Task Off_loopback_means_tls_and_a_short_token_is_refused()
    {
        Assert.False(ApiOptions.NeedsTls(IPAddress.Loopback));
        Assert.False(ApiOptions.NeedsTls(IPAddress.IPv6Loopback));
        Assert.True(ApiOptions.NeedsTls(IPAddress.Parse("192.0.2.10")));
        Assert.True(ApiOptions.NeedsTls(IPAddress.Any));

        using var cert = ApiServer.SelfSignedCertificate(IPAddress.Parse("192.0.2.10"));
        Assert.True(cert.HasPrivateKey);
        Assert.Contains("192.0.2.10", cert.Extensions.OfType<System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension>().Single().EnumerateIPAddresses().Select(a => a.ToString()));

        await using var session = new ToolboxSession();
        await Assert.ThrowsAsync<ArgumentException>(() => ApiServer.StartAsync(session, new ApiOptions { Port = 0, Token = "short" }, _ => { }));
        Assert.NotEqual(ApiOptions.NewToken(), ApiOptions.NewToken());
        Assert.True(ApiOptions.NewToken().Length >= 40);
    }

    [Fact]
    public async Task Bactb_serve_runs_the_api_and_keeps_the_token_out_of_its_output()
    {
        var port = LoopbackDevice.FreeTcpPort();
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in new[] { "serve", "--http-port", port.ToString(CultureInfo.InvariantCulture), "--duration", "6s" })
        {
            psi.ArgumentList.Add(a);
        }

        psi.Environment["BACTB_API_TOKEN"] = Token;
        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();

        using var client = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{port}/api/v1/") };
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        JsonElement? status = null;
        var until = DateTime.UtcNow.AddSeconds(5);
        while (status is null && DateTime.UtcNow < until)
        {
            try
            {
                status = await JsonAsync(await client.GetAsync("status"));
            }
            catch (HttpRequestException)
            {
                await Task.Delay(100);
            }
        }

        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
        var err = await stderr;
        Assert.True(process.ExitCode == 0, err);
        Assert.NotNull(status);
        Assert.Equal("read", status.Value.GetProperty("level").GetString());
        Assert.Contains($"API listening on http://127.0.0.1:{port}/api/v1/ (read only", err, StringComparison.Ordinal);
        Assert.Contains("Token: the one in BACTB_API_TOKEN.", err, StringComparison.Ordinal);
        Assert.DoesNotContain(Token, err + await stdout, StringComparison.Ordinal);
    }
}
