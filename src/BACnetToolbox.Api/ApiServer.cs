using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BACnetToolbox.Api;

/// <summary>
/// The integration API (HTTP + JSON under <c>/api/v1</c>, with an event stream) over a <see cref="ToolboxSession"/>.
/// Loopback by default; any other address only over TLS. Every request needs the bearer token.
/// </summary>
public sealed class ApiServer : IAsyncDisposable
{
    public const string BasePath = "/api/v1";

    private readonly WebApplication _app;
    private readonly byte[] _tokenHash;
    private readonly Action<string> _log;
    private readonly List<Action> _unhook = [];

    private ApiServer(WebApplication app, ToolboxSession session, ApiOptions options, Action<string> log)
    {
        _app = app;
        Session = session;
        Options = options;
        _log = log;
        _tokenHash = SHA256.HashData(Encoding.UTF8.GetBytes(options.Token));
        Events = new EventHub();
        Jobs = new JobManager(Events);
        Simulators = new ApiSimulators(log);
        Mcp = new McpServer(_ => Task.FromResult(options.Level), InvokeAsync);
    }

    /// <summary>The MCP side: the same operations as tools, at <c>/api/v1/mcp</c> and for <c>bactb mcp</c> over stdio.</summary>
    public McpServer Mcp { get; }

    public ToolboxSession Session { get; }

    public ApiOptions Options { get; }

    public EventHub Events { get; }

    /// <summary>The owner of Recipient_List entries added through the API (see <see cref="ToolboxSession.Enrolments"/>).</summary>
    public const string EnrolmentOwner = "API";

    public JobManager Jobs { get; }

    public BusGate Gate { get; } = new();

    /// <summary>Simulated devices started by clients; they stop with the API.</summary>
    public ApiSimulators Simulators { get; }

    /// <summary>The captures and live sources analyzed for clients; in memory only.</summary>
    public ApiAnalyzers Analyzers { get; } = new();

    /// <summary>The clients seen so far.</summary>
    public ApiClients Clients { get; } = new();

    /// <summary>The API's base address, e.g. http://127.0.0.1:47880/api/v1/.</summary>
    public Uri Url { get; private set; } = null!;

    /// <summary>SHA-256 fingerprint of the TLS certificate, for clients to pin; null on loopback HTTP.</summary>
    public string? Fingerprint { get; private set; }

    public static string Version => typeof(ApiServer).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    internal static JsonSerializerOptions Json { get; } = NewJson();

    private static JsonSerializerOptions NewJson()
    {
        var o = new JsonSerializerOptions(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };
        o.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower));
        return o;
    }

    /// <summary>Start listening. The session may be connected or not; the server never closes it on its own except when its line dies (<see cref="ApiOptions.DisconnectWhenLost"/>).</summary>
    public static async Task<ApiServer> StartAsync(ToolboxSession session, ApiOptions options, Action<string> log, CancellationToken ct = default)
    {
        options.Validate();
        var certificate = options.Certificate;
        if (ApiOptions.NeedsTls(options.Listen))
        {
            certificate ??= SelfSignedCertificate(options.Listen);
        }

        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            ApplicationName = typeof(ApiServer).Assembly.GetName().Name,
            ContentRootPath = AppContext.BaseDirectory,
            Args = [],
        });

        // Nothing from ASP.NET Core is logged (it could include request headers); the server reports through log.
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<IHostLifetime, QuietLifetime>();
        if (options.Listening)
        {
            builder.WebHost.UseKestrelHttpsConfiguration();
            builder.WebHost.ConfigureKestrel(k =>
            {
                k.AddServerHeader = false;
                k.Listen(options.Listen, options.Port, l =>
                {
                    if (certificate is not null)
                    {
                        l.UseHttps(certificate);
                    }
                });
            });
        }
        else
        {
            // In process only (bactb mcp over stdio): no socket at all.
            builder.Services.AddSingleton<Microsoft.AspNetCore.Hosting.Server.IServer, NoServer>();
        }

        builder.Services.ConfigureHttpJsonOptions(o =>
        {
            o.SerializerOptions.PropertyNamingPolicy = Json.PropertyNamingPolicy;
            o.SerializerOptions.DefaultIgnoreCondition = Json.DefaultIgnoreCondition;
            o.SerializerOptions.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower));
        });

        var app = builder.Build();
        var server = new ApiServer(app, session, options, log);
        // The whole pipeline (routing included), kept for MCP tool calls, which run the same routes in process.
        app.Use(next =>
        {
            server._pipeline = next;
            return next;
        });
        app.UseRouting();
        app.Use(server.HandleErrorsAsync);
        app.Use(server.CheckTokenAsync);
        ApiEndpoints.Map(app, server);
        ChangeEndpoints.Map(app, server);
        ManageEndpoints.Map(app, server);
        AuditEndpoints.Map(app, server);
        AlarmEndpoints.Map(app, server);
        ScheduleEndpoints.Map(app, server);
        FileEndpoints.Map(app, server);
        TestEndpoints.Map(app, server);
        SiteEndpoints.Map(app, server);
        SimulatorEndpoints.Map(app, server);
        AnalyzerEndpoints.Map(app, server);
        McpServer.Map(app, server);
        server.Hook();
        try
        {
            await app.StartAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        if (!options.Listening)
        {
            server.Url = new Uri($"http://in-process{BasePath}/");
            log($"API ready in this process, not on the network ({Describe(options.Level)}).");
            return server;
        }

        var bound = app.Services.GetRequiredService<Microsoft.AspNetCore.Hosting.Server.IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        var port = new Uri(bound).Port;
        var host = options.Listen.Equals(IPAddress.Any) || options.Listen.Equals(IPAddress.IPv6Any) ? Environment.MachineName
            : options.Listen.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{options.Listen}]" : options.Listen.ToString();
        server.Url = new Uri($"{(certificate is null ? "http" : "https")}://{host}:{port}{BasePath}/");
        server.Fingerprint = certificate is null ? null : AgentConnection.FingerprintOf(certificate);
        log($"API listening on {server.Url} ({Describe(options.Level)}){(server.Fingerprint is { } f ? $", TLS certificate {f}" : "")}.");
        return server;
    }

    /// <summary>read, write or device-control, as the API writes levels.</summary>
    public static string LevelName(ApiLevel level) => ApiEndpoints.Name(level);

    public static string Describe(ApiLevel level) => level switch
    {
        ApiLevel.Read => "read only: nothing on a device can change",
        ApiLevel.Write => "reads and writes allowed",
        _ => "reads, writes and device control allowed",
    };

    /// <summary>A self-signed ECDSA P-256 certificate, made in memory for this run (nothing is written to disk).</summary>
    public static X509Certificate2 SelfSignedCertificate(IPAddress address)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=BACnet Tool Box API, O=BACnet Tool Box", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddDnsName(Environment.MachineName);
        if (!address.Equals(IPAddress.Any) && !address.Equals(IPAddress.IPv6Any))
        {
            names.AddIpAddress(address);
        }

        request.CertificateExtensions.Add(names.Build());
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));

        // Through PKCS#12 so SChannel can use the key (an ephemeral key fails the TLS handshake on Windows).
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>The client's name from <c>X-Client-Name</c>, for the log.</summary>
    internal static string ClientName(HttpContext ctx)
    {
        if (ctx.Items[NameKey] is string set)
        {
            return set;
        }

        var name = ctx.Request.Headers["X-Client-Name"].ToString();
        name = new string([.. name.Where(c => !char.IsControl(c)).Take(40)]).Trim();
        return name.Length > 0 ? name : ctx.Connection.RemoteIpAddress?.ToString() ?? "client";
    }

    /// <summary>The client's address; "stdio" for an assistant that started <c>bactb mcp</c>.</summary>
    internal static string ClientAddress(HttpContext ctx) => ctx.Items[AddressKey] as string ?? ctx.Connection.RemoteIpAddress?.ToString() ?? "?";

    /// <summary>Name and address of the caller of an in-process request (an MCP tool call).</summary>
    internal const string NameKey = "bactb.name";

    internal const string AddressKey = "bactb.address";

    /// <summary>Marks a request made in process: the token was checked on the way in (or there is no network).</summary>
    private const string InnerKey = "bactb.inner";

    private RequestDelegate? _pipeline;

    /// <summary>
    /// Runs one API request in process, as the given caller, through the same routing, checks, levels, approval and
    /// audit as a request over HTTP. Returns the status and the JSON body.
    /// </summary>
    internal async Task<(int Status, string Body)> InvokeAsync(McpCaller caller, string method, string pathAndQuery, string? json, CancellationToken ct)
    {
        var q = pathAndQuery.IndexOf('?', StringComparison.Ordinal);
        var headers = json is null ? [] : new[] { KeyValuePair.Create("Content-Type", new Microsoft.Extensions.Primitives.StringValues("application/json")) };
        var (status, _, body) = await RunAsync(method, q < 0 ? pathAndQuery : pathAndQuery[..q], q < 0 ? "" : pathAndQuery[q..], headers,
            json is null ? null : Encoding.UTF8.GetBytes(json), caller.Ip, caller, ct).ConfigureAwait(false);
        return (status, Encoding.UTF8.GetString(body));
    }

    /// <summary>
    /// Runs a request through the whole pipeline without a socket. With a <paramref name="caller"/> it is an MCP tool
    /// call (token already checked, counted under the caller); without one it is checked like any request (tests).
    /// </summary>
    internal async Task<(int Status, IHeaderDictionary Headers, byte[] Body)> RunAsync(
        string method, string path, string query, IEnumerable<KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues>> headers,
        byte[]? content, IPAddress? remote, McpCaller? caller, CancellationToken ct)
    {
        var pipeline = _pipeline ?? throw new InvalidOperationException("The API is not started.");
        var request = new Microsoft.AspNetCore.Http.Features.HttpRequestFeature
        {
            Protocol = "HTTP/1.1",
            Scheme = "http",
            Method = method,
            PathBase = "",
            Path = Uri.UnescapeDataString(path),
            RawTarget = path + query,
            QueryString = query,
            Body = new MemoryStream(content ?? []),
        };
        foreach (var (name, value) in headers)
        {
            request.Headers[name] = value;
        }

        if (content is not null)
        {
            request.Headers.ContentLength = content.Length;
        }

        using var body = new MemoryStream();
        var features = new Microsoft.AspNetCore.Http.Features.FeatureCollection();
        var response = new Microsoft.AspNetCore.Http.Features.HttpResponseFeature();
        features.Set<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>(request);
        features.Set<Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature>(new BodyDetection(content is not null));
        features.Set<Microsoft.AspNetCore.Http.Features.IHttpResponseFeature>(response);
        var responseBody = new StreamResponseBodyFeature(body);
        features.Set<Microsoft.AspNetCore.Http.Features.IHttpResponseBodyFeature>(responseBody);
        features.Set<Microsoft.AspNetCore.Http.Features.IHttpRequestLifetimeFeature>(new Microsoft.AspNetCore.Http.Features.HttpRequestLifetimeFeature { RequestAborted = ct });
        features.Set<Microsoft.AspNetCore.Http.Features.IHttpConnectionFeature>(new Microsoft.AspNetCore.Http.Features.HttpConnectionFeature
        {
            RemoteIpAddress = remote,
            LocalIpAddress = IPAddress.Loopback,
        });
        await using var scope = _app.Services.CreateAsyncScope();
        var ctx = new DefaultHttpContext(features) { RequestServices = scope.ServiceProvider };
        if (caller is not null)
        {
            ctx.Items[InnerKey] = true;
            ctx.Items[NameKey] = caller.Name;
            ctx.Items[AddressKey] = caller.Address;
        }

        await pipeline(ctx).ConfigureAwait(false);
        await responseBody.CompleteAsync().ConfigureAwait(false);
        return (ctx.Response.StatusCode, response.Headers, body.ToArray());
    }

    private sealed class BodyDetection(bool canHaveBody) : Microsoft.AspNetCore.Http.Features.IHttpRequestBodyDetectionFeature
    {
        public bool CanHaveBody => canHaveBody;
    }

    /// <summary>A request that changes something: written to the log with the client's name.</summary>
    internal void Audit(HttpContext ctx, string what) => _log($"API ({ClientName(ctx)}): {what}");

    /// <summary>
    /// Runs a request that changes something: refused (403) below <paramref name="level"/>; device control needs
    /// <c>"confirm": true</c>; above the read level the person at the app is asked (when there is one). Every outcome
    /// goes to the log and the audit file, so refusals and failures are on record too.
    /// </summary>
    internal async Task<T> ChangeAsync<T>(HttpContext ctx, ApiLevel level, string action, bool confirm, Func<Task<T>> body)
    {
        var change = new ApiChange(ClientName(ctx), ClientAddress(ctx), level, action);
        if (Options.Level < level)
        {
            Refuse(change);
        }

        if (level == ApiLevel.DeviceControl && !confirm)
        {
            Record(change, "refused: not confirmed");
            throw new ApiException(StatusCodes.Status400BadRequest, HttpMethods.IsDelete(ctx.Request.Method)
                ? "Device control needs ?confirm=true on the request."
                : "Device control needs \"confirm\": true in the body.");
        }

        if (level > ApiLevel.Read && Options.Approve is { } approve && !await approve(change, ctx.RequestAborted).ConfigureAwait(false))
        {
            Record(change, "refused by the person at the app");
            throw new ApiException(StatusCodes.Status403Forbidden, "Refused by the person at the app.");
        }

        _log($"API ({change.Client}): {action}");
        try
        {
            var result = await body().ConfigureAwait(false);
            Record(change, "ok");
            return result;
        }
        catch (Exception ex)
        {
            Record(change, $"failed: {ApiErrors.Describe(ex).Error}");
            throw;
        }
    }

    /// <summary>
    /// Runs a change request's checks (device heard, object, value …). When they fail below the needed level, the
    /// client is told about the level first (as <see cref="ChangeAsync"/> would once they pass), not about the input.
    /// </summary>
    internal T Prepare<T>(HttpContext ctx, ApiLevel level, string roughAction, Func<T> prepare)
    {
        try
        {
            return prepare();
        }
        catch (Exception) when (Options.Level < level)
        {
            Refuse(new ApiChange(ClientName(ctx), ClientAddress(ctx), level, roughAction));
            throw;
        }
    }

    /// <summary>Refuse (403, logged) before any device traffic when the server is below <paramref name="level"/>.</summary>
    internal void RequireLevel(HttpContext ctx, ApiLevel level, string roughAction)
    {
        if (Options.Level < level)
        {
            Refuse(new ApiChange(ClientName(ctx), ClientAddress(ctx), level, roughAction));
        }
    }

    private void Refuse(ApiChange change)
    {
        Record(change, "refused: level");
        throw new ApiException(StatusCodes.Status403Forbidden,
            $"This API is {Describe(Options.Level)}. To {change.Action} it needs the {ApiEndpoints.Name(change.Level)} level: {(change.Level == ApiLevel.Write ? "bactb serve --allow-writes" : "bactb serve --allow-device-control")}, or the level on the app's API tab.");
    }

    /// <summary>
    /// Start a job that changes a device: level, confirm and approval first (as any change), one job of a kind at a time.
    /// The audit file gets a line when it starts and another with how it ended. <paramref name="ready"/> replaces the
    /// one-of-a-kind check, and opens what the job needs; what it throws refuses the request.
    /// </summary>
    internal async Task<JobView> ChangeJobAsync(HttpContext ctx, ApiLevel level, string kind, string action, bool confirm, Func<JobManager.Job, CancellationToken, Task<object?>> work, Func<Task>? ready = null)
    {
        var change = new ApiChange(ClientName(ctx), ClientAddress(ctx), level, action);
        return await ChangeAsync(ctx, level, action, confirm, async () =>
        {
            // Checked here, after the approval: the person at the app may have taken a while to answer.
            if (ready is not null)
            {
                await ready().ConfigureAwait(false);
            }
            else if (Jobs.Running(kind) is { } running)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"A {kind} is already running: {running.Id}.");
            }

            return Jobs.Start(kind, async (job, ct) =>
            {
                try
                {
                    var result = await work(job, ct).ConfigureAwait(false);
                    Record(change, $"{job.Id} succeeded");
                    return result;
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    Record(change, $"{job.Id} cancelled");
                    throw;
                }
                catch (Exception ex)
                {
                    Record(change, $"{job.Id} failed: {ApiErrors.Describe(ex).Error}");
                    throw;
                }
            });
        }).ConfigureAwait(false);
    }

    private void Record(ApiChange change, string outcome)
    {
        try
        {
            Options.Audit?.Write(change, outcome);
        }
        catch (IOException ex)
        {
            _log($"API: could not write the audit file {Options.Audit?.Path}: {ex.Message}");
        }
        catch (UnauthorizedAccessException ex)
        {
            _log($"API: could not write the audit file {Options.Audit?.Path}: {ex.Message}");
        }
    }

    /// <summary>COV subscriptions made by API clients (the window's own watches are not theirs to list or cancel).</summary>
    internal System.Collections.Concurrent.ConcurrentDictionary<uint, BACnetToolbox.Engine.Explorer.CovWatch> Subscriptions { get; } = new();

    /// <summary>Devices without an instance heard by POST /who-am-i, by serial number (for POST /you-are).</summary>
    internal System.Collections.Concurrent.ConcurrentDictionary<string, BACnetToolbox.Engine.Explorer.UnconfiguredDevice> Unconfigured { get; } = new(StringComparer.Ordinal);

    /// <summary>Every mapped route as "GET /api/v1/status" (for the OpenAPI check).</summary>
    public IReadOnlyList<string> Routes =>
    [
        .. ((Microsoft.AspNetCore.Routing.IEndpointRouteBuilder)_app).DataSources
            .SelectMany(d => d.Endpoints)
            .OfType<Microsoft.AspNetCore.Routing.RouteEndpoint>()
            .SelectMany(e => (e.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.HttpMethodMetadata>()?.HttpMethods ?? ["*"]).Select(m => $"{m} /{e.RoutePattern.RawText!.TrimStart('/')}")),
    ];

    internal bool SlowLink => Session.Port is { LocalMac.Length: 1 };

    private async Task CheckTokenAsync(HttpContext ctx, RequestDelegate next)
    {
        if (ctx.Items.ContainsKey(InnerKey))
        {
            // An MCP tool call: its caller was checked (and counted) when the MCP message came in.
            await next(ctx).ConfigureAwait(false);
            return;
        }

        var header = ctx.Request.Headers.Authorization.ToString();
        var ok = header.StartsWith("Bearer ", StringComparison.Ordinal)
            && CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(header[7..].Trim())), _tokenHash);
        if (!ok)
        {
            ctx.Response.Headers.WWWAuthenticate = "Bearer";
            await WriteErrorAsync(ctx, new ApiErrorView(StatusCodes.Status401Unauthorized, "Send the API token: 'Authorization: Bearer <token>' (shown when the server started).")).ConfigureAwait(false);
            return;
        }

        if (!McpServer.IsMcpPath(ctx))
        {
            // MCP messages are counted under the name the assistant gives in initialize (McpServer).
            ctx.Items[ClientKey] = Clients.Seen(ctx);
        }

        await next(ctx).ConfigureAwait(false);
    }

    internal const string ClientKey = "bactb.client";

    private async Task HandleErrorsAsync(HttpContext ctx, RequestDelegate next)
    {
        try
        {
            await next(ctx).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested)
        {
            // The client went away.
        }

#pragma warning disable CA1031 // every failure becomes a JSON error for the client
        catch (Exception ex) when (!ctx.Response.HasStarted)
#pragma warning restore CA1031
        {
            var error = ApiErrors.Describe(ex);
            if (error.Status == StatusCodes.Status500InternalServerError)
            {
                _log($"API: unexpected error on {ctx.Request.Method} {ctx.Request.Path}: {ex}");
            }

            await WriteErrorAsync(ctx, error).ConfigureAwait(false);
        }
    }

    internal static Task WriteErrorAsync(HttpContext ctx, ApiErrorView error)
    {
        ctx.Response.StatusCode = error.Status;
        return ctx.Response.WriteAsJsonAsync(error, Json);
    }

    private void Hook()
    {
        void On<T>(Action<Action<T>> add, Action<Action<T>> remove, Action<T> handler)
        {
            add(handler);
            _unhook.Add(() => remove(handler));
        }

        On<DiscoveredDevice>(h => Session.DeviceHeard += h, h => Session.DeviceHeard -= h, d => Events.Publish("device", ApiJson.Device(d)));
        On<RouterInfo>(h => Session.RouterHeard += h, h => Session.RouterHeard -= h, r => Events.Publish("router", ApiJson.Router(r)));
        On<CovUpdate>(h => Session.CovUpdated += h, h => Session.CovUpdated -= h, u => Events.Publish("cov", ApiJson.Cov(u)));
        On<EventReceived>(h => Session.EventHeard += h, h => Session.EventHeard -= h, e => Events.Publish("event", AlarmEndpoints.Notification(e)));
        On<string>(h => Session.Log += h, h => Session.Log -= h, m => Events.Publish("log", m));
        On<bool>(h => Session.ConnectionChanged += h, h => Session.ConnectionChanged -= h, c => Events.Publish("connection", new ConnectionView(c, Session.Port?.Name)));
        Action<IDatalinkPort, string> lost = (port, why) =>
        {
            Events.Publish("connection", new ConnectionView(false, port.Name, why));
            if (Options.DisconnectWhenLost)
            {
                _log($"Connection lost: {why}. Disconnecting.");
                _ = Task.Run(() => Session.DisconnectAsync());
            }
        };
        Session.ConnectionLost += lost;
        _unhook.Add(() => Session.ConnectionLost -= lost);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var u in _unhook)
        {
            u();
        }

        _unhook.Clear();
        Jobs.CancelAll();
        await Simulators.DisposeAsync().ConfigureAwait(false);
        await Analyzers.IdleAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

        // Recipient_List entries added through the API go with it, as they would with the connection.
        if (Session.Enrolments.Any(e => e.Owner == EnrolmentOwner))
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await Session.UnenrolAsync(EnrolmentOwner, limit.Token).ConfigureAwait(false);
        }

        Events.CompleteAll();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            await _app.StopAsync(stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        await _app.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>No listener: requests only come in process (<see cref="ApiOptions.Listening"/> off).</summary>
    private sealed class NoServer : Microsoft.AspNetCore.Hosting.Server.IServer
    {
        public Microsoft.AspNetCore.Http.Features.IFeatureCollection Features { get; } = new Microsoft.AspNetCore.Http.Features.FeatureCollection();

        public Task StartAsync<TContext>(Microsoft.AspNetCore.Hosting.Server.IHttpApplication<TContext> application, CancellationToken cancellationToken)
            where TContext : notnull => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public void Dispose()
        {
        }
    }

    /// <summary>The host must not take Ctrl+C or process exit: the CLI and the window stop the server themselves.</summary>
    private sealed class QuietLifetime : IHostLifetime
    {
        public Task WaitForStartAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }
}
