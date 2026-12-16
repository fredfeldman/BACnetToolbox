using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>Who an MCP message comes from: the name the assistant gives in <c>initialize</c>, and its address.</summary>
/// <summary>Runs one API request for a tool: method, path with query (/api/v1/…), JSON body; returns status and body.</summary>
public delegate Task<(int Status, string Body)> McpInvoker(McpCaller caller, string method, string pathAndQuery, string? json, CancellationToken ct);

public sealed class McpCaller(string name, string address, IPAddress? ip = null)
{
    public string Name { get; internal set; } = name;

    public string Address { get; } = address;

    internal IPAddress? Ip { get; } = ip;

    internal DateTime CreatedUtc { get; } = DateTime.UtcNow;
}

/// <summary>
/// The Model Context Protocol side of the API, for AI assistants: JSON-RPC 2.0 with <c>initialize</c>, <c>ping</c>,
/// <c>tools/list</c> and <c>tools/call</c>. Each tool runs the matching API route in process, so the server's level,
/// <c>confirm</c>, the app's approval and the audit file apply exactly as over HTTP; an assistant cannot raise the level.
/// Served at <c>POST /api/v1/mcp</c> (Streamable HTTP, JSON answers) and over stdio by <c>bactb mcp</c>.
/// </summary>
public sealed class McpServer
{
    /// <summary>Newest first; the first is offered when the client asks for one we do not know.</summary>
    public static readonly IReadOnlyList<string> ProtocolVersions = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

    public const string Path = ApiServer.BasePath + "/mcp";

    private const int MaxSessions = 256;

    private const string Instructions =
        "BACnet Tool Box: these tools act on a live BACnet network through this server's connection. "
        + "The server's level (get_status: read, write or device-control) decides what is allowed; it cannot be raised from here. "
        + "Before any tool that changes a device (write_property, relinquish, subscribe_cov, create_object, delete_object, time_sync, send_text_message, you_are, the *_all broadcasts, device_communication_control, reinitialize_device), "
        + "tell the person exactly what will change and wait for their OK; the person at the app may also be asked. "
        + "Device-control tools need confirm: true. connect needs an interface the person names (list_networks shows them); never guess one. "
        + "Objects are written like av:1 or analog-value,1; properties like present-value or pv.";

    /// <summary>Plain JSON text (no \u0027 escapes): answers go to programs, never into a web page.</summary>
    public static readonly JsonSerializerOptions Plain = new() { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly Func<CancellationToken, Task<ApiLevel>> _level;
    private readonly McpInvoker _invoke;
    private readonly ConcurrentDictionary<string, McpCaller> _sessions = new();

    /// <summary>
    /// An MCP server over API requests: in process for <see cref="ApiServer"/>, or over HTTP to a running API
    /// (<c>bactb mcp --url</c>). <paramref name="level"/> is the API's level, for listing the tools it allows.
    /// </summary>
    public McpServer(Func<CancellationToken, Task<ApiLevel>> level, McpInvoker invoke)
    {
        _level = level;
        _invoke = invoke;
    }

    internal static bool IsMcpPath(HttpContext ctx) => ctx.Request.Path.Equals(Path, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Handles one message (or a batch) and returns the answer, or null when there is nothing to answer
    /// (notifications and responses).
    /// </summary>
    public async Task<string?> HandleAsync(string message, McpCaller caller, CancellationToken ct)
    {
        JsonNode? node;
        try
        {
            node = JsonNode.Parse(message);
        }
        catch (JsonException ex)
        {
            return Error(null, -32700, "Parse error: " + ex.Message).ToJsonString(Plain);
        }

        return (await HandleAsync(node, caller, ct).ConfigureAwait(false))?.ToJsonString(Plain);
    }

    internal async Task<JsonNode?> HandleAsync(JsonNode? node, McpCaller caller, CancellationToken ct)
    {
        if (node is JsonArray batch)
        {
            if (batch.Count == 0)
            {
                return Error(null, -32600, "Invalid request: empty batch.");
            }

            var answers = new JsonArray();
            foreach (var item in batch)
            {
                if (await HandleOneAsync(item, caller, ct).ConfigureAwait(false) is { } a)
                {
                    answers.Add(a);
                }
            }

            return answers.Count == 0 ? null : answers;
        }

        return await HandleOneAsync(node, caller, ct).ConfigureAwait(false);
    }

    private async Task<JsonNode?> HandleOneAsync(JsonNode? node, McpCaller caller, CancellationToken ct)
    {
        if (node is not JsonObject msg || msg["jsonrpc"]?.GetValueKind() != JsonValueKind.String || (string?)msg["jsonrpc"] != "2.0")
        {
            return Error(null, -32600, "Invalid request: send a JSON-RPC 2.0 object.");
        }

        var id = msg["id"]?.DeepClone();
        if (msg["method"] is not JsonValue methodValue || methodValue.GetValueKind() != JsonValueKind.String)
        {
            // A response to something we never send, or junk without an id: nothing to answer.
            return id is null || msg.ContainsKey("result") || msg.ContainsKey("error") ? null : Error(id, -32600, "Invalid request: no method.");
        }

        var method = (string)methodValue!;
        var parameters = msg["params"] as JsonObject;
        if (!msg.ContainsKey("id"))
        {
            // Notifications (initialized, cancelled, …) need no answer.
            return null;
        }

        try
        {
            JsonNode result = method switch
            {
                "initialize" => Initialize(parameters, caller),
                "ping" => new JsonObject(),
                "tools/list" => new JsonObject { ["tools"] = McpTools.List(await _level(ct).ConfigureAwait(false)) },
                "tools/call" => await CallAsync(parameters, caller, ct).ConfigureAwait(false),
                _ => throw new McpProtocolException(-32601, $"Method not found: {method}. This server offers tools only."),
            };
            return new JsonObject { ["jsonrpc"] = "2.0", ["id"] = id, ["result"] = result };
        }
        catch (McpProtocolException ex)
        {
            return Error(id, ex.Code, ex.Message);
        }
    }

    private static JsonObject Initialize(JsonObject? parameters, McpCaller caller)
    {
        var asked = (string?)(parameters?["protocolVersion"] as JsonValue);
        var version = asked is not null && ProtocolVersions.Contains(asked) ? asked : ProtocolVersions[0];
        if (parameters?["clientInfo"]?["name"] is JsonValue n && n.GetValueKind() == JsonValueKind.String)
        {
            var name = new string([.. ((string)n!).Where(c => !char.IsControl(c)).Take(32)]).Trim();
            if (name.Length > 0)
            {
                caller.Name = $"{name} (MCP)";
            }
        }

        return new JsonObject
        {
            ["protocolVersion"] = version,
            ["capabilities"] = new JsonObject { ["tools"] = new JsonObject { ["listChanged"] = false } },
            ["serverInfo"] = new JsonObject { ["name"] = "bactb", ["title"] = "BACnet Tool Box", ["version"] = ApiServer.Version },
            ["instructions"] = Instructions,
        };
    }

    private async Task<JsonNode> CallAsync(JsonObject? parameters, McpCaller caller, CancellationToken ct)
    {
        var name = (string?)(parameters?["name"] as JsonValue) ?? throw new McpProtocolException(-32602, "tools/call needs params.name.");
        var tool = McpTools.Find(name) ?? throw new McpProtocolException(-32602, $"Unknown tool: {name}.");
        var args = parameters!["arguments"] as JsonObject ?? [];
        string text;
        bool failed;
        try
        {
            var request = tool.Request(new McpArgs(args));
            var (status, body) = await _invoke(caller, request.Method, request.Path + request.Query.ToUriComponent(), request.Json, ct).ConfigureAwait(false);
            if (status == StatusCodes.Status202Accepted && request.Method == HttpMethods.Post)
            {
                (status, body) = await WaitForJobAsync(caller, body, ct).ConfigureAwait(false);
            }

            text = body.Length > 0 ? body : $"{{\"status\":{status}}}";
            failed = status >= 400;
        }
        catch (ArgumentException ex)
        {
            // Bad arguments are the tool's answer, so the assistant can correct them.
            text = JsonSerializer.Serialize(new ApiErrorView(StatusCodes.Status400BadRequest, ex.Message), ApiServer.Json);
            failed = true;
        }

        return new JsonObject
        {
            ["content"] = new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }),
            ["isError"] = failed,
        };
    }

    /// <summary>Long operations answer 202 with a job; the tool waits for it, so the assistant gets the result in one call.</summary>
    private async Task<(int, string)> WaitForJobAsync(McpCaller caller, string accepted, CancellationToken ct)
    {
        var id = (string?)(JsonNode.Parse(accepted)?["id"] as JsonValue);
        if (id is null)
        {
            return (StatusCodes.Status202Accepted, accepted);
        }

        var until = DateTime.UtcNow.AddSeconds(ApiEndpoints.MaxDiscoverSeconds + 30);
        var last = (StatusCodes.Status202Accepted, accepted);
        while (DateTime.UtcNow < until)
        {
            await Task.Delay(200, ct).ConfigureAwait(false);
            last = await _invoke(caller, HttpMethods.Get, $"{ApiServer.BasePath}/jobs/{Uri.EscapeDataString(id)}", null, ct).ConfigureAwait(false);
            if (last.Item1 != StatusCodes.Status200OK || (string?)(JsonNode.Parse(last.Item2)?["state"] as JsonValue) != "running")
            {
                return last;
            }
        }

        return last;
    }

    private static JsonObject Error(JsonNode? id, int code, string message) => new()
    {
        ["jsonrpc"] = "2.0",
        ["id"] = id,
        ["error"] = new JsonObject { ["code"] = code, ["message"] = message },
    };

    /// <summary>Streamable HTTP: POST carries messages (JSON answers, no server stream), DELETE ends a session.</summary>
    internal static void Map(WebApplication app, ApiServer server)
    {
        var mcp = server.Mcp;
        app.MapPost(Path, async (HttpContext ctx) =>
        {
            if (Refuse(ctx) is { } refused)
            {
                return refused;
            }

            McpCaller caller;
            var sessionId = ctx.Request.Headers["Mcp-Session-Id"].ToString();
            if (sessionId.Length > 0)
            {
                if (!mcp._sessions.TryGetValue(sessionId, out caller!))
                {
                    return Results.Json(new ApiErrorView(StatusCodes.Status404NotFound, "Unknown MCP session (the server was restarted?): initialize again."), ApiServer.Json, statusCode: StatusCodes.Status404NotFound);
                }
            }
            else
            {
                caller = new McpCaller(ApiServer.ClientName(ctx), ApiServer.ClientAddress(ctx), ctx.Connection.RemoteIpAddress);
            }

            JsonNode? node;
            try
            {
                using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
                node = JsonNode.Parse(await reader.ReadToEndAsync(ctx.RequestAborted).ConfigureAwait(false));
            }
            catch (JsonException ex)
            {
                return Results.Json(Error(null, -32700, "Parse error: " + ex.Message), statusCode: StatusCodes.Status400BadRequest);
            }

            var initializing = node is JsonObject { } o && (string?)(o["method"] as JsonValue) == "initialize" && o.ContainsKey("id");
            var answer = await mcp.HandleAsync(node, caller, ctx.RequestAborted).ConfigureAwait(false);
            if (initializing && sessionId.Length == 0)
            {
                sessionId = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
                mcp.Remember(sessionId, caller);
                ctx.Response.Headers["Mcp-Session-Id"] = sessionId;
            }

            ctx.Items[ApiServer.NameKey] = caller.Name;
            ctx.Items[ApiServer.ClientKey] = server.Clients.Seen(ctx);
            return answer is null ? Results.StatusCode(StatusCodes.Status202Accepted) : Results.Text(answer.ToJsonString(Plain), "application/json", Encoding.UTF8);
        });

        app.MapDelete(Path, (HttpContext ctx) =>
        {
            if (Refuse(ctx) is { } refused)
            {
                return refused;
            }

            var sessionId = ctx.Request.Headers["Mcp-Session-Id"].ToString();
            return mcp._sessions.TryRemove(sessionId, out _) ? Results.NoContent() : Results.NotFound();
        });
    }

    /// <summary>
    /// A page in a browser must not reach the API through a name that points at this PC (DNS rebinding): requests that
    /// carry an Origin other than the server's own are refused. An unknown protocol version is refused too.
    /// </summary>
    private static IResult? Refuse(HttpContext ctx)
    {
        var origin = ctx.Request.Headers.Origin.ToString();
        if (origin.Length > 0 && (!Uri.TryCreate(origin, UriKind.Absolute, out var o) || !string.Equals(o.Authority, ctx.Request.Host.Value, StringComparison.OrdinalIgnoreCase)))
        {
            return Results.Json(new ApiErrorView(StatusCodes.Status403Forbidden, "Requests from web pages on other sites are refused."), ApiServer.Json, statusCode: StatusCodes.Status403Forbidden);
        }

        var version = ctx.Request.Headers["MCP-Protocol-Version"].ToString();
        if (version.Length > 0 && !ProtocolVersions.Contains(version))
        {
            return Results.Json(new ApiErrorView(StatusCodes.Status400BadRequest, $"Unsupported MCP protocol version {version}; this server speaks {string.Join(", ", ProtocolVersions)}."), ApiServer.Json, statusCode: StatusCodes.Status400BadRequest);
        }

        return null;
    }

    private void Remember(string id, McpCaller caller)
    {
        _sessions[id] = caller;
        if (_sessions.Count > MaxSessions)
        {
            foreach (var old in _sessions.OrderBy(s => s.Value.CreatedUtc).Take(_sessions.Count - MaxSessions))
            {
                _sessions.TryRemove(old.Key, out _);
            }
        }
    }

    private sealed class McpProtocolException(int code, string message) : Exception(message)
    {
        public int Code { get; } = code;
    }
}
