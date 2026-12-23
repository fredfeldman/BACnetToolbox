using System.Collections.Concurrent;
using System.CommandLine;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using BACnetToolbox.Api;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport.Agent;

namespace BACnetToolbox.Cli;

/// <summary>
/// <c>bactb mcp</c>: the API's tools for an AI assistant over stdio (one JSON-RPC message per line). On its own it holds
/// a session in this process and listens on no network port; with --url it passes the messages to a running API (the
/// app's or a bactb serve), whose level and approval then apply. Nothing but MCP messages is written to stdout.
/// </summary>
internal static class McpCommand
{
    public static Command Build()
    {
        var connect = new Option<bool>("--connect")
        {
            Description = "Connect at start with the usual datalink options (-i, --bbmd, --ipv6, --mstp, --sc …). Without it, the assistant connects over B/IP with the connect tool.",
        };
        var allowWrites = new Option<bool>("--allow-writes") { Description = "Offer write_property, relinquish, COV subscriptions, create_object, time_sync and send_text_message (one device each)." };
        var allowControl = new Option<bool>("--allow-device-control")
        {
            Description = "Also offer DeviceCommunicationControl, ReinitializeDevice, delete_object, you_are and the broadcasts time_sync_all and send_text_message_all (each call must carry confirm: true). Implies --allow-writes.",
        };
        var audit = new Option<string?>("--audit")
        {
            Description = "Audit file (JSON lines). Default with --allow-writes or --allow-device-control: bactb-api-audit.jsonl in the current folder.",
        };
        var url = new Option<string?>("--url")
        {
            Description = "Use a running API instead (the app's API tab or bactb serve), e.g. http://127.0.0.1:47880/api/v1/. Its token comes from BACTB_API_TOKEN; its level applies.",
        };
        var fingerprint = new Option<string?>("--fingerprint")
        {
            Description = "With an https --url: the server certificate's SHA-256 fingerprint as the server printed it (for a certificate made in memory).",
        };
        var cmd = new Command("mcp", "Serve the API's tools to an AI assistant over stdio (Model Context Protocol). Add it to the assistant as a command, e.g. "
            + "'bactb mcp' or 'bactb mcp --connect -i 127.0.0.1'. Read only by default; --allow-writes and --allow-device-control offer more, with every change in an audit file. "
            + "Messages go to stdout; everything else to stderr.")
        {
            connect, allowWrites, allowControl, audit, url, fingerprint,
        };
        foreach (var o in Connection.Global)
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            if (p.GetValue(url) is { } remote)
            {
                if (p.GetValue(connect) || p.GetValue(allowWrites) || p.GetValue(allowControl) || p.GetValue(audit) is not null)
                {
                    throw new ArgumentException("With --url the running API decides the connection, level and audit file: leave out --connect, --allow-writes, --allow-device-control and --audit.");
                }

                return await BridgeAsync(remote, p.GetValue(fingerprint), ct);
            }

            var level = p.GetValue(allowControl) ? ApiLevel.DeviceControl : p.GetValue(allowWrites) ? ApiLevel.Write : ApiLevel.Read;
            var auditPath = p.GetValue(audit) ?? (level > ApiLevel.Read ? "bactb-api-audit.jsonl" : null);
            var auditFile = auditPath is null ? null : new AuditFile(auditPath);

            await using var session = new ToolboxSession();
            session.Log += Console.Error.WriteLine;
            if (p.GetValue(connect))
            {
                var port = await Connection.OpenPortAsync(p, ct);
                session.Attach(port, new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(p.GetValue(Connection.Timeout)), Retries = p.GetValue(Connection.Retries) });
            }

            await using var server = await ApiServer.StartAsync(session, new ApiOptions
            {
                Listening = false,
                Token = ApiOptions.NewToken(),
                Level = level,
                Audit = auditFile,
                KnownAgentsPath = Connection.KnownAgentsPath,
                AgentToken = Environment.GetEnvironmentVariable("BACTB_AGENT_TOKEN"),
            }, Console.Error.WriteLine, ct);
            if (auditFile is not null)
            {
                Console.Error.WriteLine($"Audit file: {auditFile.Path}");
            }

            var caller = new McpCaller("bactb mcp", "stdio");
            Console.Error.WriteLine("MCP on stdio; waiting for the assistant…");
            await StdioAsync((line, c) => server.Mcp.HandleAsync(line, caller, c), ct);
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>
    /// Reads messages from stdin, one per line, and handles each as it comes (an approval in the app may take a while,
    /// and the assistant may ping meanwhile); answers are written one per line. notifications/cancelled stops a call.
    /// Returns at the end of stdin.
    /// </summary>
    private static async Task StdioAsync(Func<string, CancellationToken, Task<string?>> handle, CancellationToken ct)
    {
        using var input = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false));
        await using var output = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true, NewLine = "\n" };
        using var writing = new SemaphoreSlim(1);
        var running = new ConcurrentDictionary<string, CancellationTokenSource>();
        var tasks = new ConcurrentDictionary<Task, bool>();
        while (await input.ReadLineAsync(ct) is { } line)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            var (id, method, cancels) = Peek(line);
            if (method == "notifications/cancelled" && cancels is not null && running.TryGetValue(cancels, out var stop))
            {
                await stop.CancelAsync();
                continue;
            }

            var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (id is not null)
            {
                running[id] = cts;
            }

            Task task = null!;
            task = Task.Run(async () =>
            {
                try
                {
                    string? answer;
                    try
                    {
                        answer = await handle(line, cts.Token);
                    }
                    catch (OperationCanceledException) when (cts.IsCancellationRequested)
                    {
                        // Cancelled by the assistant: no answer is sent.
                        return;
                    }

                    if (answer is not null)
                    {
                        await writing.WaitAsync(CancellationToken.None);
                        try
                        {
                            await output.WriteLineAsync(answer);
                        }
                        finally
                        {
                            writing.Release();
                        }
                    }
                }
                finally
                {
                    if (id is not null)
                    {
                        running.TryRemove(id, out _);
                    }

                    cts.Dispose();
                    tasks.TryRemove(task, out _);
                }
            }, CancellationToken.None);
            tasks[task] = true;
        }

        await Task.WhenAll(tasks.Keys);
    }

    /// <summary>The id and method of a message, and the request a cancellation names (ids compared as JSON text).</summary>
    private static (string? Id, string? Method, string? Cancels) Peek(string line)
    {
        try
        {
            if (JsonNode.Parse(line) is JsonObject o)
            {
                return (o["id"]?.ToJsonString(), (string?)(o["method"] as JsonValue), o["params"]?["requestId"]?.ToJsonString());
            }
        }
        catch (JsonException)
        {
        }
        catch (InvalidOperationException)
        {
        }

        return (null, null, null);
    }

    /// <summary>
    /// Serves the tools here and runs each as a request to a running API's REST routes, with its token and the
    /// assistant's name in X-Client-Name, so its level, approval and audit apply. (Not through its /mcp: some security
    /// software rewrites HTTP whose path ends in /mcp.)
    /// </summary>
    private static async Task<int> BridgeAsync(string remote, string? fingerprint, CancellationToken ct)
    {
        var token = Environment.GetEnvironmentVariable("BACTB_API_TOKEN");
        if (string.IsNullOrEmpty(token))
        {
            throw new ArgumentException("Set BACTB_API_TOKEN to the API's token (the app's API tab: Copy token; bactb serve prints it).");
        }

        var baseUrl = ApiBase(remote);
        using var handler = new SocketsHttpHandler();
        if (fingerprint is not null)
        {
            var want = fingerprint.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal);
            handler.SslOptions.RemoteCertificateValidationCallback = (_, cert, _, _) =>
                cert is not null && string.Equals(AgentConnection.FingerprintOf(cert).Replace(":", "", StringComparison.Ordinal), want, StringComparison.OrdinalIgnoreCase);
        }

        // Discover waits up to 5 minutes and the person at the app may take a while to answer.
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);

        async Task<(int, string)> InvokeAsync(McpCaller caller, string method, string pathAndQuery, string? json, CancellationToken c)
        {
            var relative = pathAndQuery.StartsWith(ApiServer.BasePath + "/", StringComparison.Ordinal) ? pathAndQuery[(ApiServer.BasePath.Length + 1)..] : pathAndQuery.TrimStart('/');
            using var request = new HttpRequestMessage(new HttpMethod(method), new Uri(baseUrl, relative));
            request.Headers.Add("X-Client-Name", caller.Name);
            if (json is not null)
            {
                request.Content = new StringContent(json, Encoding.UTF8, "application/json");
            }

            try
            {
                using var response = await http.SendAsync(request, c);
                return ((int)response.StatusCode, await response.Content.ReadAsStringAsync(c));
            }
            catch (HttpRequestException ex)
            {
                return (502, JsonSerializer.Serialize(new ApiErrorView(502, $"The API at {baseUrl} did not answer: {ex.Message}"), McpServer.Plain));
            }
        }

        async Task<ApiLevel> LevelAsync(CancellationToken c)
        {
            var (status, body) = await InvokeAsync(new McpCaller("bactb mcp", "stdio"), "GET", ApiServer.BasePath + "/status", null, c);
            if (status != 200)
            {
                throw new InvalidOperationException($"The API at {baseUrl} answered {status}: {body}");
            }

            return (string?)(JsonNode.Parse(body)?["level"] as JsonValue) switch
            {
                "write" => ApiLevel.Write,
                "device-control" => ApiLevel.DeviceControl,
                _ => ApiLevel.Read,
            };
        }

        // Fail at start (wrong token, wrong address) rather than at the assistant's first call.
        var level = await LevelAsync(ct);
        Console.Error.WriteLine($"MCP on stdio, for the API at {baseUrl} ({ApiServer.Describe(level)}); waiting for the assistant…");
        var mcp = new McpServer(LevelAsync, InvokeAsync);
        var caller = new McpCaller("bactb mcp", "stdio");
        await StdioAsync((line, c) => mcp.HandleAsync(line, caller, c), ct);
        return Commands.Ok;
    }

    /// <summary>http://host:port/api/v1 (or …/api/v1/mcp) → http://host:port/api/v1/.</summary>
    internal static Uri ApiBase(string remote)
    {
        if (!Uri.TryCreate(remote.Trim(), UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https"))
        {
            throw new ArgumentException($"--url {remote}: give the API's address, e.g. http://127.0.0.1:47880/api/v1/.");
        }

        var path = u.AbsolutePath.TrimEnd('/');
        if (path.EndsWith("/mcp", StringComparison.OrdinalIgnoreCase))
        {
            path = path[..^4];
        }

        if (path.Length == 0)
        {
            path = ApiServer.BasePath;
        }

        return new UriBuilder(u) { Path = path + "/", Query = "" }.Uri;
    }
}
