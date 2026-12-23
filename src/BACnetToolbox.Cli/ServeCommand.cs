using System.CommandLine;
using System.Net;
using BACnetToolbox.Api;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Hosting;
using BACnetToolbox.Transport.Sc;

namespace BACnetToolbox.Cli;

/// <summary>
/// <c>bactb serve</c>: the integration API (HTTP + JSON, event stream) over one session, for scripts, CI, dashboards
/// and assistants. Loopback only unless --listen names another address, and then over TLS. Read only unless
/// --allow-writes or --allow-device-control; changes are written to an audit file.
/// </summary>
internal static class ServeCommand
{
    public static Command Build()
    {
        var listen = new Option<string>("--listen")
        {
            Description = "Address to listen on. Default 127.0.0.1 (this PC only). Any other address is served over TLS, with --api-cert or a certificate made in memory for this run (its fingerprint is printed).",
            DefaultValueFactory = _ => "127.0.0.1",
        };
        var httpPort = new Option<int>("--http-port")
        {
            Description = $"TCP port of the API; 0 picks a free one.",
            DefaultValueFactory = _ => ApiOptions.DefaultPort,
        };
        var connect = new Option<bool>("--connect")
        {
            Description = "Connect at start with the usual datalink options (-i, --bbmd, --ipv6, --mstp, --sc …). Without it, a client connects over B/IP with POST /connection.",
        };
        var cert = new Option<string?>("--api-cert") { Description = "TLS certificate with its private key for a non-loopback --listen: .pfx/.p12, .pem with the .key next to it, or store:THUMBPRINT." };
        var certPassword = new Option<string?>("--api-cert-password") { Description = "Password of the .pfx. Default: the BACTB_API_CERT_PASSWORD environment variable." };
        var allowWrites = new Option<bool>("--allow-writes") { Description = "Let clients write properties, relinquish priorities, make COV subscriptions, create objects, and set the clock of or send a text message to one device." };
        var allowControl = new Option<bool>("--allow-device-control")
        {
            Description = "Also let clients send DeviceCommunicationControl and ReinitializeDevice, delete objects, assign instances (You-Are) and broadcast the time or a text message to every device (each request must carry \"confirm\": true). Implies --allow-writes.",
        };
        var audit = new Option<string?>("--audit")
        {
            Description = "Audit file (JSON lines: time, client, action, outcome; never passwords or the token). Default with --allow-writes or --allow-device-control: bactb-api-audit.jsonl in the current folder.",
        };
        var duration = Durations.Until();
        var cmd = new Command("serve", "Run the integration API: HTTP + JSON under /api/v1 with an event stream and an OpenAPI description at /api/v1/openapi.json. "
            + "Every request needs the token printed at start (or set BACTB_API_TOKEN). Read only by default: clients can connect over B/IP, discover, read and decode, and nothing on a device changes; "
            + "--allow-writes and --allow-device-control open more, with every change written to an audit file.")
        {
            listen, httpPort, connect, cert, certPassword, allowWrites, allowControl, audit, duration,
        };
        foreach (var o in Connection.Global)
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var address = IPAddress.TryParse(p.GetValue(listen), out var a) ? a : throw new ArgumentException($"--listen {p.GetValue(listen)}: give an IP address, e.g. 127.0.0.1.");
            var envToken = Environment.GetEnvironmentVariable("BACTB_API_TOKEN");
            var token = string.IsNullOrEmpty(envToken) ? ApiOptions.NewToken() : envToken;
            var certificate = p.GetValue(cert) is { } path
                ? ScCertificates.LoadOperational(path, p.GetValue(certPassword) ?? Environment.GetEnvironmentVariable("BACTB_API_CERT_PASSWORD"))
                : null;
            if (certificate is not null && !ApiOptions.NeedsTls(address))
            {
                Console.Error.WriteLine("--api-cert is only used off loopback; serving plain HTTP on this PC.");
                certificate = null;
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
                Listen = address,
                Port = p.GetValue(httpPort),
                Token = token,
                Certificate = certificate,
                Level = level,
                Audit = auditFile,
                KnownAgentsPath = Connection.KnownAgentsPath,
                AgentToken = Environment.GetEnvironmentVariable("BACTB_AGENT_TOKEN"),
            }, Console.Error.WriteLine, ct);
            if (auditFile is not null)
            {
                Console.Error.WriteLine($"Audit file: {auditFile.Path}");
            }

            Console.Error.WriteLine(string.IsNullOrEmpty(envToken)
                ? $"Token (new each start; send it as 'Authorization: Bearer <token>'): {token}"
                : "Token: the one in BACTB_API_TOKEN.");
            Console.Error.WriteLine($"OpenAPI description: {server.Url}openapi.json. {(session.IsConnected ? $"Connected: {session.Port!.Name}." : "Not connected: POST /connection.")}");
            var stop = p.GetValue(duration) ?? 0;
            Console.Error.WriteLine(stop > 0 ? $"Serving for {stop} s…" : "Ctrl+C to stop…");
            try
            {
                await Task.Delay(stop > 0 ? TimeSpan.FromSeconds(stop) : Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
            }

            Console.Error.WriteLine("API stopped.");
            return Commands.Ok;
        }));
        return cmd;
    }
}
