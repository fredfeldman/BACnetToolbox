using System.CommandLine;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Transport.Sc;

namespace BACnetToolbox.Cli;

/// <summary>
/// <c>bactb sc …</c>: BACnet/SC diagnostics. A bench hub, a step-by-step connection test, the certificate helper
/// and checker, and the SC properties of devices' Network Port objects.
/// </summary>
internal static class ScCommands
{
    public static Command Build() => new("sc", "BACnet/SC (Secure Connect, Annex AB): bench hub, connection test, certificates, Network Port status.")
    {
        Hub(), Connect(), Status(), Cert(),
    };

    private static void AddTls(Command cmd)
    {
        foreach (var o in Connection.ScTls)
        {
            cmd.Add(o);
        }
    }

    // ---- hub -----------------------------------------------------------------------------------

    private static Command Hub()
    {
        var listen = new Option<string>("--listen") { Description = "Address and port to listen on.", DefaultValueFactory = _ => "0.0.0.0:4443" };
        var host = new Option<string?>("--host") { Description = "Host name in the hub URI we print (the name in the hub certificate)." };
        var duration = Durations.Until();
        var traffic = new Option<bool>("--traffic") { Description = "Print every BVLC-SC message." };
        var cmd = new Command("hub", "Run a BACnet/SC hub for the bench: TLS 1.3 with client certificates checked against --sc-ca, duplicate VMAC/UUID detection, and forwarding between nodes. Point devices (or bactb sim --sc) at it.")
        {
            listen, host, duration, traffic,
        };
        AddTls(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var tls = Connection.LoadTls(p);
            PrintCheck("Hub certificate", ScCertificates.Check(tls.Certificate, tls.TrustedCas), onlyProblems: true);
            await using var hub = new ScHub(new ScHubOptions { Listen = IPEndPoint.Parse(p.GetValue(listen)!), Tls = tls, HostName = p.GetValue(host) });
            hub.Log += m => Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {m}");
            if (p.GetValue(traffic))
            {
                hub.Traffic += t => Console.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {t}");
            }

            await hub.StartAsync();
            Console.Error.WriteLine($"Hub URI {hub.Uri}  VMAC {hub.Vmac}  UUID {hub.DeviceUuid}. Ctrl+C stops.");
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } s)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(s));
            }

            try
            {
                await Task.Delay(Timeout.Infinite, stop.Token);
            }
            catch (OperationCanceledException)
            {
            }

            Console.Error.WriteLine($"{hub.Nodes.Count} node(s) connected at the end, {hub.Refusals.Count} refused, {hub.UnknownDestinations} message(s) for unknown VMACs.");
            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- connect -------------------------------------------------------------------------------

    private static Command Connect()
    {
        var hubArg = new Argument<string?>("hub") { Description = "Hub URI (wss://host:port/). Default: --sc.", Arity = ArgumentArity.ZeroOrOne };
        var cmd = new Command("connect", "Connect to a hub step by step and explain where it fails: DNS, TCP, TLS 1.3 (certificate chain, dates, clock skew, interception), WebSocket upgrade and sub-protocol, Connect-Request (duplicate VMAC). Then a heartbeat round trip and a clean disconnect. Exit 2 when no hub accepts us.")
        {
            hubArg, Connection.Sc, Connection.ScFailover, Connection.Vmac, Connection.ScUuid,
        };
        AddTls(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var options = Connection.ScOptions(p, p.GetValue(hubArg));
            PrintCheck("Our certificate", ScCertificates.Check(options.Tls.Certificate, options.Tls.TrustedCas), onlyProblems: false);
            Console.WriteLine();
            await using var port = await ScPort.OpenAsync(options, m => Console.WriteLine("  " + m), ct);
            var accept = port.HubAccept!;
            Console.WriteLine($"Connected ({port.HubStatus}) as VMAC {port.Vmac}, UUID {port.DeviceUuid}.");
            Console.WriteLine($"Hub: VMAC {accept.Vmac}, UUID {accept.DeviceUuid}, Max-BVLC {accept.MaxBvlcLength}, Max-NPDU {accept.MaxNpduLength}.");

            var got = new TaskCompletionSource<ScMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
            port.Traffic += t =>
            {
                if (t.Direction == ScDirection.Received && t.Message?.Function is ScFunction.HeartbeatAck or ScFunction.Advertisement)
                {
                    got.TrySetResult(t.Message);
                }
            };
            var watch = Stopwatch.StartNew();
            await port.SendMessageAsync(new ScMessage(ScFunction.HeartbeatRequest, port.NextMessageId()), ct);
            try
            {
                await got.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
                Console.WriteLine(string.Create(CultureInfo.InvariantCulture, $"Heartbeat round trip {watch.Elapsed.TotalMilliseconds:0.0} ms."));
            }
            catch (TimeoutException)
            {
                Console.WriteLine("No Heartbeat-ACK within 5 s: the hub will not keep idle connections alive.");
            }

            Console.WriteLine("Disconnecting (Disconnect-Request).");
            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- status --------------------------------------------------------------------------------

    private static readonly PropertyIdentifier[] ScProperties =
    [
        PropertyIdentifier.NetworkType, PropertyIdentifier.ScPrimaryHubUri, PropertyIdentifier.ScFailoverHubUri, PropertyIdentifier.ScHubConnectorState,
        PropertyIdentifier.ScPrimaryHubConnectionStatus, PropertyIdentifier.ScFailoverHubConnectionStatus, PropertyIdentifier.ScHeartbeatTimeout,
        PropertyIdentifier.ScMinimumReconnectTime, PropertyIdentifier.ScMaximumReconnectTime, PropertyIdentifier.ScConnectWaitTimeout,
        PropertyIdentifier.ScFailedConnectionRequests, PropertyIdentifier.ScHubFunctionEnable, PropertyIdentifier.ScHubFunctionAcceptUris,
        PropertyIdentifier.ScHubFunctionConnectionStatus, PropertyIdentifier.ScDirectConnectInitiateEnable, PropertyIdentifier.ScDirectConnectAcceptEnable,
        PropertyIdentifier.ScDirectConnectConnectionStatus, PropertyIdentifier.MaxBvlcLengthAccepted, PropertyIdentifier.MaxNpduLengthAccepted,
        PropertyIdentifier.OperationalCertificateFile, PropertyIdentifier.IssuerCertificateFiles, PropertyIdentifier.DeviceUuid,
    ];

    private static Command Status()
    {
        var deviceArg = new Argument<uint>("device") { Description = "Device instance number." };
        var cmd = new Command("status", "Read the BACnet/SC properties of a device's Network Port objects: hub URIs, connector state, connection status, failed connection requests, hub function and direct connections. Read-only; works over any datalink.")
        {
            deviceArg, Connection.Address, Connection.Dnet, Connection.Dadr,
        };
        foreach (var o in Connection.Global)
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var instance = p.GetValue(deviceArg);
            await using var client = await Connection.OpenAsync(p, ct);
            var at = await Connection.ResolveAsync(client, p, instance, ct);
            var device = new ObjectIdentifier(ObjectType.Device, instance);
            var list = await client.ReadPropertyAsync(at, device, PropertyIdentifier.ObjectList, null, ct);
            var ports = list.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value).Where(o => o.Type == ObjectType.NetworkPort).ToList();
            if (ports.Count == 0)
            {
                Console.WriteLine($"Device {instance} has no Network Port objects.");
                return Commands.Ok;
            }

            var anySc = false;
            foreach (var np in ports)
            {
                var lines = new List<string>();
                foreach (var prop in ScProperties)
                {
                    try
                    {
                        var v = await client.ReadPropertyAsync(at, np, prop, null, ct);
                        lines.Add($"  {BacnetNames.Of(prop),-36} {string.Join(", ", v.Select(x => x.ToString()))}");
                        anySc |= prop != PropertyIdentifier.NetworkType;
                    }
                    catch (BacnetServiceException)
                    {
                    }
                }

                Console.WriteLine($"{np}:");
                lines.ForEach(Console.WriteLine);
            }

            if (!anySc)
            {
                Console.WriteLine("No BACnet/SC properties found: the device has no SC port (or does not expose it).");
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- cert ----------------------------------------------------------------------------------

    private static void PrintCheck(string title, IReadOnlyList<ScCertFinding> findings, bool onlyProblems)
    {
        var shown = onlyProblems ? findings.Where(f => !f.Ok || f.Warning).ToList() : [.. findings];
        if (shown.Count == 0)
        {
            return;
        }

        Console.Error.WriteLine($"{title}:");
        foreach (var f in shown)
        {
            Console.Error.WriteLine("  " + f);
        }
    }

    private static Command Cert()
    {
        var password = new Option<string?>("--password") { Description = "Password for the .pfx written (default: BACTB_SC_CERT_PASSWORD, else none: keep the file private)." };
        var output = new Option<string>("--output", "-o") { Description = "File name without extension: writes NAME.pem (certificate) and NAME.pfx (with the private key).", Required = true };

        var caName = new Option<string>("--name") { Description = "CA name.", DefaultValueFactory = _ => "BACnet Tool Box test CA" };
        var years = new Option<int>("--years") { Description = "Validity in years.", DefaultValueFactory = _ => 10 };
        var ca = new Command("ca", "Make a test CA for the bench (ECDSA P-256). For a real site, use the site's own CA.") { caName, years, output, password };
        ca.SetAction(p => Commands.RunAsync(() =>
        {
            using var cert = ScCertificates.CreateCa(p.GetValue(caName)!, p.GetValue(years));
            Write(cert, p.GetValue(output)!, Password(p, password));
            return Task.FromResult(Commands.Ok);
        }).GetAwaiter().GetResult());

        var issuer = new Option<string>("--ca") { Description = "The CA's .pfx (with its private key).", Required = true };
        var issuerPassword = new Option<string?>("--ca-password") { Description = "Password of the CA .pfx." };
        var name = new Option<string>("--name") { Description = "Device name (certificate CN).", Required = true };
        var dns = new Option<string[]>("--dns") { Description = "DNS names / IP addresses for the certificate (a hub's host name). Default: localhost, 127.0.0.1, ::1.", AllowMultipleArgumentsPerToken = true };
        var uuid = new Option<string?>("--uuid") { Description = "Device UUID to put in the certificate (urn:uuid: SAN)." };
        var days = new Option<int>("--days") { Description = "Validity in days.", DefaultValueFactory = _ => 730 };
        var expired = new Option<bool>("--expired") { Description = "Test fault: a certificate that expired an hour ago." };
        var future = new Option<double?>("--not-before-hours") { Description = "Test fault: valid only from this many hours from now (looks like clock skew)." };
        var device = new Command("device", "Make an operational certificate for a node or hub, signed by a CA: ECDSA P-256, clientAuth + serverAuth.")
        {
            issuer, issuerPassword, name, dns, uuid, days, expired, future, output, password,
        };
        device.SetAction(p => Commands.RunAsync(() =>
        {
            using var caCert = ScCertificates.LoadOperational(p.GetValue(issuer)!, p.GetValue(issuerPassword));
            var now = DateTimeOffset.UtcNow;
            DateTimeOffset? from = p.GetValue(expired) ? now.AddHours(-20) : p.GetValue(future) is { } h ? now.AddHours(h) : null;
            DateTimeOffset? to = p.GetValue(expired) ? now.AddHours(-1) : (from ?? now).AddDays(p.GetValue(days));
            using var cert = ScCertificates.CreateDevice(caCert, p.GetValue(name)!, p.GetValue(dns) is { Length: > 0 } d ? d : null,
                p.GetValue(uuid) is { } u ? Guid.Parse(u) : null, from, to);
            Write(cert, p.GetValue(output)!, Password(p, password));
            return Task.FromResult(Commands.Ok);
        }).GetAwaiter().GetResult());

        var certArg = new Argument<string>("certificate") { Description = "Certificate to check (.pfx, .pem or store:THUMBPRINT)." };
        var check = new Command("check", "Check an operational certificate against the site CA: private key, chain, dates, key usage for both roles, key strength, signature hash. Exit 1 on a failure.")
        {
            certArg, Connection.ScCa, Connection.ScCertPassword,
        };
        check.SetAction(p => Commands.RunAsync(() =>
        {
            using var cert = ScCertificates.LoadOperational(p.GetValue(certArg)!, p.GetValue(Connection.ScCertPassword) ?? Environment.GetEnvironmentVariable("BACTB_SC_CERT_PASSWORD"));
            var cas = ScCertificates.LoadCas(p.GetValue(Connection.ScCa) ?? throw new ArgumentException("--sc-ca is needed to check the chain."));
            var findings = ScCertificates.Check(cert, cas);
            foreach (var f in findings)
            {
                Console.WriteLine(f);
            }

            return Task.FromResult(findings.Any(f => !f.Ok) ? Commands.DeviceError : Commands.Ok);
        }).GetAwaiter().GetResult());

        return new Command("cert", "Certificates for BACnet/SC: make a bench CA and device certificates, check a certificate.") { ca, device, check };
    }

    private static string? Password(ParseResult p, Option<string?> option) => p.GetValue(option) ?? Environment.GetEnvironmentVariable("BACTB_SC_CERT_PASSWORD");

    private static void Write(System.Security.Cryptography.X509Certificates.X509Certificate2 cert, string output, string? password)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(output))!;
        Directory.CreateDirectory(dir);
        ScCertificates.WritePem(cert, output + ".pem");
        ScCertificates.WritePfx(cert, output + ".pfx", password);
        Console.WriteLine($"Wrote {output}.pem (certificate) and {output}.pfx (with the private key{(password is null ? ", no password: keep it private" : ", password protected")}).");
        Console.WriteLine($"  {cert.Subject}, valid {cert.NotBefore:yyyy-MM-dd HH:mm} to {cert.NotAfter:yyyy-MM-dd HH:mm}, SHA-256 {cert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256)}");
    }
}
