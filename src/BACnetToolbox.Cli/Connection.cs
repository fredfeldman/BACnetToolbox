using System.CommandLine;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Bip6;
using BACnetToolbox.Transport.Sc;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Cli;

/// <summary>Options shared by every networked command, and opening the client from them.</summary>
internal static class Connection
{
    public static readonly Option<string?> Interface = new("--interface", "-i")
    {
        Description = "Local IPv4 address to use: its network gets the broadcasts (Who-Is). Default: the PC's only network; with several you must choose (the error lists them). With --address or --bbmd and no --interface, listens on all networks. The simulators default to 127.0.0.1.",
        Recursive = true,
    };

    public static readonly Option<int> Port = new("--port", "-p")
    {
        Description = "Local UDP port. 47808 hears broadcast I-Am replies; 0 picks a free port.",
        DefaultValueFactory = _ => BipAddress.DefaultPort,
        Recursive = true,
    };

    public static readonly Option<bool> Exclusive = new("--exclusive")
    {
        Description = "Do not share the UDP port with other BACnet software on this PC.",
        Recursive = true,
    };

    public static readonly Option<string?> Bbmd = new("--bbmd")
    {
        Description = "Register as a foreign device with this BBMD (ip[:port], or [ipv6]:port with --ipv6) to reach other subnets or links.",
        Recursive = true,
    };

    public static readonly Option<ushort> Ttl = new("--ttl")
    {
        Description = "Foreign device time-to-live in seconds.",
        DefaultValueFactory = _ => 300,
        Recursive = true,
    };

    public static readonly Option<int> Timeout = new("--timeout")
    {
        Description = "APDU timeout in milliseconds.",
        DefaultValueFactory = _ => 3000,
        Recursive = true,
    };

    public static readonly Option<int> Retries = new("--retries")
    {
        Description = "APDU retries.",
        DefaultValueFactory = _ => 3,
        Recursive = true,
    };

    public static readonly Option<string?> Address = new("--address", "-a")
    {
        Description = "Device (or router) address: ip[:port] on B/IP, the MAC (0–254) with --mstp. Skips Who-Is.",
    };

    public static readonly Option<ushort?> Dnet = new("--dnet")
    {
        Description = "Remote network number of the device, when it sits behind a router.",
    };

    public static readonly Option<string?> Dadr = new("--dadr")
    {
        Description = "MAC address of the device on its remote network: decimal for MS/TP (e.g. 12) or hex.",
    };

    public static readonly Option<string?> Mstp = new("--mstp")
    {
        Description = "Use MS/TP instead of B/IP: join the bus as a master on this port (COM3, /dev/ttyUSB0, or pipe:NAME for a YABE-style named pipe). This transmits on the bus.",
        Recursive = true,
    };

    public static readonly Option<byte> Mac = new("--mac")
    {
        Description = "Our MS/TP MAC address (0–127; 0–254 with --slave). Pick a free one; a master's must not exceed the other masters' Max_Master or it is never polled.",
        DefaultValueFactory = _ => 127,
        Recursive = true,
    };

    public static readonly Option<int> Baud = new("--baud", "-b")
    {
        Description = "MS/TP baud rate.",
        DefaultValueFactory = _ => 38400,
        Recursive = true,
    };

    public static readonly Option<byte> MaxMaster = new("--max-master")
    {
        Description = "Highest MS/TP master address we poll for.",
        DefaultValueFactory = _ => 127,
        Recursive = true,
    };

    public static readonly Option<byte> MaxInfoFrames = new("--max-info-frames")
    {
        Description = "Frames we send per MS/TP token.",
        DefaultValueFactory = _ => 1,
        Recursive = true,
    };

    public static readonly Option<bool> Rts = new("--rts")
    {
        Description = "Raise RTS while transmitting, for RS-485 adapters that key their driver from RTS.",
        Recursive = true,
    };

    public static readonly Option<bool> LowImpact = new("--low-impact")
    {
        Description = "MS/TP: stay out of the token ring while idle, join only to send our requests, and leave again after 5 s with nothing to send.",
        Recursive = true,
    };

    /// <summary>Only for commands that just answer (the simulator): a slave can never send a request.</summary>
    public static readonly Option<bool> Slave = new("--slave")
    {
        Description = "MS/TP: be a slave node (never holds the token; only answers requests addressed to it; MAC 0–254). Who-Is cannot find it: address it by MAC.",
    };

    public static readonly Option<bool> Trace = new("--trace")
    {
        Description = "Print every MS/TP frame sent and received, with the time, to stderr.",
        Recursive = true,
    };

    public static readonly Option<string?> AgentToken = new("--agent-token")
    {
        Description = "Token of a remote MS/TP agent (agent://host). Default: the BACTB_AGENT_TOKEN environment variable.",
        Recursive = true,
    };

    public static readonly Option<string?> AgentFingerprint = new("--fingerprint")
    {
        Description = "SHA-256 fingerprint of the agent's certificate (bactb-agent fingerprint). Without it the first one seen is trusted and remembered.",
        Recursive = true,
    };

    public static readonly Option<bool> AcceptIntercepted = new("--accept-intercepted")
    {
        Description = "Connect to the agent even though something on the way (an antivirus web shield, a TLS-inspecting proxy) re-signs its certificate.",
        Recursive = true,
    };

    public static readonly Option<bool> Ipv6 = new("--ipv6")
    {
        Description = "Use BACnet/IPv6 (Annex U): UDP over IPv6, broadcasts to FF02::BAC0. --interface takes an IPv6 address (fe80::…%12 picks the interface).",
        Recursive = true,
    };

    public static readonly Option<string?> Ipv6Group = new("--ipv6-group")
    {
        Description = "BACnet/IPv6 multicast group: ff02::bac0 (link-local, default) or ff05::bac0 (site-local).",
        Recursive = true,
    };

    public static readonly Option<bool> Ipv6Bbmd = new("--ipv6-bbmd")
    {
        Description = "BACnet/IPv6: be a BBMD (Annex U.4). Forwards broadcasts and Address-Resolution between this link, the --ipv6-bdt peers and registered foreign devices. Needs the port to itself and a concrete --interface address (or --ipv6-bbmd-address).",
        Recursive = true,
    };

    public static readonly Option<string[]> Ipv6Bdt = new("--ipv6-bdt")
    {
        Description = "BACnet/IPv6 BBMD: a peer BBMD, [ipv6]:port (port 47808 if left out). Repeat for each peer.",
        Recursive = true,
        AllowMultipleArgumentsPerToken = false,
    };

    public static readonly Option<string?> Ipv6BbmdAddress = new("--ipv6-bbmd-address")
    {
        Description = "BACnet/IPv6 BBMD: our address as peers and foreign devices reach us, [ipv6]:port. Needed when listening on every interface.",
        Recursive = true,
    };

    public static readonly Option<bool> Ipv6NoForeign = new("--ipv6-no-foreign")
    {
        Description = "BACnet/IPv6 BBMD: refuse foreign device registrations (NAK).",
        Recursive = true,
    };

    public static readonly Option<string?> Vmac = new("--vmac")
    {
        Description = "Our virtual MAC: 6 hex digits on BACnet/IPv6 (default: random, or the device instance for sim), 12 on BACnet/SC (default: random).",
        Recursive = true,
    };

    public static readonly Option<string?> Sc = new("--sc")
    {
        Description = "Use BACnet/SC: connect to this primary hub (wss://host:port/). Needs --sc-cert and --sc-ca.",
        Recursive = true,
    };

    public static readonly Option<string?> ScFailover = new("--sc-failover")
    {
        Description = "Failover hub URI for BACnet/SC.",
        Recursive = true,
    };

    public static readonly Option<string?> ScCert = new("--sc-cert")
    {
        Description = "Our operational certificate with its private key: a .pfx/.p12, a .pem with the .key next to it, or store:THUMBPRINT (CurrentUser\\My).",
        Recursive = true,
    };

    public static readonly Option<string?> ScCertPassword = new("--sc-cert-password")
    {
        Description = "Password of the .pfx. Default: the BACTB_SC_CERT_PASSWORD environment variable.",
        Recursive = true,
    };

    public static readonly Option<string?> ScCa = new("--sc-ca")
    {
        Description = "The site CA certificate(s) peers must chain to (PEM bundle, DER or PFX).",
        Recursive = true,
    };

    public static readonly Option<string?> ScUuid = new("--sc-uuid")
    {
        Description = "Our device UUID on BACnet/SC (default: random each run). Must be unique on the site.",
        Recursive = true,
    };

    public static readonly Option<bool> ScDirect = new("--sc-direct")
    {
        Description = "BACnet/SC: open direct connections to peers that accept them (Address-Resolution through the hub, then dc.bsc.bacnet.org). Unicasts to them skip the hub.",
        Recursive = true,
    };

    public static readonly Option<string?> ScDirectAccept = new("--sc-direct-accept")
    {
        Description = "BACnet/SC: accept direct connections on this local ip:port (e.g. 0.0.0.0:4443). Peers learn our URI from Address-Resolution.",
        Recursive = true,
    };

    public static readonly Option<string[]> ScDirectUri = new("--sc-direct-uri")
    {
        Description = "BACnet/SC: the wss:// URI(s) peers should use to reach --sc-direct-accept (default: derived from the listen address). Repeatable; needed behind NAT or with 0.0.0.0.",
        Recursive = true,
        AllowMultipleArgumentsPerToken = false,
    };

    public static IEnumerable<Option> Global => [Interface, Port, Exclusive, Bbmd, Ttl, Timeout, Retries, Mstp, Mac, Baud, MaxMaster, MaxInfoFrames, LowImpact, Rts, Trace, AgentToken, AgentFingerprint, AcceptIntercepted,
        Ipv6, Ipv6Group, Ipv6Bbmd, Ipv6Bdt, Ipv6BbmdAddress, Ipv6NoForeign, Vmac, Sc, ScFailover, ScCert, ScCertPassword, ScCa, ScUuid, ScDirect, ScDirectAccept, ScDirectUri];

    public static IEnumerable<Option> ScTls => [ScCert, ScCertPassword, ScCa];

    public static string KnownAgentsPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "BACnetToolbox", "known-agents.json");

    /// <summary><c>agent://host[:port]</c> or <c>agent:host</c>: a remote MS/TP agent rather than a local port.</summary>
    public static bool IsAgent(string port) => port.StartsWith("agent:", StringComparison.OrdinalIgnoreCase);

    public static async Task<AgentConnection> ConnectAgentAsync(ParseResult p, string endpoint, AgentMode mode, CancellationToken ct)
    {
        var token = p.GetValue(AgentToken) ?? Environment.GetEnvironmentVariable("BACTB_AGENT_TOKEN")
            ?? throw new ArgumentException("A remote agent needs its token: --agent-token, or the BACTB_AGENT_TOKEN environment variable.");
        var agent = await AgentConnection.ConnectAsync(endpoint, new AgentClientOptions
        {
            Token = token,
            Mode = mode,
            Fingerprint = p.GetValue(AgentFingerprint),
            KnownAgentsPath = KnownAgentsPath,
            AcceptIntercepted = p.GetValue(AcceptIntercepted),
        }, ct).ConfigureAwait(false);
        if (agent.InterceptedBy is { } by)
        {
            Console.Error.WriteLine($"Warning: TLS to the agent is intercepted by \"{by}\"; that program can read the token and the traffic.");
        }

        agent.Log += m => Console.Error.WriteLine("agent: " + m);
        if (agent.FirstUse && p.GetValue(AgentFingerprint) is null)
        {
            Console.Error.WriteLine($"First connection to {agent.Endpoint}: trusting certificate {agent.Fingerprint} from now on. Check it against 'bactb-agent fingerprint' on the agent.");
        }

        Console.Error.WriteLine($"Connected to agent \"{agent.Welcome.Agent}\" at {agent.Endpoint}: {agent.Welcome.Line}, {agent.Welcome.BaudRate} baud, {(mode == AgentMode.Active ? $"active as MAC {agent.Welcome.Mac}" : "passive")}.");
        return agent;
    }

    public static IEnumerable<Option> MstpNode => [Mac, Baud, MaxMaster, MaxInfoFrames, LowImpact, Rts, Trace];

    public static IEnumerable<Option> Ip => [Interface, Port, Exclusive, Bbmd, Ttl];

    /// <summary>The datalink the options ask for: MS/TP (local or agent), BACnet/SC, BACnet/IPv6, or B/IP.</summary>
    /// <param name="instance">Device instance, for a BACnet/IPv6 VMAC derived from it (the simulator).</param>
    public static async Task<IDatalinkPort> OpenPortAsync(ParseResult p, CancellationToken ct, uint? instance = null)
    {
        if (p.GetValue(Mstp) is { } mstp)
        {
            return IsAgent(mstp) ? (await ConnectAgentAsync(p, mstp, AgentMode.Active, ct).ConfigureAwait(false)).Port : await OpenMstpAsync(p, mstp, null, ct).ConfigureAwait(false);
        }

        if (p.GetValue(Sc) is not null)
        {
            return await OpenScAsync(p, ct).ConfigureAwait(false);
        }

        if (p.GetValue(Ipv6))
        {
            return await OpenBip6Async(p, instance, ct).ConfigureAwait(false);
        }

        return await OpenBipAsync(p, ct).ConfigureAwait(false);
    }

    public static ScTlsOptions LoadTls(ParseResult p)
    {
        var certPath = p.GetValue(ScCert) ?? throw new ArgumentException("BACnet/SC needs our operational certificate: --sc-cert node.pfx (bactb sc cert device makes one for the bench).");
        var caPath = p.GetValue(ScCa) ?? throw new ArgumentException("BACnet/SC needs the site CA: --sc-ca ca.pem.");
        var cert = ScCertificates.LoadOperational(certPath, p.GetValue(ScCertPassword) ?? Environment.GetEnvironmentVariable("BACTB_SC_CERT_PASSWORD"));
        if (!cert.HasPrivateKey)
        {
            throw new ArgumentException($"{certPath} has no private key; a node cannot authenticate with it.");
        }

        return new ScTlsOptions(cert, ScCertificates.LoadCas(caPath));
    }

    public static ScPortOptions ScOptions(ParseResult p, string? hub = null)
    {
        if (p.GetValue(ScDirectUri) is { Length: > 0 } && p.GetValue(ScDirectAccept) is null)
        {
            throw new ArgumentException("--sc-direct-uri advertises where we accept direct connections; it needs --sc-direct-accept ip:port to listen there.");
        }

        return new()
        {
            PrimaryHub = new Uri(hub ?? p.GetValue(Sc) ?? throw new ArgumentException("No hub URI (--sc wss://host:port/).")),
            FailoverHub = p.GetValue(ScFailover) is { } f ? new Uri(f) : null,
            Tls = LoadTls(p),
            Vmac = p.GetValue(Vmac) is { } v ? Datalink.Sc.Vmac.Parse(v) : Datalink.Sc.Vmac.Random(),
            DeviceUuid = p.GetValue(ScUuid) is { } u ? Guid.Parse(u) : Guid.NewGuid(),
            ConnectWaitTimeout = TimeSpan.FromSeconds(10),
            DirectConnectInitiate = p.GetValue(ScDirect),
            DirectConnectListen = p.GetValue(ScDirectAccept) is { } l ? ParseListen(l) : null,
            DirectConnectAcceptUris = [.. (p.GetValue(ScDirectUri) ?? []).Select(u => new Uri(u))],
        };
    }

    private static IPEndPoint ParseListen(string text) =>
        IPEndPoint.TryParse(text, out var ep) && ep.Port != 0 ? ep : throw new ArgumentException($"--sc-direct-accept {text}: give ip:port, e.g. 0.0.0.0:4443.");

    public static async Task<ScPort> OpenScAsync(ParseResult p, CancellationToken ct)
    {
        var options = ScOptions(p);
        foreach (var f in ScCertificates.Check(options.Tls.Certificate, options.Tls.TrustedCas).Where(f => !f.Ok || f.Warning))
        {
            Console.Error.WriteLine($"Our certificate: {f}");
        }

        BacnetAddress.SixOctetMacsAreVmacs = true;
        var port = await ScPort.OpenAsync(options, m => Console.Error.WriteLine("sc: " + m), ct).ConfigureAwait(false);
        Console.Error.WriteLine($"Using {port.Name} ({port.HubStatus}), UUID {port.DeviceUuid}.");
        port.DirectConnected += d => Console.Error.WriteLine($"sc: direct connection {(d.Initiated ? "to" : "from")} {d.Vmac} ({d.Certificate}) is up.");
        return port;
    }

    /// <summary>[ipv6]:port or a bare IPv6 address (port 47808).</summary>
    public static IPEndPoint ParseIpv6EndPoint(string text, string option)
    {
        if (IPAddress.TryParse(text.Trim('[', ']'), out var bare) && bare.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            return new IPEndPoint(bare, 47808);
        }

        return IPEndPoint.TryParse(text, out var ep) && ep.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? ep.Port == 0 ? new IPEndPoint(ep.Address, 47808) : ep
            : throw new ArgumentException($"{option} {text}: give an IPv6 address or [ipv6]:port, e.g. [2001:db8::10]:47808.");
    }

    public static async Task<Bip6Port> OpenBip6Async(ParseResult p, uint? instance, CancellationToken ct)
    {
        var bbmdMode = p.GetValue(Ipv6Bbmd);
        var fd = p.GetValue(Bbmd) is { } b ? ParseIpv6EndPoint(b, "--bbmd") : null;
        if (bbmdMode && fd is not null)
        {
            throw new ArgumentException("--ipv6-bbmd and --bbmd: a BBMD cannot also be a foreign device.");
        }

        if (!bbmdMode && (p.GetValue(Ipv6Bdt) is { Length: > 0 } || p.GetValue(Ipv6BbmdAddress) is not null))
        {
            throw new ArgumentException("--ipv6-bdt and --ipv6-bbmd-address configure a BBMD; add --ipv6-bbmd.");
        }

        var local = p.GetValue(Interface) is { } ip ? IPAddress.Parse(ip) : IPAddress.IPv6Any;
        if (local.AddressFamily != System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            throw new ArgumentException($"--interface {local} is not an IPv6 address; BACnet/IPv6 needs one (or leave it out).");
        }

        var port = await Bip6Port.OpenAsync(new Bip6PortOptions
        {
            LocalAddress = local,
            Port = p.GetValue(Port),
            ReuseAddress = !p.GetValue(Exclusive) && !bbmdMode,
            ForeignDeviceBbmd = fd,
            ForeignDeviceTtl = p.GetValue(Ttl),
            Vmac = p.GetValue(Vmac) is { } v ? Vmac6.Parse(v) : instance is { } i ? Vmac6.FromInstance(i) : Vmac6.Random(),
            MulticastGroup = p.GetValue(Ipv6Group) is { } g ? IPAddress.Parse(g) : Bvlc6Message.LinkLocalGroup,
            InterfaceIndex = (int)local.ScopeId,
        }, ct).ConfigureAwait(false);
        port.Log += m => Console.Error.WriteLine("ipv6: " + m);
        if (bbmdMode)
        {
            try
            {
                var bbmd = port.EnableBbmd(new Bbmd6Options
                {
                    Address = p.GetValue(Ipv6BbmdAddress) is { } a ? ParseIpv6EndPoint(a, "--ipv6-bbmd-address") : null,
                    Peers = [.. (p.GetValue(Ipv6Bdt) ?? []).Select(x => ParseIpv6EndPoint(x, "--ipv6-bdt"))],
                    AcceptForeignDevices = !p.GetValue(Ipv6NoForeign),
                });
                bbmd.Log += m => Console.Error.WriteLine("ipv6: " + m);
                Console.Error.WriteLine($"BBMD at {bbmd.Address}, {bbmd.Peers.Count} peer(s){(bbmd.Peers.Count > 0 ? ": " + string.Join(", ", bbmd.Peers) : "")}; foreign devices {(bbmd.Options.AcceptForeignDevices ? "accepted" : "refused")}.");
            }
            catch
            {
                await port.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        Console.Error.WriteLine($"Using {port.Name}, broadcasts to {port.BroadcastEndPoint}{(port.MulticastError is { } e ? $" (warning: {e}; broadcasts from others will not arrive)" : "")}");
        return port;
    }

    /// <summary>--address as a MAC on the port in use: MS/TP address, SC VMAC, IPv6 VMAC (or [ipv6]:port, resolved), or ip[:port].</summary>
    public static async Task<byte[]> ParseAddressAsync(IDatalinkPort port, string text, CancellationToken ct)
    {
        switch (port)
        {
            case { LocalMac.Length: 1 }:
                return [byte.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture)];
            case ScPort:
                return Datalink.Sc.Vmac.Parse(text).ToMac();
            case Bip6Port v6:
                if (text.Length is 6 or 8 && !text.Contains("::", StringComparison.Ordinal) && text.Replace(":", "", StringComparison.Ordinal).All(Uri.IsHexDigit))
                {
                    return Vmac6.Parse(text).ToMac();
                }

                var ep = IPEndPoint.Parse(text);
                if (ep.Port == 0)
                {
                    ep.Port = 47808;
                }

                var vmac = await v6.ResolveVmacAsync(ep, ct).ConfigureAwait(false)
                    ?? throw new TimeoutException($"{ep} did not answer Virtual-Address-Resolution: no BACnet/IPv6 node there.");
                return vmac.ToMac();
            default:
                return BipAddress.Parse(text).ToMac();
        }
    }

    public static async Task<BacnetClient> OpenAsync(ParseResult p, CancellationToken ct, int maxApdu = 0)
    {
        var port = await OpenPortAsync(p, ct).ConfigureAwait(false);
        return new BacnetClient(new NetworkLayer(port), new ClientOptions
        {
            ApduTimeout = TimeSpan.FromMilliseconds(p.GetValue(Timeout)),
            Retries = p.GetValue(Retries),
            MaxApduAccepted = maxApdu,
        });
    }

    /// <summary>The device's I-Am: broadcast Who-Is, or a Who-Is sent straight to --address.</summary>
    public static async Task<DiscoveredDevice> DiscoverAsync(BacnetClient client, ParseResult p, uint instance, CancellationToken ct)
    {
        var remote = p.GetValue(Dnet) is { } dnet
            ? new NetworkAddress(dnet, p.GetValue(Dadr) is { } dadr ? ParseMac(dadr) : [])
            : null;
        BacnetAddress? destination = null;
        if (p.GetValue(Address) is { } text)
        {
            destination = new BacnetAddress(await ParseAddressAsync(client.Network.Port, text, ct).ConfigureAwait(false), remote);
        }
        else if (remote is not null)
        {
            destination = BacnetAddress.RemoteBroadcast(remote.Network);
        }

        return await client.ResolveAsync(instance, client.Options.ApduTimeout, destination, ct).ConfigureAwait(false);
    }

    /// <summary>Open an MS/TP line: a serial port, or <c>pipe:NAME</c> / <c>\\.\pipe\NAME</c>.</summary>
    public static async Task<IOctetLine> OpenLineAsync(string port, int baud, bool rts, CancellationToken ct)
    {
        if (port.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase))
        {
            return await PipeOctetLine.ConnectAsync(port[5..], baud, cancellationToken: ct).ConfigureAwait(false);
        }

        if (port.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase))
        {
            return await PipeOctetLine.ConnectAsync(port, baud, cancellationToken: ct).ConfigureAwait(false);
        }

        return SerialOctetLine.Open(port, baud, rts);
    }

    /// <summary>
    /// Join the MS/TP bus and wait (up to 5 s) until we hold the token once, so requests can go out. A slave
    /// (<paramref name="slave"/>) or a low-impact master (--low-impact) does not wait: it holds no token while idle.
    /// </summary>
    public static async Task<MstpPort> OpenMstpAsync(ParseResult p, string portName, TimeSpan? replyDelay, CancellationToken ct, bool slave = false)
    {
        var options = new MstpNodeOptions
        {
            Mac = p.GetValue(Mac),
            MaxMaster = p.GetValue(MaxMaster),
            MaxInfoFrames = p.GetValue(MaxInfoFrames),
            BaudRate = p.GetValue(Baud),
            Slave = slave,
            LowImpact = p.GetValue(LowImpact),
        };
        options.Validate();
        var line = await OpenLineAsync(portName, p.GetValue(Baud), p.GetValue(Rts), ct).ConfigureAwait(false);
        if (replyDelay is { } delay)
        {
            options = options with { ReplyDelay = delay };
        }

        MstpPort port;
        try
        {
            port = MstpPort.Start(line, options);
        }
        catch
        {
            await line.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        if (p.GetValue(Trace))
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            port.FrameTraced += (f, sent) => Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{clock.Elapsed.TotalMilliseconds,9:0.0} {(sent ? "TX" : "RX")} {f}"));
            port.Log += m => Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{clock.Elapsed.TotalMilliseconds,9:0.0} -- {m}"));
        }

        if (options.Slave || options.LowImpact)
        {
            Console.Error.WriteLine($"On {line.Name}: {options.DescribeImpact()}");
            return port;
        }

        Console.Error.WriteLine($"Joining {line.Name} as MS/TP master {options.Mac} (Max_Master {options.MaxMaster}, Max_Info_Frames {options.MaxInfoFrames}). This node transmits.");
        var until = DateTime.UtcNow.AddSeconds(5);
        // Wait for a token and for our successor to be found (NS stays our own MAC until a Poll-For-Master answers).
        while (!port.SoleMaster && (port.TokensReceived == 0 || port.NextStation == options.Mac) && DateTime.UtcNow < until)
        {
            await Task.Delay(50, ct).ConfigureAwait(false);
        }

        Console.Error.WriteLine(port.SoleMaster ? "No other master answered: we are the sole master on this bus."
            : port.TokensReceived > 0 ? $"In the token ring; next station {port.NextStation}."
            : $"No token yet after 5 s. Is the bus running, the baud right, and MAC {options.Mac} within the other masters' Max_Master?");
        return port;
    }

    /// <param name="simulator">
    /// For a simulated device: with no --interface it serves loopback only, so a bench test on a site laptop
    /// does not answer the site's Who-Is.
    /// </param>
    public static async Task<BipPort> OpenBipAsync(ParseResult p, CancellationToken ct, bool simulator = false)
    {
        var options = new BipPortOptions
        {
            LocalAddress = DefaultLocal(p, simulator),
            Port = p.GetValue(Port),
            ReuseAddress = !p.GetValue(Exclusive),
            ForeignDeviceBbmd = p.GetValue(Bbmd) is { } bbmd ? BipAddress.Parse(bbmd).ToEndPoint() : null,
            ForeignDeviceTtl = p.GetValue(Ttl),
        };
        var port = await BipPort.OpenAsync(options, ct).ConfigureAwait(false);
        Console.Error.WriteLine($"Using {port.Name}, broadcasts to {(port.IsForeignDevice ? "the BBMD" : port.BroadcastEndPoint.ToString())}");
        return port;
    }

    private static IPAddress DefaultLocal(ParseResult p, bool simulator)
    {
        if (p.GetValue(Interface) is { } ip)
        {
            return IPAddress.Parse(ip);
        }

        if (simulator)
        {
            Console.Error.WriteLine("No --interface: serving 127.0.0.1 (this PC) only. Add -i <address> to serve a network.");
            return IPAddress.Loopback;
        }

        // Unicast to a given device or BBMD follows the routing table; only broadcasts need the right network.
        return p.GetResult(Address) is { Implicit: false } || p.GetResult(Bbmd) is { Implicit: false } ? IPAddress.Any : LocalNetworks.Default("with -i");
    }

    /// <summary>The device's address: from --address/--dnet/--dadr, else by Who-Is for its instance.</summary>
    public static async Task<BacnetAddress> ResolveAsync(BacnetClient client, ParseResult p, uint instance, CancellationToken ct)
    {
        var remote = p.GetValue(Dnet) is { } dnet
            ? new NetworkAddress(dnet, p.GetValue(Dadr) is { } dadr ? ParseMac(dadr) : [])
            : null;
        if (p.GetValue(Address) is { } text)
        {
            return new BacnetAddress(await ParseAddressAsync(client.Network.Port, text, ct).ConfigureAwait(false), remote);
        }

        var destination = remote is null ? null : BacnetAddress.RemoteBroadcast(remote.Network);
        var device = await client.ResolveAsync(instance, client.Options.ApduTimeout, destination, ct).ConfigureAwait(false);
        return device.Address;
    }

    private static byte[] ParseMac(string text) =>
        byte.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var b) ? [b] : Convert.FromHexString(text.Replace(":", "", StringComparison.Ordinal));
}
