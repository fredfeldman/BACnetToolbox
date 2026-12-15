using System.CommandLine;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Hosting;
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
    public static bool IsAgent(string port) => DatalinkFactory.IsAgentLine(port);

    public static Task<AgentConnection> ConnectAgentAsync(ParseResult p, string endpoint, AgentMode mode, CancellationToken ct)
    {
        var token = p.GetValue(AgentToken) ?? Environment.GetEnvironmentVariable("BACTB_AGENT_TOKEN")
            ?? throw new ArgumentException("A remote agent needs its token: --agent-token, or the BACTB_AGENT_TOKEN environment variable.");
        return DatalinkFactory.ConnectAgentAsync(endpoint, new AgentClientOptions
        {
            Token = token,
            Mode = mode,
            Fingerprint = p.GetValue(AgentFingerprint),
            KnownAgentsPath = KnownAgentsPath,
            AcceptIntercepted = p.GetValue(AcceptIntercepted),
        }, Console.Error.WriteLine, ct);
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

    public static Task<ScPort> OpenScAsync(ParseResult p, CancellationToken ct) => DatalinkFactory.OpenScAsync(ScOptions(p), Console.Error.WriteLine, ct);

    /// <summary>[ipv6]:port or a bare IPv6 address (port 47808).</summary>
    public static IPEndPoint ParseIpv6EndPoint(string text, string option) => LinkAddress.ParseIpv6EndPoint(text, option);

    public static Task<Bip6Port> OpenBip6Async(ParseResult p, uint? instance, CancellationToken ct)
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

        var options = new Bip6PortOptions
        {
            LocalAddress = local,
            Port = p.GetValue(Port),
            ReuseAddress = !p.GetValue(Exclusive) && !bbmdMode,
            ForeignDeviceBbmd = fd,
            ForeignDeviceTtl = p.GetValue(Ttl),
            Vmac = p.GetValue(Vmac) is { } v ? Vmac6.Parse(v) : instance is { } i ? Vmac6.FromInstance(i) : Vmac6.Random(),
            MulticastGroup = p.GetValue(Ipv6Group) is { } g ? IPAddress.Parse(g) : Bvlc6Message.LinkLocalGroup,
            InterfaceIndex = (int)local.ScopeId,
        };
        var bbmd = bbmdMode ? new Bbmd6Options
        {
            Address = p.GetValue(Ipv6BbmdAddress) is { } a ? ParseIpv6EndPoint(a, "--ipv6-bbmd-address") : null,
            Peers = [.. (p.GetValue(Ipv6Bdt) ?? []).Select(x => ParseIpv6EndPoint(x, "--ipv6-bdt"))],
            AcceptForeignDevices = !p.GetValue(Ipv6NoForeign),
        } : null;
        return DatalinkFactory.OpenBip6Async(options, bbmd, Console.Error.WriteLine, ct);
    }

    /// <summary>--address as a MAC on the port in use: MS/TP address, SC VMAC, IPv6 VMAC (or [ipv6]:port, resolved), or ip[:port].</summary>
    public static Task<byte[]> ParseAddressAsync(IDatalinkPort port, string text, CancellationToken ct) => LinkAddress.ParseAsync(port, text, ct);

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
    public static Task<IOctetLine> OpenLineAsync(string port, int baud, bool rts, CancellationToken ct) => DatalinkFactory.OpenLineAsync(port, baud, rts, ct: ct);

    /// <summary>
    /// Join the MS/TP bus and wait (up to 5 s) until we hold the token once, so requests can go out. A slave
    /// (<paramref name="slave"/>) or a low-impact master (--low-impact) does not wait: it holds no token while idle.
    /// </summary>
    public static Task<MstpPort> OpenMstpAsync(ParseResult p, string portName, TimeSpan? replyDelay, CancellationToken ct, bool slave = false)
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
        if (replyDelay is { } delay)
        {
            options = options with { ReplyDelay = delay };
        }

        Action<MstpPort>? trace = null;
        if (p.GetValue(Trace))
        {
            trace = port =>
            {
                var clock = System.Diagnostics.Stopwatch.StartNew();
                port.FrameTraced += (f, sent) => Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{clock.Elapsed.TotalMilliseconds,9:0.0} {(sent ? "TX" : "RX")} {f}"));
                port.Log += m => Console.Error.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{clock.Elapsed.TotalMilliseconds,9:0.0} -- {m}"));
            };
        }

        return DatalinkFactory.OpenMstpAsync(portName, options, Console.Error.WriteLine, p.GetValue(Rts), started: trace, ct: ct);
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
        return await DatalinkFactory.OpenBipAsync(options, Console.Error.WriteLine, ct).ConfigureAwait(false);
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
        return DatalinkFactory.ResolveLocal(IPAddress.Any, p.GetResult(Address) is { Implicit: false } || p.GetResult(Bbmd) is { Implicit: false }, "with -i");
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

    private static byte[] ParseMac(string text) => LinkAddress.ParseMac(text);
}
