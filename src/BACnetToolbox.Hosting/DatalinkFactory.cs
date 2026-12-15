using System.Net;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Bip6;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Transport.Sc;

namespace BACnetToolbox.Hosting;

/// <summary>
/// Opens each kind of datalink the same way for every front end (window, CLI, and later the API): B/IP, BACnet/IPv6,
/// MS/TP on a serial port or named pipe, an MS/TP agent, and BACnet/SC. What happens is reported through
/// <c>log</c>; asking the user before transmitting stays with the caller.
/// </summary>
public static class DatalinkFactory
{
    /// <summary>How long a master waits after joining for its first token and successor.</summary>
    public static readonly TimeSpan JoinWait = TimeSpan.FromSeconds(5);

    /// <summary>
    /// The local address to bind. "All interfaces" only works when there is one network to broadcast on, or when
    /// nothing is broadcast (a unicast target or a BBMD): with several, Who-Is would go to whichever network has the
    /// gateway, usually the office one. Then the caller must choose, and the error lists the networks.
    /// </summary>
    /// <param name="hint">Where the user chooses, for the error, e.g. "with -i".</param>
    public static IPAddress ResolveLocal(IPAddress requested, bool unicastOnly, string hint) =>
        requested.Equals(IPAddress.Any) && !unicastOnly ? LocalNetworks.Default(hint) : requested;

    public static async Task<BipPort> OpenBipAsync(BipPortOptions options, Action<string> log, CancellationToken ct = default)
    {
        var port = await BipPort.OpenAsync(options, ct).ConfigureAwait(false);
        log($"Using {port.Name}, broadcasts to {(port.IsForeignDevice ? "the BBMD" : port.BroadcastEndPoint.ToString())}");
        return port;
    }

    /// <summary>BACnet/IPv6, optionally as a BBMD (Annex U.4) when <paramref name="bbmd"/> is given.</summary>
    public static async Task<Bip6Port> OpenBip6Async(Bip6PortOptions options, Bbmd6Options? bbmd, Action<string> log, CancellationToken ct = default)
    {
        var port = await Bip6Port.OpenAsync(options, ct).ConfigureAwait(false);
        port.Log += m => log("ipv6: " + m);
        if (bbmd is not null)
        {
            try
            {
                var b = port.EnableBbmd(bbmd);
                b.Log += m => log("ipv6: " + m);
                log($"BBMD at {b.Address}, {b.Peers.Count} peer(s){(b.Peers.Count > 0 ? ": " + string.Join(", ", b.Peers) : "")}; foreign devices {(b.Options.AcceptForeignDevices ? "accepted" : "refused")}.");
            }
            catch
            {
                await port.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }

        log($"Using {port.Name}, broadcasts to {port.BroadcastEndPoint}{(port.MulticastError is { } e ? $" (warning: {e}; broadcasts from others will not arrive)" : "")}");
        return port;
    }

    /// <summary>BACnet/SC through a hub. Problems with our own certificate are reported first.</summary>
    public static async Task<ScPort> OpenScAsync(ScPortOptions options, Action<string> log, CancellationToken ct = default)
    {
        foreach (var f in ScCertificates.Check(options.Tls.Certificate, options.Tls.TrustedCas).Where(f => !f.Ok || f.Warning))
        {
            log($"Our certificate: {f}");
        }

        BacnetAddress.SixOctetMacsAreVmacs = true;
        var port = await ScPort.OpenAsync(options, m => log("sc: " + m), ct).ConfigureAwait(false);
        log($"Using {port.Name} ({port.HubStatus}), UUID {port.DeviceUuid}.");
        port.DirectConnected += d => log($"sc: direct connection {(d.Initiated ? "to" : "from")} {d.Vmac} ({d.Certificate}) is up.");
        return port;
    }

    /// <summary><c>pipe:NAME</c> or <c>\\.\pipe\NAME</c> is a named pipe to a virtual bus; anything else a serial port.</summary>
    public static bool IsPipeLine(string line) => line.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) || line.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase);

    /// <summary><c>agent:HOST[:PORT]</c> or <c>agent://HOST</c>: a remote MS/TP agent rather than a local line.</summary>
    public static bool IsAgentLine(string line) => line.StartsWith("agent:", StringComparison.OrdinalIgnoreCase);

    /// <summary>Open an MS/TP line: a serial port, or a named pipe. The line is never chosen for the caller.</summary>
    public static async Task<IOctetLine> OpenLineAsync(string line, int baud, bool rts = false, TimeSpan? pipeTimeout = null, CancellationToken ct = default)
    {
        if (line.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase))
        {
            return await PipeOctetLine.ConnectAsync(line[5..], baud, pipeTimeout, ct).ConfigureAwait(false);
        }

        if (line.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase))
        {
            return await PipeOctetLine.ConnectAsync(line, baud, pipeTimeout, ct).ConfigureAwait(false);
        }

        return SerialOctetLine.Open(line, baud, rts);
    }

    /// <summary>
    /// Start an MS/TP node on an open line. A master waits (up to <see cref="JoinWait"/>) until it has held the token
    /// and found its successor, so the first request can go out at once; a slave or low-impact master holds no token
    /// while idle and does not wait. The line is closed if the node cannot start.
    /// </summary>
    /// <param name="started">Called before the join wait, e.g. to trace the join's frames.</param>
    public static async Task<MstpPort> StartMstpAsync(IOctetLine line, MstpNodeOptions options, Action<string> log, Action<MstpPort>? started = null, CancellationToken ct = default)
    {
        options.Validate();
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

        try
        {
            started?.Invoke(port);
            if (options.Slave || options.LowImpact)
            {
                log($"On {line.Name}: {options.DescribeImpact()}");
                return port;
            }

            log($"Joining {line.Name} as MS/TP master {options.Mac} (Max_Master {options.MaxMaster}, Max_Info_Frames {options.MaxInfoFrames}). This node transmits.");
            var until = DateTime.UtcNow + JoinWait;

            // Wait for a token and for our successor to be found (NS stays our own MAC until a Poll-For-Master answers).
            while (!port.SoleMaster && (port.TokensReceived == 0 || port.NextStation == options.Mac) && DateTime.UtcNow < until)
            {
                await Task.Delay(50, ct).ConfigureAwait(false);
            }
        }
        catch
        {
            await port.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        log(port.SoleMaster ? "No other master answered: we are the sole master on this bus."
            : port.TokensReceived > 0 ? $"In the token ring; next station {port.NextStation}."
            : $"No token yet after {JoinWait.TotalSeconds:0} s. Is the bus running, the baud right, and MAC {options.Mac} within the other masters' Max_Master?");
        return port;
    }

    /// <summary>Open the line and start the node on it (see <see cref="StartMstpAsync"/>).</summary>
    public static async Task<MstpPort> OpenMstpAsync(string line, MstpNodeOptions options, Action<string> log, bool rts = false, TimeSpan? pipeTimeout = null, Action<MstpPort>? started = null, CancellationToken ct = default)
    {
        options.Validate();
        var octets = await OpenLineAsync(line, options.BaudRate, rts, pipeTimeout, ct).ConfigureAwait(false);
        return await StartMstpAsync(octets, options, log, started, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Connect to an MS/TP agent. Reports a TLS interception (whoever intercepts can read the token) and a first-use
    /// certificate pin, which the user should check against <c>bactb-agent fingerprint</c>.
    /// </summary>
    public static async Task<AgentConnection> ConnectAgentAsync(string endpoint, AgentClientOptions options, Action<string> log, CancellationToken ct = default)
    {
        var agent = await AgentConnection.ConnectAsync(endpoint, options, ct).ConfigureAwait(false);
        if (agent.InterceptedBy is { } by)
        {
            log($"Warning: TLS to the agent is intercepted by \"{by}\"; that program can read the token and the traffic.");
        }

        agent.Log += m => log("agent: " + m);
        if (agent.FirstUse && options.Fingerprint is null)
        {
            log($"First connection to {agent.Endpoint}: trusting certificate {agent.Fingerprint} from now on. Check it against 'bactb-agent fingerprint' on the agent.");
        }

        var w = agent.Welcome;
        log($"Connected to agent \"{w.Agent}\" at {agent.Endpoint}: {w.Line}, {w.BaudRate} baud, {(options.Mode == AgentMode.Active ? $"active as MAC {w.Mac}" : "passive")}.");
        return agent;
    }
}
