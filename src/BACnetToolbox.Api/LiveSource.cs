using System.IO.Ports;
using System.Net;
using System.Security.Authentication;
using System.Threading.Channels;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Hosting;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Transport.Pcap;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// An open live source for the analyzers (M18b): an Npcap/libpcap interface, a serial port in listen-only, a remote
/// MS/TP agent in passive mode, or a simulated trunk. All of them only listen. The client always names the source.
/// </summary>
internal sealed class LiveSource : IAsyncDisposable
{
    public const string DefaultFilter = "udp portrange 47808-47823";

    /// <summary>Packets waiting for the analyzer before new ones are dropped (and counted).</summary>
    private const int MaxWaiting = 100_000;

    private static readonly TimeSpan Probe = TimeSpan.FromSeconds(3);

    private readonly List<string> _notes = [];

    public required string Name { get; init; }

    /// <summary>ip: the packets.</summary>
    public ChannelReader<CapturedPacket>? Packets { get; init; }

    /// <summary>mstp: the line's octets; null until <see cref="DetectAsync"/> when the baud rate is not known.</summary>
    public IOctetSource? Line { get; private set; }

    public CaptureClock Clock { get; init; } = new();

    /// <summary>What to tell the client about this source.</summary>
    public IReadOnlyList<string> Notes => _notes;

    /// <summary>Packets lost before the analyzer saw them.</summary>
    public Func<long> Dropped { get; init; } = () => 0;

    /// <summary>Why the source ended by itself, when it said.</summary>
    public Func<string?> Ended { get; init; } = () => null;

    public Func<ValueTask>? Close { get; init; }

    private Func<int, IOctetSource>? OpenAt { get; init; }

    public async ValueTask DisposeAsync()
    {
        if (Line is { } line)
        {
            await line.DisposeAsync().ConfigureAwait(false);
        }

        if (Close is { } close)
        {
            await close().ConfigureAwait(false);
        }
    }

    // ---- BACnet/IP ------------------------------------------------------------------------------

    /// <summary>The device meant by a name, an IPv4 address or part of a description. Several matches are refused, not picked from.</summary>
    internal static PcapDevice Device(string what, IReadOnlyList<PcapDevice> devices)
    {
        if (devices.FirstOrDefault(d => d.Name.Equals(what, StringComparison.OrdinalIgnoreCase)) is { } named)
        {
            return named;
        }

        var match = IPAddress.TryParse(what, out var ip)
            ? devices.Where(d => d.Addresses.Contains(ip)).ToList()
            : devices.Where(d => d.Description?.Contains(what, StringComparison.OrdinalIgnoreCase) == true).ToList();
        return match.Count switch
        {
            1 => match[0],
            0 => throw new KeyNotFoundException($"No capture interface matches '{what}': GET /analyzers/sources lists them."),
            _ => throw new ArgumentException($"'{what}' matches {match.Count} capture interfaces ({string.Join("; ", match.Select(d => d.Description ?? d.Name))}): give a name from GET /analyzers/sources."),
        };
    }

    public static LiveSource OpenIp(PcapDevice device, string filter)
    {
        var overflow = 0L;
        var packets = Channel.CreateBounded<CapturedPacket>(new BoundedChannelOptions(MaxWaiting) { FullMode = BoundedChannelFullMode.DropWrite, SingleWriter = false },
            _ => Interlocked.Increment(ref overflow));
        var capture = PcapCapture.Start(device, filter);
        string? failure = null;
        capture.FrameReceived += f => packets.Writer.TryWrite(new CapturedPacket(f.TimestampUtc, f.Data, f.LinkType));
        capture.Failed += e =>
        {
            failure = e;
            packets.Writer.TryComplete();
        };
        return new LiveSource
        {
            Name = device.Description ?? device.Name,
            Packets = packets.Reader,
            Dropped = () => capture.Statistics().Dropped + Interlocked.Read(ref overflow),
            Ended = () => failure,
            Close = capture.DisposeAsync,
        };
    }

    // ---- MS/TP ----------------------------------------------------------------------------------

    /// <summary>A serial port of this PC by its exact name. The API opens no other path.</summary>
    internal static string SerialPortNamed(string what, IEnumerable<string> ports) =>
        ports.FirstOrDefault(p => p.Equals(what, StringComparison.OrdinalIgnoreCase))
        ?? throw new KeyNotFoundException($"No serial port '{what}': GET /analyzers/sources lists them. For MS/TP a source is a serial port, agent://HOST or sim.");

    public static LiveSource OpenSerial(string port, int? baud)
    {
        IOctetSource Open(int rate)
        {
            try
            {
                return SerialOctetSource.Open(port, rate);
            }
            catch (UnauthorizedAccessException)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"{port} is in use by another program (or by this one).");
            }
        }

        // Opened now also when the rate is to be found, so a port in use is refused at once.
        return new LiveSource { Name = port, Line = Open(baud ?? MstpBaudDetector.StandardRates[0]), OpenAt = baud is null ? Open : null };
    }

    /// <summary>With no baud rate given: listen at each standard rate and keep the one that decodes.</summary>
    public async Task DetectAsync(Action<string> progress, CancellationToken ct)
    {
        if (OpenAt is not { } open)
        {
            return;
        }

        if (Line is { } probe)
        {
            Line = null;
            await probe.DisposeAsync().ConfigureAwait(false);
        }

        progress($"finding the baud rate of {Name}");
        var best = await MstpBaudDetector.DetectAsync(open, Probe, s => progress($"{s.BaudRate} baud: {s.ValidFrames} good frames, {s.BadFrames} bad"), ct).ConfigureAwait(false)
            ?? throw new IOException($"No baud rate decoded as MS/TP on {Name}: check the wiring (A/B may be swapped) and that the trunk is running, or give baud.");
        Line = open(best.BaudRate);
        _notes.Add($"Found {best.BaudRate} baud by listening.");
    }

    public static LiveSource Simulated(int? baud) => new()
    {
        Name = "simulated MS/TP trunk",
        Line = new SimulatedOctetSource(new MstpTrafficOptions { Seed = Environment.TickCount, BaudRate = baud ?? 38400, Duration = Timeout.InfiniteTimeSpan }),
    };

    /// <summary>
    /// Connect to an agent, passive. It must be known on this PC (known-agents.json) or its fingerprint given: a first
    /// certificate is never trusted here, and the server's own token only goes to agents this PC knows.
    /// </summary>
    public static async Task<LiveSource> OpenAgentAsync(AnalyzerRequest body, string endpoint, ApiOptions options, Action<string> log, CancellationToken ct)
    {
        var fingerprint = string.IsNullOrWhiteSpace(body.Fingerprint) ? null : body.Fingerprint.Trim();
        var token = !string.IsNullOrEmpty(body.AgentToken) ? body.AgentToken
            : fingerprint is null && !string.IsNullOrEmpty(options.AgentToken) ? options.AgentToken
            : throw new ArgumentException(fingerprint is null
                ? "An agent needs its token: agentToken, or BACTB_AGENT_TOKEN where the server runs."
                : "Give agentToken with fingerprint: the server's own agent token only goes to agents known on its PC.");
        AgentConnection agent;
        try
        {
            agent = await DatalinkFactory.ConnectAgentAsync(endpoint, new AgentClientOptions
            {
                Token = token,
                Mode = AgentMode.Passive,
                Fingerprint = fingerprint,
                KnownAgentsPath = options.KnownAgentsPath,
                RequireKnown = true,
                AcceptIntercepted = body.AcceptIntercepted,
            }, log, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is AuthenticationException or UnauthorizedAccessException or InvalidDataException)
        {
            throw new ApiException(StatusCodes.Status502BadGateway, ex.Message);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"the agent at {endpoint} did not answer.");
        }

        string? failure = null;
        agent.Closed += e => failure = e?.Message;
        var source = new LiveSource { Name = $"agent {agent.Endpoint}: {agent.Welcome.Line}", Line = agent.Source, Clock = agent.Clock, Ended = () => failure };
        if (agent.InterceptedBy is { } by)
        {
            source._notes.Add($"TLS to the agent is intercepted by \"{by}\"; that program can read the token and the traffic.");
        }

        return source;
    }

    /// <summary>For tests: a line of their own.</summary>
    internal static LiveSource Of(string name, IOctetSource line, CaptureClock? clock = null) => new() { Name = name, Line = line, Clock = clock ?? new CaptureClock() };

    // ---- what there is --------------------------------------------------------------------------

    /// <summary>Capture interfaces and serial ports. Nothing is opened.</summary>
    public static AnalyzerSourcesView List()
    {
        var version = PcapCapture.Version(out var why);
        IReadOnlyList<CaptureInterfaceView> interfaces = [];
        if (version is not null)
        {
            try
            {
                interfaces = [.. PcapCapture.Devices().Select(d => new CaptureInterfaceView(d.Name, d.Description, [.. d.Addresses.Select(a => a.ToString())], d.Up, d.Loopback))];
            }
            catch (InvalidOperationException ex)
            {
                why = ex.Message;
            }
        }

        return new AnalyzerSourcesView(version, why, interfaces, [.. SerialPort.GetPortNames().Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase)]);
    }
}
