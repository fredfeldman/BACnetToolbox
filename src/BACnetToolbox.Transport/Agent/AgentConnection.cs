using System.Diagnostics;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Threading.Channels;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Transport.Agent;

public sealed record AgentClientOptions
{
    /// <summary>The pre-shared token from the agent's configuration.</summary>
    public required string Token { get; init; }

    public AgentMode Mode { get; init; } = AgentMode.Passive;

    /// <summary>SHA-256 fingerprint of the agent's certificate (hex, colons allowed). When null, <see cref="KnownAgentsPath"/> decides (trust on first use).</summary>
    public string? Fingerprint { get; init; }

    /// <summary>JSON file of host:port → fingerprint seen before. A changed certificate is refused.</summary>
    public string? KnownAgentsPath { get; init; }

    /// <summary>Refuse an agent that is neither in <see cref="KnownAgentsPath"/> nor given by <see cref="Fingerprint"/>, before the token is sent (nobody is there to check a first certificate).</summary>
    public bool RequireKnown { get; init; }

    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Accept a certificate that the agent did not sign itself: something between us and the agent (an antivirus
    /// web shield, a TLS-inspecting proxy) re-signed it. The interceptor's certificate is then what gets pinned.
    /// </summary>
    public bool AcceptIntercepted { get; init; }
}

/// <summary>
/// A connection to a remote MS/TP agent over TLS. Passive: <see cref="Source"/> yields the agent's line octets
/// for the same capture pipeline as a local port (timestamps taken on the agent, mapped onto this PC's
/// Stopwatch). Active: <see cref="Port"/> is a datalink port whose frames the agent's own master node carries.
/// </summary>
public sealed class AgentConnection : IAsyncDisposable
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private readonly TcpClient _tcp;
    private readonly SslStream _ssl;
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly Channel<SerialChunk> _chunks = Channel.CreateUnbounded<SerialChunk>(new UnboundedChannelOptions { SingleWriter = true, SingleReader = true });
    private readonly CancellationTokenSource _stop = new();
    private readonly long _localBase;
    private Task? _reader;
    private Task? _pinger;
    private RemotePort? _port;
    private int _disposed;

    private AgentConnection(TcpClient tcp, SslStream ssl, string endpoint, AgentWelcome welcome, string fingerprint, bool firstUse, string? interceptedBy)
    {
        InterceptedBy = interceptedBy;
        _tcp = tcp;
        _ssl = ssl;
        Endpoint = endpoint;
        Welcome = welcome;
        Fingerprint = fingerprint;
        FirstUse = firstUse;
        _localBase = Stopwatch.GetTimestamp();
        Clock = new CaptureClock(new DateTime(welcome.AnchorUtcTicks, DateTimeKind.Utc), _localBase);
        Source = new AgentSource(this);
    }

    public string Endpoint { get; }

    public AgentWelcome Welcome { get; }

    /// <summary>SHA-256 of the agent's certificate, colon-separated hex.</summary>
    public string Fingerprint { get; }

    /// <summary>Issuer of the certificate when it was not the agent's own self-signed one (TLS interception); null normally.</summary>
    public string? InterceptedBy { get; }

    /// <summary>Subject of the agent's certificate.</summary>
    public string CertificateSubject => _ssl.RemoteCertificate?.Subject ?? "";

    /// <summary>The certificate was not known before and has now been recorded.</summary>
    public bool FirstUse { get; }

    /// <summary>Maps the stamps of <see cref="Source"/> chunks to the agent's UTC time.</summary>
    public CaptureClock Clock { get; }

    public IOctetSource Source { get; }

    /// <summary>The agent's node as a datalink port (active mode only).</summary>
    public IDatalinkPort Port => _port ?? throw new InvalidOperationException("The agent connection is passive.");

    public long ChunksReceived { get; private set; }

    /// <summary>Text from the agent (token ring events, line trouble) and connection events.</summary>
    public event Action<string>? Log;

    /// <summary>The connection ended; null when closed by us.</summary>
    public event Action<Exception?>? Closed;

    /// <summary><c>agent://host[:port]</c>, <c>agent:host[:port]</c> or <c>host[:port]</c> → host and port.</summary>
    public static (string Host, int Port) ParseEndpoint(string text)
    {
        var t = text;
        foreach (var prefix in new[] { "agent://", "agent:" })
        {
            if (t.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                t = t[prefix.Length..];
                break;
            }
        }

        t = t.TrimEnd('/');
        if (t.StartsWith('['))
        {
            var close = t.IndexOf(']', StringComparison.Ordinal);
            var host6 = t[1..close];
            return (host6, close + 2 < t.Length && t[close + 1] == ':' ? int.Parse(t[(close + 2)..], System.Globalization.CultureInfo.InvariantCulture) : AgentProtocol.DefaultPort);
        }

        var colon = t.LastIndexOf(':');
        return colon > 0 && t.IndexOf(':', StringComparison.Ordinal) == colon
            ? (t[..colon], int.Parse(t[(colon + 1)..], System.Globalization.CultureInfo.InvariantCulture))
            : (t, AgentProtocol.DefaultPort);
    }

    public static async Task<AgentConnection> ConnectAsync(string endpoint, AgentClientOptions options, CancellationToken ct = default)
    {
        var (host, port) = ParseEndpoint(endpoint);
        var key = $"{host}:{port}";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(options.ConnectTimeout);
        var tcp = new TcpClient { NoDelay = true };
        SslStream? ssl = null;
        try
        {
            await tcp.ConnectAsync(host, port, timeout.Token).ConfigureAwait(false);
            string? seen = null;
            ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
            {
                seen = cert is null ? null : FingerprintOf(cert);
                return seen is not null;
            });
            // No session resumption: a resumed session reports the certificate of the session it resumes, which may not be the agent's current one.
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host, AllowTlsResume = false }, timeout.Token).ConfigureAwait(false);
            var remote = ssl.RemoteCertificate ?? throw new System.Security.Authentication.AuthenticationException($"The agent at {key} sent no certificate.");
            seen = FingerprintOf(remote);

            // Agents sign their own certificates. Anything else was re-signed on the way.
            var interceptedBy = remote.Issuer == remote.Subject ? null : remote.Issuer;
            if (interceptedBy is not null && !options.AcceptIntercepted)
            {
                throw new AuthenticationExceptionWithFingerprint($"The connection to the agent at {key} is being intercepted: its certificate was re-signed by \"{interceptedBy}\". " +
                    "Antivirus web shields and TLS-inspecting proxies do this. Exclude the agent's address or port (or bactb) from TLS scanning, or accept the interception (--accept-intercepted; in the app, \"Accept intercepted TLS\").");
            }

            var firstUse = Pin(key, seen!, options);

            await AgentProtocol.WriteAsync(ssl, AgentMessageType.Hello, AgentProtocol.Encode(new AgentHello(AgentProtocol.Version, options.Token, options.Mode)), timeout.Token).ConfigureAwait(false);
            var reply = await AgentProtocol.ReadAsync(ssl, timeout.Token).ConfigureAwait(false) ?? throw new IOException($"The agent at {key} closed the connection.");
            switch (reply.Type)
            {
                case AgentMessageType.Welcome:
                    break;
                case AgentMessageType.Refused:
                    throw new UnauthorizedAccessException($"The agent at {key} refused: {AgentProtocol.DecodeText(reply.Body)}");
                default:
                    throw new InvalidDataException($"The agent at {key} answered with {reply.Type}.");
            }

            var welcome = AgentProtocol.DecodeWelcome(reply.Body);
            var c = new AgentConnection(tcp, ssl, key, welcome, seen!, firstUse, interceptedBy);
            if (options.Mode == AgentMode.Active)
            {
                c._port = new RemotePort(c);
            }

            if (firstUse && options.Fingerprint is null)
            {
                Remember(key, seen!, options.KnownAgentsPath);
            }

            c._reader = Task.Run(c.ReadLoopAsync, CancellationToken.None);
            c._pinger = Task.Run(c.PingLoopAsync, CancellationToken.None);
            return c;
        }
        catch
        {
            if (ssl is not null)
            {
                await ssl.DisposeAsync().ConfigureAwait(false);
            }

            tcp.Dispose();
            throw;
        }
    }

    public static string FingerprintOf(X509Certificate cert) => Convert.ToHexString(SHA256.HashData(cert.GetRawCertData())).Chunk(2).Select(c => new string(c)).Aggregate((a, b) => a + ":" + b);

    private static string Normalise(string fingerprint) => fingerprint.Replace(":", "", StringComparison.Ordinal).Replace(" ", "", StringComparison.Ordinal).ToUpperInvariant();

    /// <summary>Checks the certificate; returns true if it is new (trust on first use).</summary>
    private static bool Pin(string key, string seen, AgentClientOptions options)
    {
        if (options.Fingerprint is { } wanted)
        {
            return Normalise(wanted) == Normalise(seen)
                ? false
                : throw new AuthenticationExceptionWithFingerprint($"The agent at {key} has certificate {seen}, not the expected {wanted}.");
        }

        var known = Load(options.KnownAgentsPath);
        if (known.TryGetValue(key, out var stored))
        {
            return Normalise(stored) == Normalise(seen)
                ? false
                : throw new AuthenticationExceptionWithFingerprint($"The certificate of the agent at {key} has changed (was {stored}, now {seen}). If the agent was reinstalled, remove its line from {options.KnownAgentsPath} or pass --fingerprint.");
        }

        return options.RequireKnown
            ? throw new AuthenticationExceptionWithFingerprint($"The agent at {key} is not known on this PC; its certificate is {seen}. Check that against 'bactb-agent fingerprint' on the agent, then give it as the fingerprint.")
            : true;
    }

    private static Dictionary<string, string> Load(string? path) =>
        path is not null && File.Exists(path) ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path)) ?? [] : [];

    private static void Remember(string key, string fingerprint, string? path)
    {
        if (path is null)
        {
            return;
        }

        var known = Load(path);
        known[key] = fingerprint;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        File.WriteAllText(path, JsonSerializer.Serialize(known, Indented));
    }

    private long ToLocal(long nanoseconds) => _localBase + (long)(nanoseconds * (Stopwatch.Frequency / 1e9));

    private async Task ReadLoopAsync()
    {
        Exception? failure = null;
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
                idle.CancelAfter(TimeSpan.FromSeconds(35));
                (AgentMessageType Type, byte[] Body)? m;
                try
                {
                    m = await AgentProtocol.ReadAsync(_ssl, idle.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!_stop.IsCancellationRequested)
                {
                    throw new TimeoutException("Nothing from the agent for 35 s.");
                }

                if (m is not { } msg)
                {
                    failure = new IOException("The agent closed the connection.");
                    break;
                }

                switch (msg.Type)
                {
                    case AgentMessageType.Chunk:
                        var c = AgentProtocol.DecodeChunk(msg.Body);
                        ChunksReceived++;
                        _chunks.Writer.TryWrite(new SerialChunk(c.Octets, ToLocal(c.Nanoseconds), c.Errors));
                        break;
                    case AgentMessageType.Npdu:
                        var n = AgentProtocol.DecodeNpdu(msg.Body);
                        _port?.Deliver(new DatalinkFrame([n.Mac], n.Npdu, 0, n.Broadcast, ToLocal(n.Nanoseconds)));
                        break;
                    case AgentMessageType.Log:
                        Log?.Invoke(AgentProtocol.DecodeText(msg.Body));
                        break;
                    case AgentMessageType.Refused:
                        failure = new IOException("The agent ended the session: " + AgentProtocol.DecodeText(msg.Body));
                        _stop.Cancel();
                        break;
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or TimeoutException or ObjectDisposedException)
        {
            failure = _stop.IsCancellationRequested && ex is ObjectDisposedException ? null : ex;
        }

        _chunks.Writer.TryComplete();
        if (failure is not null)
        {
            Log?.Invoke("Agent connection lost: " + failure.Message);
        }

        Closed?.Invoke(failure);
    }

    private async Task PingLoopAsync()
    {
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), _stop.Token).ConfigureAwait(false);
                await SendAsync(AgentMessageType.Ping, ReadOnlyMemory<byte>.Empty).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
        {
        }
    }

    private async ValueTask SendAsync(AgentMessageType type, ReadOnlyMemory<byte> body, CancellationToken ct = default)
    {
        await _writeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await AgentProtocol.WriteAsync(_ssl, type, body, ct).ConfigureAwait(false);
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        try
        {
            await _ssl.ShutdownAsync().ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
        }

        await _ssl.DisposeAsync().ConfigureAwait(false);
        _tcp.Dispose();
        foreach (var t in new[] { _reader, _pinger })
        {
            if (t is not null)
            {
                try
                {
                    await t.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is TimeoutException or OperationCanceledException)
                {
                }
            }
        }

        _chunks.Writer.TryComplete();
        _writeLock.Dispose();
        _stop.Dispose();
    }

    /// <summary>The certificate did not match the one expected.</summary>
    public sealed class AuthenticationExceptionWithFingerprint(string message) : System.Security.Authentication.AuthenticationException(message);

    private sealed class AgentSource(AgentConnection c) : IOctetSource
    {
        public string Name => $"agent {c.Endpoint}: {c.Welcome.Line}";

        public int BaudRate => c.Welcome.BaudRate;

        public TimestampSource TimestampSource => c.Welcome.TimestampSource;

        public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            while (true)
            {
                SerialChunk? chunk;
                try
                {
                    if (!await c._chunks.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        yield break;
                    }

                    if (!c._chunks.Reader.TryRead(out chunk))
                    {
                        continue;
                    }
                }
                catch (OperationCanceledException)
                {
                    yield break;
                }

                yield return chunk;
            }
        }

        public ValueTask DisposeAsync() => c.DisposeAsync();
    }

    private sealed class RemotePort(AgentConnection c) : IDatalinkPort
    {
        public string Name => $"MS/TP via agent {c.Endpoint} ({c.Welcome.Line}), MAC {c.Welcome.Mac}";

        public byte[] LocalMac => [c.Welcome.Mac];

        public int MaxNpduLength => c.Welcome.MaxNpduLength;

        public event Action<DatalinkFrame>? FrameReceived;

        public void Deliver(DatalinkFrame f) => FrameReceived?.Invoke(f);

        public async ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
        {
            if (npdu.Length > MaxNpduLength)
            {
                throw new ArgumentException($"NPDU of {npdu.Length} octets is longer than MS/TP carries ({MaxNpduLength}).", nameof(npdu));
            }

            var destination = destinationMac is { Length: 1 } mac && mac[0] != 0xFF ? mac[0] : (byte?)null;
            await c.SendAsync(AgentMessageType.SendNpdu, AgentProtocol.EncodeSend(destination, npdu.Span), cancellationToken).ConfigureAwait(false);
        }

        public ValueTask DisposeAsync() => c.DisposeAsync();
    }
}
