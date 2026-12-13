using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading.Channels;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Agent;

/// <summary>
/// The remote MS/TP agent: owns one RS-485 line, streams every chunk read from it (stamped where it was read)
/// to each connected client over TLS, and, for one client at a time and only if the configuration allows it,
/// runs an MS/TP master node on the line that carries that client's NPDUs. Decoding and analysis stay in the app.
/// </summary>
public sealed class AgentServer : IAsyncDisposable
{
    private readonly AgentConfig _config;
    private readonly X509Certificate2 _certificate;
    private readonly TeeOctetLine _tee;
    private readonly byte[] _tokenHash;
    private readonly Lock _lock = new();
    private readonly List<Session> _sessions = [];
    private readonly CancellationTokenSource _stop = new();
    private TcpListener? _listener;
    private Task? _accept;
    private Session? _activeOwner;
    private MstpPort? _node;

    /// <param name="line">The line; writable (an <see cref="IOctetLine"/>) only if active mode is to be possible.</param>
    public AgentServer(AgentConfig config, IOctetSource line, X509Certificate2 certificate)
    {
        _config = config;
        _certificate = certificate;
        _tee = new TeeOctetLine(line, config.Rs485.ReceiveDuringSend);
        _tokenHash = SHA256.HashData(Encoding.UTF8.GetBytes(config.Token));
        _tee.ChunkRead += OnChunk;
        _tee.Ended += e => Log?.Invoke("The line ended" + (e is null ? "." : ": " + e.Message));
    }

    public event Action<string>? Log;

    public IPEndPoint? LocalEndPoint => _listener?.LocalEndpoint as IPEndPoint;

    public int Clients
    {
        get
        {
            lock (_lock)
            {
                return _sessions.Count;
            }
        }
    }

    public string Fingerprint => AgentConnection.FingerprintOf(_certificate);

    public string Subject => _certificate.Subject;

    public void Start()
    {
        _listener = new TcpListener(IPAddress.Parse(_config.Listen), _config.Port);
        _listener.Start();
        _accept = Task.Run(AcceptLoopAsync);
        Log?.Invoke($"Listening on {_listener.LocalEndpoint} for {_tee.Name}; certificate {Fingerprint}; active mode {(_config.Active.Allowed ? $"allowed as MAC {_config.Active.Mac}" : "not allowed")}.");
    }

    private async Task AcceptLoopAsync()
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient tcp;
            try
            {
                tcp = await _listener!.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                break;
            }

            _ = Task.Run(() => ServeAsync(tcp));
        }
    }

    private async Task ServeAsync(TcpClient tcp)
    {
        tcp.NoDelay = true;
        var who = tcp.Client.RemoteEndPoint?.ToString() ?? "?";
        await using var ssl = new SslStream(tcp.GetStream(), false);
        Session? session = null;
        try
        {
            using var handshake = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            handshake.CancelAfter(TimeSpan.FromSeconds(10));
            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = _certificate, AllowTlsResume = false }, handshake.Token).ConfigureAwait(false);
            var first = await AgentProtocol.ReadAsync(ssl, handshake.Token).ConfigureAwait(false);
            if (first is not { Type: AgentMessageType.Hello } hello)
            {
                return;
            }

            var h = AgentProtocol.DecodeHello(hello.Body);
            if (Refusal(h) is { } why)
            {
                Log?.Invoke($"{who}: refused ({why}).");
                await Task.Delay(TimeSpan.FromSeconds(1), _stop.Token).ConfigureAwait(false); // slows down token guessing
                await AgentProtocol.WriteAsync(ssl, AgentMessageType.Refused, AgentProtocol.EncodeText(why), handshake.Token).ConfigureAwait(false);
                return;
            }

            session = new Session(ssl, who, h.Mode, Stopwatch.GetTimestamp());
            lock (_lock)
            {
                if (h.Mode == AgentMode.Active)
                {
                    if (_activeOwner is not null)
                    {
                        session = null;
                    }
                    else
                    {
                        _activeOwner = session;
                    }
                }

                if (session is not null)
                {
                    _sessions.Add(session);
                }
            }

            if (session is null)
            {
                await AgentProtocol.WriteAsync(ssl, AgentMessageType.Refused, AgentProtocol.EncodeText("another client is using active mode"), handshake.Token).ConfigureAwait(false);
                return;
            }

            if (h.Mode == AgentMode.Active)
            {
                StartNode();
            }

            await AgentProtocol.WriteAsync(ssl, AgentMessageType.Welcome, AgentProtocol.Encode(new AgentWelcome(
                AgentProtocol.Version, _config.Name, _tee.Name, _tee.BaudRate, _tee.TimestampSource, DateTime.UtcNow.Ticks,
                _config.Active.Allowed && _tee.CanWrite, _config.Active.Mac, MstpFrame.MaxLegacyDataLength)), handshake.Token).ConfigureAwait(false);
            Log?.Invoke($"{who}: connected ({h.Mode}).");

            var writer = Task.Run(() => WriteLoopAsync(session));
            await ReadLoopAsync(session).ConfigureAwait(false);
            session.Outgoing.Writer.TryComplete();
            await writer.ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or OperationCanceledException or System.Security.Authentication.AuthenticationException or ObjectDisposedException)
        {
            if (!_stop.IsCancellationRequested)
            {
                Log?.Invoke($"{who}: {ex.Message}");
            }
        }
        finally
        {
            if (session is not null)
            {
                await EndAsync(session).ConfigureAwait(false);
                Log?.Invoke($"{who}: disconnected ({session.Dropped} chunks dropped for a slow link).");
            }

            tcp.Dispose();
        }
    }

    private string? Refusal(AgentHello h)
    {
        if (h.Version != AgentProtocol.Version)
        {
            return $"protocol version {h.Version}, this agent speaks {AgentProtocol.Version}";
        }

        if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(h.Token)), _tokenHash))
        {
            return "wrong token";
        }

        if (h.Mode == AgentMode.Active && !_config.Active.Allowed)
        {
            return "active mode is not allowed in this agent's configuration";
        }

        if (h.Mode == AgentMode.Active && !_tee.CanWrite)
        {
            return "the line is listen-only";
        }

        lock (_lock)
        {
            return _sessions.Count >= _config.MaxClients ? $"already {_sessions.Count} clients" : null;
        }
    }

    private void StartNode()
    {
        var options = _config.Active.ToNodeOptions(_config.Baud);
        var node = MstpPort.Start(_tee.Tap("agent node"), options);
        node.FrameReceived += OnNodeFrame;
        node.Log += m => Broadcast(AgentMessageType.Log, AgentProtocol.EncodeText(m));
        _node = node;
        Log?.Invoke(options.LowImpact ? options.DescribeImpact() : $"MS/TP master {options.Mac} joined the token ring.");
    }

    private void OnNodeFrame(DatalinkFrame f)
    {
        var owner = _activeOwner;
        owner?.Enqueue(AgentMessageType.Npdu, AgentProtocol.Encode(new AgentNpdu(f.SourceMac[0], f.WasBroadcast, owner.Nanoseconds(f.Timestamp), f.Npdu.ToArray())));
    }

    private void OnChunk(SerialChunk chunk, bool sent)
    {
        Session[] sessions;
        lock (_lock)
        {
            sessions = [.. _sessions];
        }

        foreach (var s in sessions)
        {
            s.Enqueue(AgentMessageType.Chunk, AgentProtocol.Encode(new AgentChunk(s.Nanoseconds(chunk.Timestamp), chunk.Errors, sent, chunk.Octets)));
        }
    }

    private void Broadcast(AgentMessageType type, byte[] body)
    {
        lock (_lock)
        {
            foreach (var s in _sessions)
            {
                s.Enqueue(type, body);
            }
        }
    }

    private async Task ReadLoopAsync(Session s)
    {
        while (!_stop.IsCancellationRequested)
        {
            using var idle = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            idle.CancelAfter(TimeSpan.FromSeconds(35));
            var m = await AgentProtocol.ReadAsync(s.Stream, idle.Token).ConfigureAwait(false);
            if (m is not { } msg)
            {
                return;
            }

            switch (msg.Type)
            {
                case AgentMessageType.Ping:
                    s.Enqueue(AgentMessageType.Ping, []);
                    break;
                case AgentMessageType.SendNpdu when s.Mode == AgentMode.Active && _node is { } node:
                    var (destination, npdu) = AgentProtocol.DecodeSend(msg.Body);
                    if (npdu.Length <= node.MaxNpduLength)
                    {
                        await node.SendAsync(destination is { } d ? [d] : null, npdu).ConfigureAwait(false);
                    }

                    break;
            }
        }
    }

    private static async Task WriteLoopAsync(Session s)
    {
        try
        {
            await foreach (var (type, body) in s.Outgoing.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                await AgentProtocol.WriteAsync(s.Stream, type, body, CancellationToken.None).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
        }
    }

    private async Task EndAsync(Session s)
    {
        MstpPort? node = null;
        lock (_lock)
        {
            _sessions.Remove(s);
            if (_activeOwner == s)
            {
                _activeOwner = null;
                node = _node;
                _node = null;
            }
        }

        s.Outgoing.Writer.TryComplete();
        if (node is not null)
        {
            await node.DisposeAsync().ConfigureAwait(false);
            Log?.Invoke($"MS/TP master {node.Options.Mac} left the token ring.");
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_stop.IsCancellationRequested)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        _listener?.Stop();
        if (_accept is not null)
        {
            await _accept.ConfigureAwait(false);
        }

        Session[] sessions;
        lock (_lock)
        {
            sessions = [.. _sessions];
        }

        foreach (var s in sessions)
        {
            s.Outgoing.Writer.TryComplete();
            await s.Stream.DisposeAsync().ConfigureAwait(false);
        }

        if (_node is { } node)
        {
            await node.DisposeAsync().ConfigureAwait(false);
        }

        await _tee.DisposeAsync().ConfigureAwait(false);
        _stop.Dispose();
    }

    private sealed class Session(SslStream stream, string who, AgentMode mode, long anchor)
    {
        public SslStream Stream { get; } = stream;

        public string Who { get; } = who;

        public AgentMode Mode { get; } = mode;

        /// <summary>Chunks queue up while TLS writes are slow; past 2 s of a busy 115200 bus the oldest are dropped.</summary>
        public Channel<(AgentMessageType, byte[])> Outgoing { get; } = Channel.CreateBounded<(AgentMessageType, byte[])>(new BoundedChannelOptions(4096) { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest });

        public long Dropped { get; private set; }

        public long Nanoseconds(long timestamp) => (long)((timestamp - anchor) * (1e9 / Stopwatch.Frequency));

        public void Enqueue(AgentMessageType type, byte[] body)
        {
            if (Outgoing.Reader.Count >= 4096)
            {
                Dropped++;
            }

            Outgoing.Writer.TryWrite((type, body));
        }
    }
}
