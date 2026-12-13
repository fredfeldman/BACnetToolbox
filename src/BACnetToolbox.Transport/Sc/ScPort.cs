using System.Diagnostics;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Transport.Sc;

public sealed record ScPortOptions
{
    public required Uri PrimaryHub { get; init; }

    public Uri? FailoverHub { get; init; }

    public required ScTlsOptions Tls { get; init; }

    /// <summary>Our VMAC (random-48 by default, as [135 Annex AB.1.5.2] recommends).</summary>
    public Vmac Vmac { get; init; } = Vmac.Random();

    /// <summary>Our device UUID. Must be stable for a device and unique on the site.</summary>
    public Guid DeviceUuid { get; init; } = Guid.NewGuid();

    public ushort MaxBvlcLength { get; init; } = ScMessage.DefaultMaxBvlcLength;

    public ushort MaxNpduLength { get; init; } = ScMessage.DefaultMaxNpduLength;

    /// <summary>SC_Connect_Wait_Timeout: TCP + TLS + upgrade + Connect-Accept, per hub.</summary>
    public TimeSpan ConnectWaitTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>SC_Disconnect_Wait_Timeout: how long to wait for a Disconnect-ACK.</summary>
    public TimeSpan DisconnectWaitTimeout { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>SC_Heartbeat_Timeout: send a Heartbeat-Request when nothing arrived for this long.</summary>
    public TimeSpan HeartbeatTimeout { get; init; } = TimeSpan.FromSeconds(300);

    /// <summary>SC_Minimum_Reconnect_Time: first wait after both hubs failed, and how often to retry the primary while on the failover.</summary>
    public TimeSpan MinimumReconnectTime { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Opens the stream under TLS instead of TCP (tests over in-memory pipes, tunnels). Null = TCP.</summary>
    public ScStreamConnector? Connector { get; init; }

    /// <summary>SC_Direct_Connect_Initiate_Enable: open direct connections to the nodes we send unicasts to.</summary>
    public bool DirectConnectInitiate { get; init; }

    /// <summary>Accept direct connections on this TCP listener (SC_Direct_Connect_Binding). Null = no listener.</summary>
    public System.Net.IPEndPoint? DirectConnectListen { get; init; }

    /// <summary>SC_Direct_Connect_Accept_URIs: what we answer Address-Resolution with. Default: from the listener's address.</summary>
    public IReadOnlyList<Uri> DirectConnectAcceptUris { get; init; } = [];

    /// <summary>Opens the stream under TLS for direct connections instead of TCP (tests). Null = TCP.</summary>
    public ScStreamConnector? DirectConnector { get; init; }

    /// <summary>Close a direct connection we started when no unicast used it for this long.</summary>
    public TimeSpan DirectConnectIdleTimeout { get; init; } = TimeSpan.FromMinutes(5);

    /// <summary>After a failed attempt, wait this long before trying a direct connection to the same node again.</summary>
    public TimeSpan DirectConnectRetryTime { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>SC_Maximum_Reconnect_Time: the wait doubles up to this.</summary>
    public TimeSpan MaximumReconnectTime { get; init; } = TimeSpan.FromSeconds(600);
}

/// <summary>A failed connection attempt, as SC_Failed_Connection_Requests records them.</summary>
public sealed record ScFailedConnection(DateTime Time, Uri Hub, ScConnectStep Step, ErrorCode Code, string Message, ScCertProblem? Certificate);

/// <summary>Both hubs refused or could not be reached; one entry per hub tried.</summary>
public sealed class ScNoHubException(IReadOnlyList<ScFailedConnection> attempts)
    : Exception("No BACnet/SC hub connection:" + string.Concat(attempts.Select(a => $"\n  {a.Hub}: [{a.Step}] {a.Message}")))
{
    public IReadOnlyList<ScFailedConnection> Attempts { get; } = attempts;
}

/// <summary>
/// A BACnet/SC node's hub connector [135 Annex AB.5.2] as a datalink port: connects to the primary hub, falls
/// back to the failover hub, keeps trying the primary while on the failover, sends heartbeats, and carries NPDUs
/// as Encapsulated-NPDU messages. Direct connections are not accepted (Address-Resolution is NAKed).
/// </summary>
public sealed partial class ScPort : IDatalinkPort
{
    private readonly ScPortOptions _options;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<ScFailedConnection> _failures = [];
    private readonly object _gate = new();
    private ScConnection? _current;
    private Task? _loop;
    private long _heartbeatSent;
    private int _disposed;

    private ScPort(ScPortOptions options)
    {
        _options = options;
    }

    /// <summary>
    /// Connect (primary, then failover) and keep the connection up in the background. Throws
    /// <see cref="ScNoHubException"/> with the reason for each hub when neither accepts us.
    /// </summary>
    public static async Task<ScPort> OpenAsync(ScPortOptions options, Action<string>? progress = null, CancellationToken cancellationToken = default)
    {
        var port = new ScPort(options);
        if (progress is not null)
        {
            port.Log += progress;
        }

        try
        {
            port.StartDirectAccept();
        }
        catch
        {
            await port.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        var connected = await port.ConnectRoundAsync(progress, cancellationToken).ConfigureAwait(false);
        if (!connected)
        {
            var attempts = port.FailedConnections.TakeLast(options.FailoverHub is null ? 1 : 2).ToList();
            await port.DisposeAsync().ConfigureAwait(false);
            throw new ScNoHubException(attempts);
        }

        port._loop = Task.Run(port.MaintainLoopAsync, CancellationToken.None);
        return port;
    }

    public string Name => $"B/SC VMAC {Vmac}" + (ConnectedHub is { } hub ? $" via {hub}" : " (no hub)");

    public Vmac Vmac => _options.Vmac;

    public Guid DeviceUuid => _options.DeviceUuid;

    public byte[] LocalMac => Vmac.ToMac();

    public int MaxNpduLength => Math.Min(_options.MaxNpduLength, HubAccept?.MaxNpduLength ?? _options.MaxNpduLength);

    public ScHubConnectionStatus HubStatus { get; private set; }

    public Uri? ConnectedHub { get; private set; }

    /// <summary>The hub's Connect-Accept (its VMAC, UUID and lengths).</summary>
    public ScConnectPayload? HubAccept { get; private set; }

    public IReadOnlyList<ScFailedConnection> FailedConnections
    {
        get
        {
            lock (_failures)
            {
                return [.. _failures];
            }
        }
    }

    public event Action<DatalinkFrame>? FrameReceived;

    public event Action<ScHubConnectionStatus>? StatusChanged;

    public event Action<ScFailedConnection>? ConnectFailed;

    public event Action<string>? Log;

    public event Action<ScTraffic>? Traffic;

    /// <summary>Other BVLC-SC messages addressed to us (results, advertisements, …).</summary>
    public event Action<ScMessage>? MessageReceived;

    public async ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        var dest = destinationMac is null ? Vmac.Broadcast : Vmac.FromMac(destinationMac);

        // A direct connection carries unicasts even while the hub is away.
        if (!dest.IsBroadcast && await TrySendDirectAsync(dest, npdu, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        var conn = _current;
        if (conn is null || !conn.IsOpen)
        {
            Log?.Invoke("No hub connection: NPDU dropped.");
            return;
        }

        try
        {
            await conn.SendAsync(ScMessage.Npdu(conn.NextMessageId(), npdu, dest), cancellationToken).ConfigureAwait(false);
            if (!dest.IsBroadcast)
            {
                MaybeStartDirect(dest);
            }
        }
        catch (Exception ex) when (ex is System.Net.WebSockets.WebSocketException or IOException or ObjectDisposedException)
        {
            Log?.Invoke($"Send failed ({ex.Message}): NPDU dropped.");
        }
    }

    /// <summary>Send any BVLC-SC message on the hub connection (Advertisement-Solicitation, faults, …).</summary>
    public async Task SendMessageAsync(ScMessage message, CancellationToken cancellationToken = default)
    {
        var conn = _current ?? throw new InvalidOperationException("No hub connection.");
        await conn.SendAsync(message, cancellationToken).ConfigureAwait(false);
    }

    public ushort NextMessageId() => _current?.NextMessageId() ?? 0;

    private async Task<bool> ConnectRoundAsync(Action<string>? progress, CancellationToken ct)
    {
        if (await TryConnectAsync(_options.PrimaryHub, true, progress, ct).ConfigureAwait(false))
        {
            return true;
        }

        return _options.FailoverHub is { } failover && await TryConnectAsync(failover, false, progress, ct).ConfigureAwait(false);
    }

    private async Task<bool> TryConnectAsync(Uri hub, bool primary, Action<string>? progress, CancellationToken ct)
    {
        ScConnection? conn = null;
        try
        {
            progress?.Invoke($"Connecting to {(primary ? "primary" : "failover")} hub {hub}");
            var (ws, _, remote) = await ScWebSocket.ConnectAsync(hub, ScWebSocket.HubProtocol, _options.Tls, _options.ConnectWaitTimeout, progress, _options.Connector, ct).ConfigureAwait(false);
            conn = new ScConnection(ws, remote, $"hub {hub}", _options.MaxBvlcLength);
            conn.Traffic += t => Traffic?.Invoke(t);
            var id = conn.NextMessageId();
            await conn.SendAsync(ScMessage.ConnectRequest(id, new ScConnectPayload(Vmac, DeviceUuid, _options.MaxBvlcLength, _options.MaxNpduLength)), ct).ConfigureAwait(false);
            ScMessage reply;
            using (var wait = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                wait.CancelAfter(_options.ConnectWaitTimeout);
                try
                {
                    reply = await conn.ReceiveOneAsync(wait.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    throw new ScConnectException(ScConnectStep.ConnectRequest, $"The hub sent no Connect-Accept within {_options.ConnectWaitTimeout.TotalSeconds:0.#} s.", ErrorCode.TcpConnectTimeout);
                }
                catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or InvalidDataException)
                {
                    throw new ScConnectException(ScConnectStep.ConnectRequest, $"The hub closed the connection after our Connect-Request: {ex.Message}", ErrorCode.WebsocketClosedByPeer, null, ex);
                }
            }

            if (reply.Function == ScFunction.Result && reply.Result is { Nak: true } nak)
            {
                var text = nak.ErrorCode == ErrorCode.NodeDuplicateVmac
                    ? $"The hub refused us: another node already uses VMAC {Vmac} (hub says \"{nak.Details}\"). Two devices have the same VMAC, or a stale connection of ours is still open."
                    : $"The hub refused the Connect-Request: {nak}";
                throw new ScConnectException(ScConnectStep.ConnectRequest, text, nak.ErrorCode);
            }

            if (reply.Function != ScFunction.ConnectAccept || reply.Connect is null)
            {
                throw new ScConnectException(ScConnectStep.ConnectRequest, $"Expected Connect-Accept, got {reply}.", ErrorCode.UnexpectedData);
            }

            if (reply.MessageId != id)
            {
                Log?.Invoke($"Connect-Accept has message ID {reply.MessageId}, our request had {id} (accepted anyway).");
            }

            conn.MessageReceived += (c, m) => OnMessage(c, m, null);
            conn.Malformed += OnMalformed;
            conn.Closed += OnClosed;
            var old = _current;
            lock (_gate)
            {
                _current = conn;
                HubAccept = reply.Connect;
                ConnectedHub = hub;
            }

            conn.Start();
            _heartbeatSent = 0;
            SetStatus(primary ? ScHubConnectionStatus.ConnectedToPrimary : ScHubConnectionStatus.ConnectedToFailover);
            Log?.Invoke($"Connected to {(primary ? "primary" : "failover")} hub {hub}: hub VMAC {reply.Connect.Vmac}, UUID {reply.Connect.DeviceUuid}, max NPDU {reply.Connect.MaxNpduLength}.");
            if (old is not null)
            {
                await DisconnectAsync(old).ConfigureAwait(false);
            }

            return true;
        }
        catch (ScConnectException ex)
        {
            Fail(hub, ex.Step, ex.Code, ex.Message, ex.Certificate);
        }
        catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or System.Net.Sockets.SocketException)
        {
            Fail(hub, ScConnectStep.ConnectRequest, ErrorCode.WebsocketError, ex.Message, null);
        }

        if (conn is not null)
        {
            await conn.DisposeAsync().ConfigureAwait(false);
        }

        return false;
    }

    private void Fail(Uri hub, ScConnectStep step, ErrorCode code, string message, ScCertProblem? cert)
    {
        var f = new ScFailedConnection(DateTime.Now, hub, step, code, message, cert);
        lock (_failures)
        {
            _failures.Add(f);
            if (_failures.Count > 64)
            {
                _failures.RemoveAt(0);
            }
        }

        Log?.Invoke($"{hub}: [{step}] {message}");
        ConnectFailed?.Invoke(f);
    }

    private void SetStatus(ScHubConnectionStatus status)
    {
        if (HubStatus != status)
        {
            HubStatus = status;
            StatusChanged?.Invoke(status);
        }
    }

    private void OnClosed(ScConnection conn, string reason)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(conn, _current))
            {
                return;
            }

            _current = null;
            ConnectedHub = null;
        }

        Log?.Invoke($"Hub connection lost: {reason}.");
        SetStatus(ScHubConnectionStatus.NoHubConnection);
    }

    private async Task MaintainLoopAsync()
    {
        var backoff = _options.MinimumReconnectTime;
        var nextPrimaryTry = Stopwatch.GetTimestamp() + (long)(_options.MinimumReconnectTime.TotalSeconds * Stopwatch.Frequency);
        var tick = TimeSpan.FromMilliseconds(Math.Clamp(_options.MinimumReconnectTime.TotalMilliseconds / 4, 20, 250));
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(tick, _stop.Token).ConfigureAwait(false);
                var conn = _current;
                if (conn is null)
                {
                    if (await ConnectRoundAsync(null, _stop.Token).ConfigureAwait(false))
                    {
                        backoff = _options.MinimumReconnectTime;
                        nextPrimaryTry = Stopwatch.GetTimestamp() + (long)(_options.MinimumReconnectTime.TotalSeconds * Stopwatch.Frequency);
                        continue;
                    }

                    Log?.Invoke($"No hub reachable; retrying in {backoff.TotalSeconds:0.#} s.");
                    await Task.Delay(backoff, _stop.Token).ConfigureAwait(false);
                    backoff = TimeSpan.FromTicks(Math.Min(backoff.Ticks * 2, _options.MaximumReconnectTime.Ticks));
                    continue;
                }

                if (HubStatus == ScHubConnectionStatus.ConnectedToFailover && Stopwatch.GetTimestamp() >= nextPrimaryTry)
                {
                    // [135 Annex AB.5.2]: while on the failover hub, keep trying to get back to the primary.
                    await TryConnectAsync(_options.PrimaryHub, true, null, _stop.Token).ConfigureAwait(false);
                    nextPrimaryTry = Stopwatch.GetTimestamp() + (long)(_options.MinimumReconnectTime.TotalSeconds * Stopwatch.Frequency);
                    continue;
                }

                await MaintainDirectAsync().ConfigureAwait(false);
                var silent = Stopwatch.GetElapsedTime(conn.LastReceived);
                if (silent >= _options.HeartbeatTimeout)
                {
                    if (_heartbeatSent == 0)
                    {
                        _heartbeatSent = Stopwatch.GetTimestamp();
                        await conn.SendAsync(new ScMessage(ScFunction.HeartbeatRequest, conn.NextMessageId()), _stop.Token).ConfigureAwait(false);
                    }
                    else if (Stopwatch.GetElapsedTime(_heartbeatSent) >= _options.ConnectWaitTimeout)
                    {
                        Log?.Invoke($"No Heartbeat-ACK within {_options.ConnectWaitTimeout.TotalSeconds:0.#} s: dropping the hub connection.");
                        _heartbeatSent = 0;
                        await conn.CloseAsync("heartbeat timeout").ConfigureAwait(false);
                    }
                }
                else
                {
                    _heartbeatSent = 0;
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or ObjectDisposedException)
            {
                Log?.Invoke($"Hub connection error: {ex.Message}");
            }
        }
    }

    /// <param name="peer">On a direct connection: the peer's VMAC (messages there carry no originating VMAC).</param>
    private void OnMessage(ScConnection conn, ScMessage m, Vmac? peer)
    {
        if (m.Originating == Vmac)
        {
            Log?.Invoke($"Received a message from our own VMAC {Vmac}: another node on this hub has the same VMAC.");
            return;
        }

        if (m.DestinationOptions.FirstOrDefault(o => o.MustUnderstand && o.Type != ScHeaderOption.SecurePath) is { } unknown && m.Function != ScFunction.Result)
        {
            Reply(conn, m, ScMessage.Nak(m.Function, m.MessageId, ErrorCode.HeaderNotUnderstood, $"header option {unknown} not understood"));
            return;
        }

        switch (m.Function)
        {
            case ScFunction.EncapsulatedNpdu:
                if (m.Destination is null || m.Destination.Value.IsBroadcast || m.Destination == Vmac)
                {
                    var source = m.Originating ?? peer ?? HubAccept?.Vmac ?? default;
                    FrameReceived?.Invoke(new DatalinkFrame(source.ToMac(), m.Payload, m.PayloadOffset, m.Destination?.IsBroadcast == true, Stopwatch.GetTimestamp()));
                }

                return;
            case ScFunction.HeartbeatRequest:
                Reply(conn, m, new ScMessage(ScFunction.HeartbeatAck, m.MessageId));
                return;
            case ScFunction.HeartbeatAck:
                _heartbeatSent = 0;
                return;
            case ScFunction.DisconnectRequest:
                Log?.Invoke(peer is null ? "The hub asked us to disconnect." : $"Direct peer {peer} asked us to disconnect.");
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await conn.SendAsync(new ScMessage(ScFunction.DisconnectAck, m.MessageId)).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or ObjectDisposedException)
                    {
                    }

                    await conn.CloseAsync(peer is null ? "hub sent Disconnect-Request" : "peer sent Disconnect-Request").ConfigureAwait(false);
                });
                return;
            case ScFunction.AdvertisementSolicitation:
                Reply(conn, m, new ScMessage(ScFunction.Advertisement, m.MessageId)
                {
                    Advertisement = new ScAdvertisement(HubStatus, AcceptsDirectConnections, _options.MaxBvlcLength, _options.MaxNpduLength),
                });
                return;
            case ScFunction.AddressResolution:
                AnswerAddressResolution(conn, m);
                return;
            case ScFunction.AddressResolutionAck:
                OnAddressResolutionAnswer(m);
                break;
            case ScFunction.Result when m.Result is { Nak: true, ForFunction: ScFunction.AddressResolution }:
                OnAddressResolutionAnswer(m);
                break;
            case ScFunction.ConnectRequest or ScFunction.ConnectAccept:
                Reply(conn, m, ScMessage.Nak(m.Function, m.MessageId, ErrorCode.UnexpectedData, "already connected"));
                return;
            case ScFunction.Result when m.Result is { Nak: true } nak:
                Log?.Invoke($"NAK from {m.Originating?.ToString() ?? "the hub"}: {nak}");
                break;
        }

        MessageReceived?.Invoke(m);
    }

    private void OnMalformed(ScConnection conn, byte[] raw, ScDecodeError error)
    {
        Log?.Invoke($"Undecodable message from the hub: {error.Reason}");
        if (error.Function is { } f && f != ScFunction.Result && error.MessageId is { } id)
        {
            _ = SendQuietlyAsync(conn, ScMessage.Nak(f, id, error.Code, error.Reason));
        }
    }

    private static void Reply(ScConnection conn, ScMessage to, ScMessage reply) =>
        _ = SendQuietlyAsync(conn, to.Originating is { } o ? reply with { Destination = o } : reply);

    private static async Task SendQuietlyAsync(ScConnection conn, ScMessage m)
    {
        try
        {
            await conn.SendAsync(m).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or ObjectDisposedException or OperationCanceledException)
        {
        }
    }

    /// <summary>Disconnect-Request, wait for the ACK (or the timeout), close.</summary>
    private async Task DisconnectAsync(ScConnection conn)
    {
        var acked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnAck(ScConnection c, ScMessage m)
        {
            if (m.Function == ScFunction.DisconnectAck)
            {
                acked.TrySetResult();
            }
        }

        conn.MessageReceived += OnAck;
        try
        {
            await conn.SendAsync(new ScMessage(ScFunction.DisconnectRequest, conn.NextMessageId())).ConfigureAwait(false);
            await acked.Task.WaitAsync(_options.DisconnectWaitTimeout).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or System.Net.WebSockets.WebSocketException or ObjectDisposedException)
        {
        }
        finally
        {
            conn.MessageReceived -= OnAck;
        }

        await conn.DisposeAsync().ConfigureAwait(false);
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null)
        {
            await _loop.ConfigureAwait(false);
        }

        await StopDirectAsync().ConfigureAwait(false);
        ScConnection? conn;
        lock (_gate)
        {
            conn = _current;
            _current = null;
        }

        if (conn is not null)
        {
            conn.Closed -= OnClosed;
            await DisconnectAsync(conn).ConfigureAwait(false);
        }

        SetStatus(ScHubConnectionStatus.NoHubConnection);
        _stop.Dispose();
    }
}
