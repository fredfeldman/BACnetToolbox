using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Transport.Sc;

/// <summary>A direct connection between two nodes [135 Annex AB.5.4]: the peer, how it was reached, and who started it.</summary>
public sealed record ScDirectConnection(Vmac Vmac, Guid DeviceUuid, IPEndPoint Remote, Uri? Uri, bool Initiated, DateTime Since, string Certificate)
{
    public override string ToString() => $"{Vmac} UUID {DeviceUuid} {(Initiated ? $"to {Uri}" : $"from {Remote} ({Certificate})")} since {Since:HH:mm:ss}";
}

/// <summary>
/// Direct connections [135 Annex AB.5.4, AB.6]. Initiating: before a unicast to a VMAC we have no direct
/// connection to, ask it for its URIs (Address-Resolution through the hub), connect with the
/// <c>dc.bsc.bacnet.org</c> sub-protocol, and from then on send unicasts to it directly; the first messages
/// still go through the hub while that happens. Accepting: answer Address-Resolution with our URIs and take
/// Connect-Requests on our own TLS listener. Broadcasts always go through the hub.
/// </summary>
public sealed partial class ScPort
{
    private sealed class DirectLink(ScConnection connection, ScDirectConnection info)
    {
        public ScConnection Connection { get; } = connection;

        public ScDirectConnection Info { get; } = info;

        public long LastUsed { get; set; } = Stopwatch.GetTimestamp();

        public long HeartbeatSent { get; set; }
    }

    private readonly ConcurrentDictionary<ulong, DirectLink> _direct = new();
    private readonly ConcurrentDictionary<ulong, TaskCompletionSource<IReadOnlyList<string>?>> _resolving = new();
    private readonly ConcurrentDictionary<ulong, Task> _establishing = new();
    private readonly ConcurrentDictionary<ulong, long> _directFailedAt = new();
    private TcpListener? _directListener;
    private Task? _directAccept;
    private List<Uri> _acceptUris = [];

    /// <summary>True when we accept direct connections (Address-Resolution is answered with our URIs).</summary>
    public bool AcceptsDirectConnections => _acceptUris.Count > 0;

    /// <summary>The URIs we give out in Address-Resolution-ACK.</summary>
    public IReadOnlyList<Uri> DirectConnectUris => _acceptUris;

    /// <summary>Our TCP listener for direct connections, once started.</summary>
    public IPEndPoint? DirectListenEndPoint => _directListener?.LocalEndpoint as IPEndPoint;

    public IReadOnlyList<ScDirectConnection> DirectConnections => [.. _direct.Values.Select(l => l.Info)];

    public event Action<ScDirectConnection>? DirectConnected;

    public event Action<ScDirectConnection, string>? DirectDisconnected;

    private void StartDirectAccept()
    {
        var uris = new List<Uri>(_options.DirectConnectAcceptUris);
        if (_options.DirectConnectListen is { } listen)
        {
            var listener = new TcpListener(listen);
            listener.Start();
            _directListener = listener;
            var bound = (IPEndPoint)listener.LocalEndpoint;
            if (uris.Count == 0)
            {
                var host = bound.Address.Equals(IPAddress.Any) || bound.Address.Equals(IPAddress.IPv6Any) ? Dns.GetHostName()
                    : bound.Address.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{bound.Address}]" : bound.Address.ToString();
                uris.Add(new Uri($"wss://{host}:{bound.Port}/"));
            }

            _directAccept = Task.Run(() => DirectAcceptLoopAsync(listener), CancellationToken.None);
        }

        _acceptUris = uris;
        if (uris.Count > 0)
        {
            Log?.Invoke($"Accepting direct connections at {string.Join(' ', uris)}.");
        }
    }

    private async Task DirectAcceptLoopAsync(TcpListener listener)
    {
        while (!_stop.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(_stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                return;
            }

            client.NoDelay = true;
            var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
            _ = Task.Run(() => HandleDirectAsync(client.GetStream(), remote, client), CancellationToken.None);
        }
    }

    /// <summary>
    /// Take a direct connection that arrived some other way than our TCP listener (tests, tunnels).
    /// Throws <see cref="IOException"/> when we do not accept direct connections.
    /// </summary>
    public void AcceptDirectStream(Stream stream, IPEndPoint remote)
    {
        if (!AcceptsDirectConnections || _disposed != 0)
        {
            throw new IOException("this node does not accept direct connections");
        }

        _ = Task.Run(() => HandleDirectAsync(stream, remote, null), CancellationToken.None);
    }

    private async Task HandleDirectAsync(Stream transport, IPEndPoint remote, TcpClient? client)
    {
        var accepted = await ScAcceptor.AcceptAsync(transport, remote, client, _options.Tls, ScWebSocket.DirectProtocol, _options.MaxBvlcLength, _options.ConnectWaitTimeout,
            t => Traffic?.Invoke(t), (step, reason, _, _) => Log?.Invoke($"Refused direct connection from {remote} at {step}: {reason}"), _stop.Token).ConfigureAwait(false);
        if (accepted is null)
        {
            return;
        }

        var conn = accepted.Connection;
        var c = accepted.Request.Connect!;
        try
        {
            if (c.Vmac == Vmac)
            {
                await conn.SendAsync(ScMessage.Nak(ScFunction.ConnectRequest, accepted.Request.MessageId, ErrorCode.NodeDuplicateVmac, $"{Vmac} is this node's own VMAC")).ConfigureAwait(false);
                Log?.Invoke($"Refused direct connection from {remote}: it uses our own VMAC {Vmac}.");
                await conn.DisposeAsync().ConfigureAwait(false);
                return;
            }

            await conn.SendAsync(ScMessage.ConnectAccept(accepted.Request.MessageId, new ScConnectPayload(Vmac, DeviceUuid, _options.MaxBvlcLength, _options.MaxNpduLength))).ConfigureAwait(false);
            Register(conn, new ScDirectConnection(c.Vmac, c.DeviceUuid, remote, null, false, DateTime.Now, accepted.CertificateName));
        }
        catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or ObjectDisposedException)
        {
            Log?.Invoke($"Direct connection from {remote} failed: {ex.Message}");
            await conn.DisposeAsync().ConfigureAwait(false);
        }
    }

    private void Register(ScConnection conn, ScDirectConnection info)
    {
        var link = new DirectLink(conn, info);
        conn.Label = $"direct {info.Vmac}";
        conn.MessageReceived += (c, m) => OnDirectMessage(link, m);
        conn.Malformed += OnMalformed;
        conn.Closed += (c, reason) =>
        {
            if (_direct.TryRemove(new KeyValuePair<ulong, DirectLink>(info.Vmac.Value, link)))
            {
                Log?.Invoke($"Direct connection with {info.Vmac} closed: {reason}.");
                DirectDisconnected?.Invoke(info, reason);
            }
        };

        // A newer connection to the same peer replaces the old one (both sides may have started one at once).
        if (_direct.TryGetValue(info.Vmac.Value, out var old))
        {
            _direct[info.Vmac.Value] = link;
            _ = CloseLinkAsync(old, "replaced by a newer direct connection");
        }
        else
        {
            _direct[info.Vmac.Value] = link;
        }

        conn.Start();
        Log?.Invoke($"Direct connection {(info.Initiated ? "to" : "from")} {info.Vmac} ({(info.Initiated ? info.Uri?.ToString() : info.Remote.ToString())}) is up.");
        DirectConnected?.Invoke(info);
    }

    private void OnDirectMessage(DirectLink link, ScMessage m)
    {
        if (m.Function == ScFunction.HeartbeatAck)
        {
            link.HeartbeatSent = 0;
            return;
        }

        if (m.Function == ScFunction.EncapsulatedNpdu)
        {
            link.LastUsed = Stopwatch.GetTimestamp();
        }

        OnMessage(link.Connection, m, link.Info.Vmac);
    }

    /// <summary>Send a unicast over a direct connection when there is one. No VMACs: the peer is known.</summary>
    private async ValueTask<bool> TrySendDirectAsync(Vmac dest, ReadOnlyMemory<byte> npdu, CancellationToken ct)
    {
        if (!_direct.TryGetValue(dest.Value, out var link) || !link.Connection.IsOpen)
        {
            return false;
        }

        try
        {
            await link.Connection.SendAsync(ScMessage.Npdu(link.Connection.NextMessageId(), npdu), ct).ConfigureAwait(false);
            link.LastUsed = Stopwatch.GetTimestamp();
            return true;
        }
        catch (Exception ex) when (ex is System.Net.WebSockets.WebSocketException or IOException or ObjectDisposedException)
        {
            Log?.Invoke($"Direct send to {dest} failed ({ex.Message}); using the hub.");
            _ = CloseLinkAsync(link, "send failed");
            return false;
        }
    }

    /// <summary>Start a direct connection to <paramref name="dest"/> in the background, if we initiate them and have not just failed.</summary>
    private void MaybeStartDirect(Vmac dest)
    {
        if (!_options.DirectConnectInitiate || dest.IsBroadcast || _disposed != 0 || _direct.ContainsKey(dest.Value) || _establishing.ContainsKey(dest.Value))
        {
            return;
        }

        if (_directFailedAt.TryGetValue(dest.Value, out var at) && Stopwatch.GetElapsedTime(at) < _options.DirectConnectRetryTime)
        {
            return;
        }

        var task = new Task<Task>(async () =>
        {
            var ok = false;
            try
            {
                ok = await ConnectDirectAsync(dest, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                if (!ok)
                {
                    _directFailedAt[dest.Value] = Stopwatch.GetTimestamp();
                }

                _establishing.TryRemove(dest.Value, out _);
            }
        });
        if (_establishing.TryAdd(dest.Value, task.Unwrap()))
        {
            task.Start(TaskScheduler.Default);
        }
    }

    /// <summary>
    /// Address-Resolution through the hub, then a direct connection to the first URI that accepts us.
    /// Returns false (and logs why) when the peer does not accept direct connections or none of its URIs work.
    /// </summary>
    public async Task<bool> ConnectDirectAsync(Vmac dest, CancellationToken ct = default)
    {
        if (_direct.TryGetValue(dest.Value, out var existing) && existing.Connection.IsOpen)
        {
            return true;
        }

        var hub = _current ?? throw new InvalidOperationException("No hub connection to resolve the peer's URIs through.");
        var tcs = new TaskCompletionSource<IReadOnlyList<string>?>(TaskCreationOptions.RunContinuationsAsynchronously);
        _resolving[dest.Value] = tcs;
        IReadOnlyList<string>? uris;
        try
        {
            await hub.SendAsync(new ScMessage(ScFunction.AddressResolution, hub.NextMessageId()) { Destination = dest }, ct).ConfigureAwait(false);
            uris = await tcs.Task.WaitAsync(_options.ConnectWaitTimeout, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            Log?.Invoke($"No Address-Resolution answer from {dest} within {_options.ConnectWaitTimeout.TotalSeconds:0.#} s: not on the hub, or it ignores the request.");
            return false;
        }
        finally
        {
            _resolving.TryRemove(new KeyValuePair<ulong, TaskCompletionSource<IReadOnlyList<string>?>>(dest.Value, tcs));
        }

        if (uris is null || uris.Count == 0)
        {
            Log?.Invoke($"{dest} does not accept direct connections; unicasts to it keep going through the hub.");
            return false;
        }

        foreach (var text in uris)
        {
            if (!Uri.TryCreate(text, UriKind.Absolute, out var uri))
            {
                Log?.Invoke($"{dest} gave an invalid URI \"{text}\".");
                continue;
            }

            ScConnection? conn = null;
            try
            {
                var (ws, peer, remote) = await ScWebSocket.ConnectAsync(uri, ScWebSocket.DirectProtocol, _options.Tls, _options.ConnectWaitTimeout, null, _options.DirectConnector, ct).ConfigureAwait(false);
                conn = new ScConnection(ws, remote, $"direct {dest}", _options.MaxBvlcLength);
                conn.Traffic += t => Traffic?.Invoke(t);
                var id = conn.NextMessageId();
                await conn.SendAsync(ScMessage.ConnectRequest(id, new ScConnectPayload(Vmac, DeviceUuid, _options.MaxBvlcLength, _options.MaxNpduLength)), ct).ConfigureAwait(false);
                ScMessage reply;
                using (var wait = CancellationTokenSource.CreateLinkedTokenSource(ct))
                {
                    wait.CancelAfter(_options.ConnectWaitTimeout);
                    reply = await conn.ReceiveOneAsync(wait.Token).ConfigureAwait(false);
                }

                if (reply.Result is { Nak: true } nak)
                {
                    Log?.Invoke($"{uri} refused our direct Connect-Request: {nak}");
                }
                else if (reply.Function != ScFunction.ConnectAccept || reply.Connect is null)
                {
                    Log?.Invoke($"{uri} answered {reply} instead of Connect-Accept.");
                }
                else if (reply.Connect.Vmac != dest)
                {
                    Log?.Invoke($"{uri} is VMAC {reply.Connect.Vmac}, not {dest}: its URI list is wrong, or another node listens there.");
                }
                else
                {
                    Register(conn, new ScDirectConnection(dest, reply.Connect.DeviceUuid, remote, uri, true, DateTime.Now,
                        peer?.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false) ?? "?"));
                    return true;
                }
            }
            catch (ScConnectException ex)
            {
                Log?.Invoke($"Direct connection to {dest} at {uri} failed: [{ex.Step}] {ex.Message}");
                ConnectFailed?.Invoke(new ScFailedConnection(DateTime.Now, uri, ex.Step, ex.Code, ex.Message, ex.Certificate));
            }
            catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or InvalidDataException or OperationCanceledException && !ct.IsCancellationRequested)
            {
                Log?.Invoke($"Direct connection to {dest} at {uri} failed: {ex.Message}");
            }

            if (conn is not null)
            {
                await conn.DisposeAsync().ConfigureAwait(false);
            }
        }

        return false;
    }

    /// <summary>Address-Resolution to us (through the hub): our URIs, or a NAK when we do not accept direct connections.</summary>
    private void AnswerAddressResolution(ScConnection conn, ScMessage m)
    {
        var reply = AcceptsDirectConnections
            ? new ScMessage(ScFunction.AddressResolutionAck, m.MessageId) { Uris = [.. _acceptUris.Select(u => u.ToString())] }
            : ScMessage.Nak(ScFunction.AddressResolution, m.MessageId, ErrorCode.OptionalFunctionalityNotSupported, "direct connections are not accepted");
        Reply(conn, m, reply);
    }

    private void OnAddressResolutionAnswer(ScMessage m)
    {
        if (m.Originating is not { } from || !_resolving.TryGetValue(from.Value, out var tcs))
        {
            return;
        }

        tcs.TrySetResult(m.Function == ScFunction.AddressResolutionAck ? m.Uris ?? [] : null);
    }

    /// <summary>Close initiated direct connections nobody used for a while; heartbeat the ones we started.</summary>
    private async Task MaintainDirectAsync()
    {
        foreach (var link in _direct.Values)
        {
            if (!link.Info.Initiated)
            {
                continue;
            }

            if (Stopwatch.GetElapsedTime(link.LastUsed) >= _options.DirectConnectIdleTimeout)
            {
                await CloseLinkAsync(link, "idle").ConfigureAwait(false);
                continue;
            }

            if (Stopwatch.GetElapsedTime(link.Connection.LastReceived) >= _options.HeartbeatTimeout)
            {
                if (link.HeartbeatSent == 0)
                {
                    link.HeartbeatSent = Stopwatch.GetTimestamp();
                    await link.Connection.SendAsync(new ScMessage(ScFunction.HeartbeatRequest, link.Connection.NextMessageId())).ConfigureAwait(false);
                }
                else if (Stopwatch.GetElapsedTime(link.HeartbeatSent) >= _options.ConnectWaitTimeout)
                {
                    await link.Connection.CloseAsync("no Heartbeat-ACK").ConfigureAwait(false);
                }
            }
            else
            {
                link.HeartbeatSent = 0;
            }
        }
    }

    private async Task CloseLinkAsync(DirectLink link, string reason)
    {
        _direct.TryRemove(new KeyValuePair<ulong, DirectLink>(link.Info.Vmac.Value, link));
        Log?.Invoke($"Closing direct connection with {link.Info.Vmac}: {reason}.");
        DirectDisconnected?.Invoke(link.Info, reason);
        await DisconnectAsync(link.Connection).ConfigureAwait(false);
    }

    private async Task StopDirectAsync()
    {
        _directListener?.Stop();
        if (_directAccept is not null)
        {
            await _directAccept.ConfigureAwait(false);
        }

        foreach (var t in _establishing.Values)
        {
            try
            {
                await t.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        foreach (var link in _direct.Values.ToList())
        {
            await CloseLinkAsync(link, "port closing").ConfigureAwait(false);
        }
    }
}
