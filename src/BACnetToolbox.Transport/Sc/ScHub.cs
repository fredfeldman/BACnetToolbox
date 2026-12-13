using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Transport.Sc;

public sealed record ScHubOptions
{
    /// <summary>Where to listen. Port 0 picks a free port on the first start (kept for later restarts).</summary>
    public IPEndPoint Listen { get; init; } = new(IPAddress.Loopback, 0);

    public required ScTlsOptions Tls { get; init; }

    public Vmac Vmac { get; init; } = Vmac.Random();

    public Guid DeviceUuid { get; init; } = Guid.NewGuid();

    public ushort MaxBvlcLength { get; init; } = ScMessage.DefaultMaxBvlcLength;

    public ushort MaxNpduLength { get; init; } = ScMessage.DefaultMaxNpduLength;

    public TimeSpan ConnectWaitTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Host name for <see cref="ScHub.Uri"/> (the certificate's DNS name); default the listen address, or the PC's name when listening on all addresses.</summary>
    public string? HostName { get; init; }
}

/// <summary>A node connected to the hub.</summary>
public sealed record ScHubNode(Vmac Vmac, Guid DeviceUuid, IPEndPoint Remote, string Certificate, DateTime Since, ushort MaxBvlcLength, ushort MaxNpduLength)
{
    internal ScConnection Connection { get; init; } = null!;

    public override string ToString() => $"{Vmac} UUID {DeviceUuid} from {Remote} ({Certificate}) since {Since:HH:mm:ss}";
}

/// <summary>A connection the hub refused, and why (certificate, upgrade or Connect-Request).</summary>
public sealed record ScHubRefusal(DateTime Time, IPEndPoint Remote, ScConnectStep Step, string Reason, ScCertProblem? Certificate, ErrorCode? Code);

/// <summary>
/// A small BACnet/SC hub function [135 Annex AB.5.3] for the bench and loopback tests: TLS 1.3 with mandatory client
/// certificates checked against the site CA, the hub sub-protocol, Connect-Request with duplicate-VMAC and
/// duplicate-UUID handling, heartbeats, and forwarding of unicast and broadcast messages between nodes.
/// </summary>
public sealed class ScHub : IAsyncDisposable
{
    private readonly ScHubOptions _options;
    private readonly Dictionary<ulong, ScHubNode> _nodes = [];
    private readonly Dictionary<Guid, (DateTime Time, int Count)> _uuidRecon = [];
    private readonly List<ScHubRefusal> _refusals = [];
    private TcpListener? _listener;
    private CancellationTokenSource? _stop;
    private Task? _accept;
    private int _port;

    public ScHub(ScHubOptions options)
    {
        _options = options;
        _port = options.Listen.Port;
    }

    public Vmac Vmac => _options.Vmac;

    public Guid DeviceUuid => _options.DeviceUuid;

    public IPEndPoint LocalEndPoint => new(_options.Listen.Address, _port);

    public Uri Uri
    {
        get
        {
            var host = _options.HostName ?? (_options.Listen.Address.Equals(IPAddress.Any) || _options.Listen.Address.Equals(IPAddress.IPv6Any) ? Dns.GetHostName() : _options.Listen.Address.ToString());
            return new Uri($"wss://{(host.Contains(':', StringComparison.Ordinal) ? $"[{host}]" : host)}:{_port}/");
        }
    }

    public bool IsRunning => _listener is not null;

    public IReadOnlyList<ScHubNode> Nodes
    {
        get
        {
            lock (_nodes)
            {
                return [.. _nodes.Values];
            }
        }
    }

    public IReadOnlyList<ScHubRefusal> Refusals
    {
        get
        {
            lock (_refusals)
            {
                return [.. _refusals];
            }
        }
    }

    /// <summary>Count of messages the hub dropped because the destination VMAC is not connected.</summary>
    public int UnknownDestinations { get; private set; }

    public event Action<ScHubNode>? NodeConnected;

    public event Action<ScHubNode, string>? NodeDisconnected;

    public event Action<ScHubRefusal>? Refused;

    /// <summary>Two connections presented the same device UUID: the UUID, the old and the new remote endpoint.</summary>
    public event Action<Guid, IPEndPoint, IPEndPoint>? DuplicateUuid;

    public event Action<string>? Log;

    public event Action<ScTraffic>? Traffic;

    public Task StartAsync()
    {
        if (_listener is not null)
        {
            return Task.CompletedTask;
        }

        var listener = new TcpListener(new IPEndPoint(_options.Listen.Address, _port));
        listener.Server.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        listener.Start();
        _port = ((IPEndPoint)listener.LocalEndpoint).Port;
        _listener = listener;
        _stop = new CancellationTokenSource();
        _accept = Task.Run(() => AcceptLoopAsync(listener, _stop.Token), CancellationToken.None);
        Log?.Invoke($"Hub listening on {Uri} (VMAC {Vmac}).");
        return Task.CompletedTask;
    }

    /// <summary>Stop listening and drop every node. <paramref name="graceful"/> sends Disconnect-Request first; otherwise the TCP connections just die (a crashed hub).</summary>
    public async Task StopAsync(bool graceful = true)
    {
        if (_listener is null)
        {
            return;
        }

        await _stop!.CancelAsync().ConfigureAwait(false);
        _listener.Stop();
        _listener = null;
        try
        {
            await _accept!.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        List<ScHubNode> nodes;
        lock (_nodes)
        {
            nodes = [.. _nodes.Values];
            _nodes.Clear();
        }

        foreach (var n in nodes)
        {
            if (graceful)
            {
                try
                {
                    await n.Connection.SendAsync(new ScMessage(ScFunction.DisconnectRequest, n.Connection.NextMessageId())).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or ObjectDisposedException)
                {
                }

                await n.Connection.CloseAsync("hub stopping").ConfigureAwait(false);
            }
            else
            {
                n.Connection.Abort();
            }
        }

        _stop.Dispose();
        _stop = null;
        Log?.Invoke("Hub stopped.");
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                return;
            }

            client.NoDelay = true;
            var remote = (IPEndPoint)client.Client.RemoteEndPoint!;
            _ = Task.Run(() => HandleAsync(client.GetStream(), remote, client, ct), CancellationToken.None);
        }
    }

    /// <summary>
    /// Take a connection that arrived some other way than our TCP listener (in-memory pipes in tests, a tunnel).
    /// Throws <see cref="IOException"/> while the hub is stopped, as a refused TCP connection would.
    /// </summary>
    public void AcceptStream(Stream stream, IPEndPoint remote)
    {
        var stop = _stop;
        if (_listener is null || stop is null)
        {
            throw new IOException("hub is not running");
        }

        _ = Task.Run(() => HandleAsync(stream, remote, null, stop.Token), CancellationToken.None);
    }

    private void Refuse(IPEndPoint remote, ScConnectStep step, string reason, ScCertProblem? cert = null, ErrorCode? code = null)
    {
        var r = new ScHubRefusal(DateTime.Now, remote, step, reason, cert, code);
        lock (_refusals)
        {
            _refusals.Add(r);
            if (_refusals.Count > 256)
            {
                _refusals.RemoveAt(0);
            }
        }

        Log?.Invoke($"Refused {remote} at {step}: {reason}");
        Refused?.Invoke(r);
    }

    private async Task HandleAsync(Stream transport, IPEndPoint remote, TcpClient? client, CancellationToken ct)
    {
        ScConnection? conn = null;
        try
        {
            var accepted = await ScAcceptor.AcceptAsync(transport, remote, client, _options.Tls, ScWebSocket.HubProtocol, _options.MaxBvlcLength, _options.ConnectWaitTimeout,
                t => Traffic?.Invoke(t), (step, reason, cert, code) => Refuse(remote, step, reason, cert, code), ct).ConfigureAwait(false);
            if (accepted is null)
            {
                return;
            }

            conn = accepted.Connection;
            var request = accepted.Request;
            var certName = accepted.CertificateName;
            var c = request.Connect!;
            ScHubNode? replaced = null;
            ScHubNode node;
            lock (_nodes)
            {
                if (_nodes.TryGetValue(c.Vmac.Value, out var holder) && holder.DeviceUuid != c.DeviceUuid)
                {
                    node = null!;
                }
                else
                {
                    replaced = _nodes.Values.FirstOrDefault(n => n.DeviceUuid == c.DeviceUuid);
                    if (replaced is not null)
                    {
                        _nodes.Remove(replaced.Vmac.Value);
                    }

                    node = new ScHubNode(c.Vmac, c.DeviceUuid, remote, certName, DateTime.Now, c.MaxBvlcLength, c.MaxNpduLength) { Connection = conn };
                    _nodes[c.Vmac.Value] = node;
                }
            }

            if (node is null)
            {
                var other = Nodes.FirstOrDefault(n => n.Vmac == c.Vmac);
                var text = $"VMAC {c.Vmac} is in use by device UUID {other?.DeviceUuid} from {other?.Remote}";
                await conn.SendAsync(ScMessage.Nak(ScFunction.ConnectRequest, request.MessageId, ErrorCode.NodeDuplicateVmac, text), ct).ConfigureAwait(false);
                Refuse(remote, ScConnectStep.ConnectRequest, $"duplicate VMAC: {text}; UUID {c.DeviceUuid} from {remote} refused", null, ErrorCode.NodeDuplicateVmac);
                await conn.DisposeAsync().ConfigureAwait(false);
                return;
            }

            if (replaced is not null)
            {
                // [135 Annex AB.5.3]: a new connection from a known UUID replaces the old one (the device restarted).
                // If the two keep replacing each other, two devices share a UUID.
                int count;
                lock (_uuidRecon)
                {
                    var prev = _uuidRecon.GetValueOrDefault(c.DeviceUuid);
                    count = DateTime.Now - prev.Time < TimeSpan.FromMinutes(5) ? prev.Count + 1 : 1;
                    _uuidRecon[c.DeviceUuid] = (DateTime.Now, count);
                }

                var stillAlive = replaced.Connection.IsOpen;
                Log?.Invoke($"UUID {c.DeviceUuid} connected again from {remote} (VMAC {c.Vmac}) while {(stillAlive ? "still connected" : "registered")} from {replaced.Remote} (VMAC {replaced.Vmac}): old connection closed.");
                if (stillAlive || !replaced.Remote.Address.Equals(remote.Address) || count >= 3)
                {
                    Log?.Invoke($"Duplicate device UUID {c.DeviceUuid}: {replaced.Remote} ({replaced.Certificate}) and {remote} ({certName}). Every device needs its own UUID; the two will keep pushing each other off this hub.");
                    DuplicateUuid?.Invoke(c.DeviceUuid, replaced.Remote, remote);
                }

                _ = replaced.Connection.CloseAsync("replaced by a new connection with the same device UUID");
            }

            conn.Label = $"node {c.Vmac}";
            conn.MessageReceived += (cn, m) => Route(node, m);
            conn.Malformed += (cn, raw, e) =>
            {
                if (e.Function is { } f && f != ScFunction.Result && e.MessageId is { } id)
                {
                    _ = SendQuietlyAsync(cn, ScMessage.Nak(f, id, e.Code, e.Reason));
                }
            };
            conn.Closed += (cn, reason) =>
            {
                bool removed;
                lock (_nodes)
                {
                    removed = _nodes.TryGetValue(node.Vmac.Value, out var cur) && ReferenceEquals(cur, node) && _nodes.Remove(node.Vmac.Value);
                }

                if (removed || reason.StartsWith("replaced", StringComparison.Ordinal))
                {
                    Log?.Invoke($"Node {node.Vmac} ({node.Remote}) disconnected: {reason}.");
                    NodeDisconnected?.Invoke(node, reason);
                }
            };
            await conn.SendAsync(ScMessage.ConnectAccept(request.MessageId, new ScConnectPayload(Vmac, DeviceUuid, _options.MaxBvlcLength, _options.MaxNpduLength)), ct).ConfigureAwait(false);
            conn.Start();
            Log?.Invoke($"Node {c.Vmac} connected from {remote}: UUID {c.DeviceUuid}, certificate \"{certName}\".");
            NodeConnected?.Invoke(node);
        }
        catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or OperationCanceledException or ObjectDisposedException)
        {
            Refuse(remote, ScConnectStep.WebSocketUpgrade, $"connection failed: {ex.Message}");
            if (conn is not null)
            {
                await conn.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private void Route(ScHubNode from, ScMessage m)
    {
        var conn = from.Connection;
        if (m.Destination is not { } dest)
        {
            // Addressed to the hub itself.
            switch (m.Function)
            {
                case ScFunction.HeartbeatRequest:
                    _ = SendQuietlyAsync(conn, new ScMessage(ScFunction.HeartbeatAck, m.MessageId));
                    break;
                case ScFunction.DisconnectRequest:
                    _ = Task.Run(async () =>
                    {
                        await SendQuietlyAsync(conn, new ScMessage(ScFunction.DisconnectAck, m.MessageId)).ConfigureAwait(false);
                        await conn.CloseAsync("node sent Disconnect-Request").ConfigureAwait(false);
                    });
                    break;
                case ScFunction.AdvertisementSolicitation:
                    _ = SendQuietlyAsync(conn, new ScMessage(ScFunction.Advertisement, m.MessageId)
                    {
                        Advertisement = new ScAdvertisement(ScHubConnectionStatus.NoHubConnection, false, _options.MaxBvlcLength, _options.MaxNpduLength),
                    });
                    break;
                case ScFunction.HeartbeatAck or ScFunction.DisconnectAck or ScFunction.Result or ScFunction.Advertisement:
                    break;
                case ScFunction.ConnectRequest:
                    _ = SendQuietlyAsync(conn, ScMessage.Nak(m.Function, m.MessageId, ErrorCode.UnexpectedData, "already connected"));
                    break;
                default:
                    // An Encapsulated-NPDU for the hub's own node: this bench hub has no node of its own.
                    break;
            }

            return;
        }

        var forward = m with { Originating = from.Vmac, Destination = dest.IsBroadcast ? Vmac.Broadcast : null };
        if (dest.IsBroadcast)
        {
            foreach (var n in Nodes)
            {
                if (n.Vmac != from.Vmac)
                {
                    _ = SendQuietlyAsync(n.Connection, forward);
                }
            }

            return;
        }

        ScHubNode? target;
        lock (_nodes)
        {
            _nodes.TryGetValue(dest.Value, out target);
        }

        if (target is null)
        {
            UnknownDestinations++;
            return;
        }

        _ = SendQuietlyAsync(target.Connection, forward);
    }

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

    public async ValueTask DisposeAsync() => await StopAsync().ConfigureAwait(false);
}
