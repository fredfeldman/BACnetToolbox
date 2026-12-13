using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using BACnetToolbox.Datalink.Bip;

namespace BACnetToolbox.Transport.Bip;

public sealed record BipPortOptions
{
    /// <summary>Local IPv4 address to bind; <see cref="IPAddress.Any"/> picks the first up interface for the broadcast address.</summary>
    public IPAddress LocalAddress { get; init; } = IPAddress.Any;

    /// <summary>UDP port to listen on; 0 picks a free port (replies still arrive, broadcasts to 47808 do not; broadcasts still go to 47808).</summary>
    public int Port { get; init; } = BipAddress.DefaultPort;

    /// <summary>
    /// Share the port with other BACnet software on this PC (SO_REUSEADDR). Broadcasts reach every
    /// socket sharing a port, but unicast reaches only one of them, so a shared port only listens for
    /// broadcasts: requests go out from a second socket on a free port, and replies come back to it.
    /// </summary>
    public bool ReuseAddress { get; init; } = true;

    /// <summary>Where local broadcasts go. Null = the subnet broadcast address of the bound interface, same port.</summary>
    public IPEndPoint? BroadcastEndPoint { get; init; }

    /// <summary>Register as a foreign device with this BBMD; broadcasts then go to it as Distribute-Broadcast-To-Network.</summary>
    public IPEndPoint? ForeignDeviceBbmd { get; init; }

    /// <summary>Time-to-live for foreign device registration, seconds.</summary>
    public ushort ForeignDeviceTtl { get; init; } = 300;
}

/// <summary>Raised when a BVLL message that carries no NPDU arrives (results, BDT/FDT messages, …).</summary>
public sealed record BvlcReceived(IPEndPoint From, BvlcMessage Message, long Timestamp);

/// <summary>
/// BACnet/IPv4 port [135 Annex J]: a UDP socket that wraps NPDUs in BVLL. As a foreign device it
/// registers with a BBMD, renews the registration at half the TTL, and sends broadcasts through it.
/// </summary>
public sealed class BipPort : IDatalinkPort
{
    private readonly BipPortOptions _options;
    private readonly Socket _socket;
    private readonly Socket? _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task[] _receiveLoops;
    private readonly IPEndPoint _broadcast;
    private readonly BipAddress _local;
    private TaskCompletionSource<BvlcResultCode>? _pendingRegistration;
    private Task? _renewLoop;
    private int _disposed;

    private BipPort(BipPortOptions options)
    {
        _options = options;
        var shared = options.ReuseAddress && options.Port != 0;
        if (shared)
        {
            _listener = CreateSocket(reuse: true);
            _listener.Bind(new IPEndPoint(options.LocalAddress, options.Port));
        }

        _socket = CreateSocket(reuse: false);
        _socket.Bind(new IPEndPoint(options.LocalAddress, shared ? 0 : options.Port));
        var bound = (IPEndPoint)_socket.LocalEndPoint!;
        var (ip, mask) = ResolveInterface(options.LocalAddress);
        _local = BipAddress.From(new IPEndPoint(ip, bound.Port));
        _broadcast = options.BroadcastEndPoint ?? new IPEndPoint(BroadcastAddress(ip, mask), options.Port == 0 ? BipAddress.DefaultPort : options.Port);
        _receiveLoops = _listener is null
            ? [Task.Run(() => ReceiveLoopAsync(_socket), CancellationToken.None)]
            : [Task.Run(() => ReceiveLoopAsync(_socket), CancellationToken.None), Task.Run(() => ReceiveLoopAsync(_listener), CancellationToken.None)];
    }

    private static Socket CreateSocket(bool reuse)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        if (reuse)
        {
            socket.ExclusiveAddressUse = false;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        }

        socket.EnableBroadcast = true;
        if (OperatingSystem.IsWindows())
        {
            // Stop ICMP port-unreachable replies from failing the next ReceiveFrom.
            const int SioUdpConnReset = -1744830452;
            socket.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
        }

        return socket;
    }

    /// <summary>Bind the socket and, if configured, register as a foreign device (throws if the BBMD refuses).</summary>
    public static async Task<BipPort> OpenAsync(BipPortOptions options, CancellationToken cancellationToken = default)
    {
        var port = new BipPort(options);
        try
        {
            if (options.ForeignDeviceBbmd is { } bbmd)
            {
                var result = await port.RegisterForeignDeviceAsync(bbmd, options.ForeignDeviceTtl, cancellationToken).ConfigureAwait(false);
                if (result != BvlcResultCode.Successful)
                {
                    throw new InvalidOperationException($"BBMD {bbmd} refused foreign device registration: {result}.");
                }

                port._renewLoop = Task.Run(() => port.RenewLoopAsync(bbmd, options.ForeignDeviceTtl), CancellationToken.None);
            }

            return port;
        }
        catch
        {
            await port.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public string Name => $"B/IP {_local}" + (_listener is null ? "" : $" (listening on :{_options.Port})") + (_options.ForeignDeviceBbmd is { } b ? $" (foreign device of {b})" : "");

    public BipAddress LocalAddress => _local;

    public IPEndPoint BroadcastEndPoint => _broadcast;

    public byte[] LocalMac => _local.ToMac();

    public int MaxNpduLength => BvlcMessage.MaxNpduLength;

    public bool IsForeignDevice => _options.ForeignDeviceBbmd is not null;

    /// <summary>This port's BBMD, once <see cref="EnableBbmd"/> was called.</summary>
    public Bbmd? Bbmd { get; private set; }

    /// <summary>
    /// Act as a BBMD [135 Annex J.4]: forward broadcasts to the peers of <paramref name="options"/>' BDT and to
    /// registered foreign devices. Needs an exclusive port (peers and foreign devices talk to its own address).
    /// </summary>
    public Bbmd EnableBbmd(BbmdOptions options)
    {
        if (_listener is not null)
        {
            throw new InvalidOperationException("A BBMD needs the UDP port to itself (open it with ReuseAddress = false).");
        }

        if (IsForeignDevice)
        {
            throw new InvalidOperationException("A foreign device cannot be a BBMD as well.");
        }

        return Bbmd = new Bbmd(options, _local, _broadcast, SendQuietly);
    }

    /// <summary>BBMD forwarding: one unreachable peer must not stop the others (or the receive loop).</summary>
    private void SendQuietly(IPEndPoint to, byte[] octets)
    {
        try
        {
            _socket.SendTo(octets, to);
        }
        catch (SocketException ex)
        {
            Malformed?.Invoke(to, octets, $"BBMD could not send to {to}: {ex.SocketErrorCode}");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public event Action<DatalinkFrame>? FrameReceived;

    public event Action<BvlcReceived>? BvlcReceived;

    /// <summary>Datagrams that failed to decode as BVLL: sender, raw octets, reason.</summary>
    public event Action<IPEndPoint, byte[], string>? Malformed;

    public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        if (destinationMac is not null)
        {
            return SendBvlcAsync(BipAddress.FromMac(destinationMac).ToEndPoint(), BvlcMessage.Unicast(npdu), cancellationToken);
        }

        if (Bbmd is { } own)
        {
            own.BroadcastOwn(npdu);
            return ValueTask.CompletedTask;
        }

        return _options.ForeignDeviceBbmd is { } bbmd
            ? SendBvlcAsync(bbmd, BvlcMessage.DistributeBroadcast(npdu), cancellationToken)
            : SendBvlcAsync(_broadcast, BvlcMessage.Broadcast(npdu), cancellationToken);
    }

    /// <summary>Send any BVLL message (also used for BBMD table reads and writes).</summary>
    public async ValueTask SendBvlcAsync(IPEndPoint to, BvlcMessage message, CancellationToken cancellationToken = default) =>
        await _socket.SendToAsync(message.Encode(), SocketFlags.None, to, cancellationToken).ConfigureAwait(false);

    /// <summary>Send octets as they are, valid BVLL or not (fault injection).</summary>
    public async ValueTask SendRawAsync(IPEndPoint to, ReadOnlyMemory<byte> datagram, CancellationToken cancellationToken = default) =>
        await _socket.SendToAsync(datagram, SocketFlags.None, to, cancellationToken).ConfigureAwait(false);

    /// <summary>Send Register-Foreign-Device and wait for the BVLC-Result (5 s).</summary>
    public async Task<BvlcResultCode> RegisterForeignDeviceAsync(IPEndPoint bbmd, ushort ttlSeconds, CancellationToken cancellationToken = default)
    {
        var tcs = new TaskCompletionSource<BvlcResultCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingRegistration = tcs;
        await SendBvlcAsync(bbmd, BvlcMessage.RegisterForeignDevice(ttlSeconds), cancellationToken).ConfigureAwait(false);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            return await tcs.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"No BVLC-Result from BBMD {bbmd} within 5 s.");
        }
    }

    private async Task RenewLoopAsync(IPEndPoint bbmd, ushort ttl)
    {
        var period = TimeSpan.FromSeconds(Math.Max(ttl / 2, 5));
        while (!_stop.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(period, _stop.Token).ConfigureAwait(false);
                await RegisterForeignDeviceAsync(bbmd, ttl, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException)
            {
                // Try again next period; the BBMD keeps the entry for TTL + 30 s.
            }
        }
    }

    private async Task ReceiveLoopAsync(Socket socket)
    {
        var buffer = new byte[2048];
        EndPoint any = new IPEndPoint(IPAddress.Any, 0);
        while (!_stop.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _stop.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException)
            {
                continue;
            }

            var timestamp = Stopwatch.GetTimestamp();
            var from = (IPEndPoint)result.RemoteEndPoint;
            var datagram = buffer.AsSpan(0, result.ReceivedBytes).ToArray();
            try
            {
                Dispatch(from, datagram, timestamp);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // A subscriber failed; keep receiving.
                Malformed?.Invoke(from, datagram, $"handler failed: {ex.Message}");
            }
        }
    }

    private void Dispatch(IPEndPoint from, byte[] datagram, long timestamp)
    {
        var decoded = BvlcMessage.Decode(datagram);
        if (!decoded.Success)
        {
            Malformed?.Invoke(from, datagram, decoded.Error!.ToString());
            return;
        }

        var msg = decoded.Value!;
        var sender = BipAddress.From(from);
        if (Bbmd is { } bbmd && msg.Function != BvlcFunction.Result)
        {
            // Our own broadcasts and rebroadcasts come back to us: ignore them.
            if (sender == _local)
            {
                return;
            }

            if (bbmd.Handle(sender, msg) is { } deliver)
            {
                FrameReceived?.Invoke(new DatalinkFrame(deliver.Source.ToMac(), msg.Npdu, msg.NpduOffset, deliver.Broadcast, timestamp));
            }
            else if (!msg.CarriesNpdu)
            {
                BvlcReceived?.Invoke(new BvlcReceived(from, msg, timestamp));
            }

            return;
        }

        if (msg.CarriesNpdu)
        {
            // Our own broadcast looping back, or a BBMD forwarding our broadcast back to us.
            var source = msg.Function == BvlcFunction.ForwardedNpdu ? msg.Address!.Value : sender;
            if (source == _local)
            {
                return;
            }

            var broadcast = msg.Function is not BvlcFunction.OriginalUnicastNpdu;
            FrameReceived?.Invoke(new DatalinkFrame(source.ToMac(), msg.Npdu, msg.NpduOffset, broadcast, timestamp));
            return;
        }

        if (msg.Function == BvlcFunction.Result && _pendingRegistration is { } pending)
        {
            pending.TrySetResult(msg.ResultCode!.Value);
        }

        BvlcReceived?.Invoke(new BvlcReceived(from, msg, timestamp));
    }

    public async ValueTask DisposeAsync()
    {
        // Safe to call twice (a client and its owner may both dispose the port).
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        _socket.Dispose();
        _listener?.Dispose();
        try
        {
            await Task.WhenAll(_receiveLoops).ConfigureAwait(false);
            if (_renewLoop is not null)
            {
                await _renewLoop.ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }

        _stop.Dispose();
    }

    /// <summary>The unicast address and mask of the interface for <paramref name="bound"/> (or the first up IPv4 interface).</summary>
    private static (IPAddress Ip, IPAddress Mask) ResolveInterface(IPAddress bound)
    {
        if (IPAddress.IsLoopback(bound))
        {
            return (bound, IPAddress.Parse("255.0.0.0"));
        }

        var candidates = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses.Select(u => (Nic: n, Unicast: u)))
            .Where(x => x.Unicast.Address.AddressFamily == AddressFamily.InterNetwork)
            .ToList();
        var match = bound.Equals(IPAddress.Any)
            ? candidates.OrderByDescending(x => x.Nic.GetIPProperties().GatewayAddresses.Count > 0).FirstOrDefault()
            : candidates.FirstOrDefault(x => x.Unicast.Address.Equals(bound));
        return match.Unicast is null
            ? (bound.Equals(IPAddress.Any) ? IPAddress.Loopback : bound, IPAddress.Parse("255.255.255.0"))
            : (match.Unicast.Address, match.Unicast.IPv4Mask);
    }

    private static IPAddress BroadcastAddress(IPAddress ip, IPAddress mask)
    {
        var a = ip.GetAddressBytes();
        var m = mask.GetAddressBytes();
        for (var i = 0; i < 4; i++)
        {
            a[i] = (byte)(a[i] | ~m[i]);
        }

        return new IPAddress(a);
    }
}
