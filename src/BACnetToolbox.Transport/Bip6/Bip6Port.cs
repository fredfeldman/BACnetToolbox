using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using BACnetToolbox.Datalink.Bip6;

namespace BACnetToolbox.Transport.Bip6;

public sealed record Bip6PortOptions
{
    /// <summary>Local IPv6 address to bind; <see cref="IPAddress.IPv6Any"/> binds every interface.</summary>
    public IPAddress LocalAddress { get; init; } = IPAddress.IPv6Any;

    public int Port { get; init; } = 47808;

    /// <summary>Our virtual address. Usually the device instance (<see cref="Vmac6.FromInstance"/>); random by default.</summary>
    public Vmac6 Vmac { get; init; } = Vmac6.Random();

    /// <summary>Multicast group for broadcasts: link-local FF02::BAC0 by default, or site-local FF05::BAC0.</summary>
    public IPAddress MulticastGroup { get; init; } = Bvlc6Message.LinkLocalGroup;

    /// <summary>Interface index for the multicast group (0 = the system's choice).</summary>
    public int InterfaceIndex { get; init; }

    /// <summary>Send broadcasts here instead of the multicast group (bench and loopback tests, where multicast may not work).</summary>
    public IPEndPoint? BroadcastEndPoint { get; init; }

    /// <summary>Share the UDP port with other BACnet/IPv6 software on this PC (SO_REUSEADDR).</summary>
    public bool ReuseAddress { get; init; }

    /// <summary>How long to wait for an Address-Resolution-ACK before giving up on a unicast.</summary>
    public TimeSpan ResolveTimeout { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// Register as a foreign device with this BBMD [135 U.4.5]: broadcasts then go to it as Distribute-Broadcast-To-Network
    /// and Address-Resolution is sent to it rather than multicast. Open with <see cref="Bip6Port.OpenAsync"/>.
    /// </summary>
    public IPEndPoint? ForeignDeviceBbmd { get; init; }

    /// <summary>Time-to-live asked for at registration; we re-register every TTL/2.</summary>
    public ushort ForeignDeviceTtl { get; init; } = 300;
}

/// <summary>
/// BACnet/IPv6 port [135 Annex U]: UDP over IPv6 with 3-octet virtual MACs. Broadcasts go to the
/// All-BACnet-Nodes multicast group. The VMAC table is learned from every message received, and an
/// unknown VMAC is resolved with Address-Resolution before a unicast goes out. The port can register as a
/// foreign device with a BBMD (<see cref="Bip6PortOptions.ForeignDeviceBbmd"/>) or be a BBMD itself
/// (<see cref="EnableBbmd"/>).
/// </summary>
public sealed class Bip6Port : IDatalinkPort
{
    private readonly Bip6PortOptions _options;
    private readonly Socket _socket;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _receive;
    private readonly IPEndPoint _broadcast;
    private readonly ConcurrentDictionary<int, IPEndPoint> _table = new();
    private readonly ConcurrentDictionary<int, TaskCompletionSource<IPEndPoint>> _resolving = new();
    private readonly ConcurrentDictionary<IPEndPoint, TaskCompletionSource<Vmac6>> _virtualResolving = new();
    private TaskCompletionSource<Bvlc6ResultCode>? _pendingRegistration;
    private Task? _renewLoop;
    private int _disposed;

    private Bip6Port(Bip6PortOptions options)
    {
        _options = options;
        Vmac = options.Vmac;
        _socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
        if (options.ReuseAddress)
        {
            _socket.ExclusiveAddressUse = false;
            _socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        }

        if (OperatingSystem.IsWindows())
        {
            const int SioUdpConnReset = -1744830452;
            _socket.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
        }

        _socket.Bind(new IPEndPoint(options.LocalAddress, options.Port));
        LocalEndPoint = (IPEndPoint)_socket.LocalEndPoint!;
        // Bound to ::1, multicast must use the loopback interface: there is no default route for FF02:: there.
        var index = options.InterfaceIndex != 0 ? options.InterfaceIndex
            : IPAddress.IsLoopback(options.LocalAddress) ? NetworkInterface.IPv6LoopbackInterfaceIndex : 0;
        var group = new IPAddress(options.MulticastGroup.GetAddressBytes(), index);
        _broadcast = options.BroadcastEndPoint ?? new IPEndPoint(group, options.Port == 0 ? 47808 : options.Port);
        if (options.BroadcastEndPoint is null)
        {
            try
            {
                _socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(options.MulticastGroup, index));
                if (index != 0)
                {
                    _socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, index);
                }

                _socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastLoopback, true);
            }
            catch (SocketException ex)
            {
                MulticastError = $"could not join {options.MulticastGroup}: {ex.SocketErrorCode}";
            }
        }

        _receive = Task.Run(ReceiveLoopAsync, CancellationToken.None);
    }

    /// <summary>Bind the socket. A foreign device needs <see cref="OpenAsync"/>, which registers it.</summary>
    public static Bip6Port Open(Bip6PortOptions options) =>
        options.ForeignDeviceBbmd is null ? new(options) : throw new InvalidOperationException("A foreign device must register: open it with OpenAsync.");

    /// <summary>Bind the socket and, if configured, register as a foreign device (throws if the BBMD refuses or does not answer).</summary>
    public static async Task<Bip6Port> OpenAsync(Bip6PortOptions options, CancellationToken cancellationToken = default)
    {
        var port = new Bip6Port(options);
        try
        {
            if (options.ForeignDeviceBbmd is { } bbmd)
            {
                var result = await port.RegisterForeignDeviceAsync(bbmd, options.ForeignDeviceTtl, cancellationToken).ConfigureAwait(false);
                if (result != Bvlc6ResultCode.Successful)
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

    public string Name => $"B/IPv6 {LocalEndPoint} VMAC {Vmac}"
        + (_options.ForeignDeviceBbmd is { } b ? $" (foreign device of {b})" : Bbmd is not null ? " (BBMD)" : "");

    public bool IsForeignDevice => _options.ForeignDeviceBbmd is not null;

    /// <summary>This port's BBMD, once <see cref="EnableBbmd"/> was called.</summary>
    public Bbmd6? Bbmd { get; private set; }

    /// <summary>
    /// Act as a BBMD [135 Annex U.4]: forward broadcasts and Address-Resolution between the local link, the peer
    /// BBMDs and registered foreign devices. Needs the UDP port to itself, and a concrete address (bound, or
    /// <see cref="Bbmd6Options.Address"/>) to put in the Forwarded messages it originates.
    /// </summary>
    public Bbmd6 EnableBbmd(Bbmd6Options options)
    {
        if (_options.ReuseAddress)
        {
            throw new InvalidOperationException("A BBMD needs the UDP port to itself (ReuseAddress = false): peers and foreign devices send to its address.");
        }

        if (IsForeignDevice)
        {
            throw new InvalidOperationException("A foreign device cannot be a BBMD as well.");
        }

        var self = options.Address ?? (LocalEndPoint.Address.Equals(IPAddress.IPv6Any)
            ? throw new ArgumentException("This port listens on every interface (::); give the BBMD's own address (Bbmd6Options.Address) for the Forwarded messages it originates.", nameof(options))
            : LocalEndPoint);
        return Bbmd = new Bbmd6(options, Vmac, Bip6Address.From(self), _broadcast, SendQuietly);
    }

    /// <summary>Send Register-Foreign-Device and wait for the BVLC-Result (5 s).</summary>
    public async Task<Bvlc6ResultCode> RegisterForeignDeviceAsync(IPEndPoint bbmd, ushort ttlSeconds, CancellationToken cancellationToken = default)
    {
        var tcs = new TaskCompletionSource<Bvlc6ResultCode>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pendingRegistration = tcs;
        await SendToAsync(bbmd, Bvlc6Message.RegisterForeignDevice(Vmac, ttlSeconds), cancellationToken).ConfigureAwait(false);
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
                var result = await RegisterForeignDeviceAsync(bbmd, ttl, _stop.Token).ConfigureAwait(false);
                if (result != Bvlc6ResultCode.Successful)
                {
                    Log?.Invoke($"BBMD {bbmd} refused our re-registration: {result}. Broadcasts will stop reaching us when the entry expires.");
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException)
            {
                // Try again next period; the BBMD keeps the entry for TTL + 30 s.
                Log?.Invoke($"Re-registration with BBMD {bbmd} failed: {ex.Message}");
            }
        }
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
            Log?.Invoke($"BBMD could not send to {to}: {ex.SocketErrorCode}");
        }
        catch (ObjectDisposedException)
        {
        }
    }

    public Vmac6 Vmac { get; }

    public IPEndPoint LocalEndPoint { get; }

    public IPEndPoint BroadcastEndPoint => _broadcast;

    /// <summary>Set when joining the multicast group failed (broadcasts are then not heard).</summary>
    public string? MulticastError { get; }

    public byte[] LocalMac => Vmac.ToMac();

    public int MaxNpduLength => Bvlc6Message.MaxNpduLength;

    /// <summary>VMAC → IPv6 endpoint, as learned so far.</summary>
    public IReadOnlyDictionary<Vmac6, IPEndPoint> Table => _table.ToDictionary(kv => new Vmac6(kv.Key), kv => kv.Value);

    public event Action<DatalinkFrame>? FrameReceived;

    /// <summary>BVLL6 messages that carry no NPDU (resolution, results, …), after the port has handled them.</summary>
    public event Action<IPEndPoint, Bvlc6Message>? BvlcReceived;

    /// <summary>Another node uses our VMAC: its endpoint. [135 Annex U.5] requires a new VMAC then.</summary>
    public event Action<IPEndPoint>? DuplicateVmac;

    public event Action<IPEndPoint, byte[], string>? Malformed;

    public event Action<string>? Log;

    public async ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        if (destinationMac is null)
        {
            if (Bbmd is { } own)
            {
                own.BroadcastOwn(npdu);
                return;
            }

            if (_options.ForeignDeviceBbmd is { } bbmd)
            {
                await SendToAsync(bbmd, Bvlc6Message.DistributeBroadcast(Vmac, npdu), cancellationToken).ConfigureAwait(false);
                return;
            }

            try
            {
                await SendToAsync(_broadcast, Bvlc6Message.Broadcast(Vmac, npdu), cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException ex)
            {
                // A datalink drops what it cannot deliver; say why once per failure.
                Log?.Invoke($"Broadcast to {_broadcast} failed: {ex.SocketErrorCode}. Is IPv6 multicast routed on this interface?");
            }

            return;
        }

        var dest = Vmac6.FromMac(destinationMac);
        var to = await ResolveAsync(dest, cancellationToken).ConfigureAwait(false);
        if (to is null)
        {
            Log?.Invoke($"VMAC {dest} did not answer Address-Resolution; NPDU dropped.");
            return;
        }

        await SendToAsync(to, Bvlc6Message.Unicast(Vmac, dest, npdu), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The endpoint of <paramref name="vmac"/>: from the table, else by a multicast Address-Resolution.</summary>
    public async Task<IPEndPoint?> ResolveAsync(Vmac6 vmac, CancellationToken cancellationToken = default)
    {
        if (_table.TryGetValue(vmac.Value, out var known))
        {
            return known;
        }

        var tcs = _resolving.GetOrAdd(vmac.Value, _ => new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously));
        try
        {
            if (Bbmd is { } own)
            {
                own.ResolveOwn(vmac);
            }
            else
            {
                // A foreign device asks its BBMD, which multicasts it and forwards it to the peers.
                await SendToAsync(_options.ForeignDeviceBbmd ?? _broadcast, Bvlc6Message.Resolve(Vmac, vmac), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (SocketException ex)
        {
            Log?.Invoke($"Address-Resolution to {_broadcast} failed: {ex.SocketErrorCode}.");
            _resolving.TryRemove(new KeyValuePair<int, TaskCompletionSource<IPEndPoint>>(vmac.Value, tcs));
            return null;
        }

        try
        {
            return await tcs.Task.WaitAsync(_options.ResolveTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return null;
        }
        finally
        {
            _resolving.TryRemove(new KeyValuePair<int, TaskCompletionSource<IPEndPoint>>(vmac.Value, tcs));
        }
    }

    /// <summary>The VMAC of the node at <paramref name="endPoint"/> (Virtual-Address-Resolution), or null if it does not answer.</summary>
    public async Task<Vmac6?> ResolveVmacAsync(IPEndPoint endPoint, CancellationToken cancellationToken = default)
    {
        var known = _table.FirstOrDefault(kv => kv.Value.Equals(endPoint));
        if (known.Value is not null)
        {
            return new Vmac6(known.Key);
        }

        var tcs = _virtualResolving.GetOrAdd(endPoint, _ => new TaskCompletionSource<Vmac6>(TaskCreationOptions.RunContinuationsAsynchronously));
        await SendToAsync(endPoint, Bvlc6Message.VirtualResolve(Vmac), cancellationToken).ConfigureAwait(false);
        try
        {
            return await tcs.Task.WaitAsync(_options.ResolveTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return null;
        }
        finally
        {
            _virtualResolving.TryRemove(new KeyValuePair<IPEndPoint, TaskCompletionSource<Vmac6>>(endPoint, tcs));
        }
    }

    public async ValueTask SendToAsync(IPEndPoint to, Bvlc6Message message, CancellationToken cancellationToken = default) =>
        await _socket.SendToAsync(message.Encode(), SocketFlags.None, to, cancellationToken).ConfigureAwait(false);

    private async Task ReceiveLoopAsync()
    {
        var buffer = new byte[2048];
        EndPoint any = new IPEndPoint(IPAddress.IPv6Any, 0);
        while (!_stop.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, any, _stop.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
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
                Malformed?.Invoke(from, datagram, $"handler failed: {ex.Message}");
            }
        }
    }

    private void Dispatch(IPEndPoint from, byte[] datagram, long timestamp)
    {
        var decoded = Bvlc6Message.Decode(datagram);
        if (!decoded.Success)
        {
            Malformed?.Invoke(from, datagram, decoded.Error!.ToString());
            return;
        }

        var msg = decoded.Value!;
        if (msg.Function == Bvlc6Function.Result && _pendingRegistration is { } pending
            && msg.ResultCode is Bvlc6ResultCode.Successful or Bvlc6ResultCode.RegisterForeignDeviceNak)
        {
            pending.TrySetResult(msg.ResultCode.Value);
        }

        // A BBMD hears its own multicasts (its own and those it forwards onto the link): ignore them.
        if (Bbmd is not null && IsOwn(from))
        {
            return;
        }

        if (msg.Source == Vmac)
        {
            // Our own multicast looping back, or a BBMD forwarding our broadcast back to us, is fine;
            // the same VMAC from somewhere else is a duplicate.
            var forwardedOwn = msg.Function is Bvlc6Function.ForwardedNpdu or Bvlc6Function.ForwardedAddressResolution && msg.Address is { } a && IsOwn(a.ToEndPoint());
            if (!forwardedOwn && !IsOwn(from))
            {
                DuplicateVmac?.Invoke(from);
                Log?.Invoke($"Duplicate VMAC {Vmac}: {from} uses it too.");
            }

            return;
        }

        // Forwarded messages come from a BBMD; the original source is in the message.
        var sourceEp = msg.Function is Bvlc6Function.ForwardedNpdu or Bvlc6Function.ForwardedAddressResolution && msg.Address is { } orig ? orig.ToEndPoint() : from;
        _table[msg.Source.Value] = sourceEp;
        if (_resolving.TryGetValue(msg.Source.Value, out var waiting))
        {
            waiting.TrySetResult(sourceEp);
        }

        if (Bbmd is { } bbmd)
        {
            if (!bbmd.Handle(from, msg))
            {
                return;
            }
        }
        else if (msg.Function is Bvlc6Function.RegisterForeignDevice or Bvlc6Function.DeleteForeignDeviceTableEntry or Bvlc6Function.DistributeBroadcastToNetwork)
        {
            // Only a BBMD does these [135 U.2.9–U.2.12]; everyone else says no.
            var nak = msg.Function switch
            {
                Bvlc6Function.RegisterForeignDevice => Bvlc6ResultCode.RegisterForeignDeviceNak,
                Bvlc6Function.DeleteForeignDeviceTableEntry => Bvlc6ResultCode.DeleteForeignDeviceTableEntryNak,
                _ => Bvlc6ResultCode.DistributeBroadcastToNetworkNak,
            };
            _ = SendQuietlyAsync(from, Bvlc6Message.Result(Vmac, nak));
            BvlcReceived?.Invoke(from, msg);
            return;
        }

        switch (msg.Function)
        {
            case Bvlc6Function.DistributeBroadcastToNetwork:
                // Accepted by our BBMD: a broadcast for us too.
                FrameReceived?.Invoke(new DatalinkFrame(msg.Source.ToMac(), msg.Npdu, msg.NpduOffset, true, timestamp));
                return;
            case Bvlc6Function.OriginalUnicastNpdu:
                if (msg.Destination == Vmac)
                {
                    FrameReceived?.Invoke(new DatalinkFrame(msg.Source.ToMac(), msg.Npdu, msg.NpduOffset, false, timestamp));
                }

                return;
            case Bvlc6Function.OriginalBroadcastNpdu or Bvlc6Function.ForwardedNpdu:
                FrameReceived?.Invoke(new DatalinkFrame(msg.Source.ToMac(), msg.Npdu, msg.NpduOffset, true, timestamp));
                return;
            case Bvlc6Function.AddressResolution or Bvlc6Function.ForwardedAddressResolution when msg.Destination == Vmac:
                _ = SendQuietlyAsync(sourceEp, Bvlc6Message.ResolveAck(Vmac, msg.Source));
                break;
            case Bvlc6Function.VirtualAddressResolution:
                _ = SendQuietlyAsync(from, Bvlc6Message.VirtualResolveAck(Vmac, msg.Source));
                break;
            case Bvlc6Function.VirtualAddressResolutionAck:
                if (_virtualResolving.TryGetValue(from, out var v))
                {
                    v.TrySetResult(msg.Source);
                }

                break;
        }

        BvlcReceived?.Invoke(from, msg);
    }

    private bool IsOwn(IPEndPoint from)
    {
        if (from.Port != LocalEndPoint.Port)
        {
            return false;
        }

        if (IPAddress.IsLoopback(from.Address) || from.Address.Equals(LocalEndPoint.Address))
        {
            return true;
        }

        return NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Any(u => u.Address.Equals(from.Address) || (u.Address.AddressFamily == AddressFamily.InterNetworkV6 && u.Address.GetAddressBytes().AsSpan().SequenceEqual(from.Address.GetAddressBytes())));
    }

    private async Task SendQuietlyAsync(IPEndPoint to, Bvlc6Message message)
    {
        try
        {
            await SendToAsync(to, message).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            Log?.Invoke($"Could not answer {to}: {ex.Message}");
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        if (_renewLoop is { } renew)
        {
            await renew.ConfigureAwait(false);
        }

        _socket.Dispose();
        try
        {
            await _receive.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        _stop.Dispose();
    }
}
