using System.Buffers.Binary;
using System.Collections.Concurrent;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Transport;

namespace BACnetToolbox.Engine.Network;

/// <summary>A router port: a datalink and the network number it is attached to.</summary>
public sealed record RouterPort(IDatalinkPort Port, ushort Network);

/// <summary>Why a router turned a message away [135 §6.4.4].</summary>
public enum NetworkRejectReason : byte
{
    Other = 0,
    UnknownNetwork = 1,
    RouterBusy = 2,
    UnknownMessageType = 3,
    MessageTooLong = 4,
    SecurityError = 5,
    AddressingError = 6,
}

/// <summary>
/// A BACnet router [135 §6.5] between any number of datalinks (B/IP, MS/TP, …), each on its own network
/// number. It forwards NPDUs with a DNET, adds SNET/SADR on the way out of the source network, strips
/// DNET/DADR on delivery to a directly connected network, counts hops down, learns networks behind other
/// routers from I-Am-Router-To-Network, and answers Who-Is-Router-To-Network, What-Is-Network-Number and
/// Initialize-Routing-Table queries. Unknown networks get Reject-Message-To-Network.
/// </summary>
public sealed class BacnetRouter : IAsyncDisposable
{
    private readonly RouterPort[] _ports;
    private readonly Action<DatalinkFrame>[] _handlers;

    /// <summary>Networks reached through another router: DNET → (port index, that router's MAC).</summary>
    private readonly ConcurrentDictionary<ushort, (int Port, byte[] Mac)> _learned = new();

    public BacnetRouter(IEnumerable<RouterPort> ports)
    {
        _ports = [.. ports];
        if (_ports.Length < 2)
        {
            throw new ArgumentException("A router needs at least two ports.", nameof(ports));
        }

        if (_ports.Select(p => p.Network).Distinct().Count() != _ports.Length || _ports.Any(p => p.Network is 0 or NetworkAddress.GlobalBroadcastNetwork))
        {
            throw new ArgumentException("Each port needs its own network number, 1–65534.", nameof(ports));
        }

        _handlers = new Action<DatalinkFrame>[_ports.Length];
        for (var i = 0; i < _ports.Length; i++)
        {
            var index = i;
            _handlers[i] = f => OnFrame(index, f);
            _ports[i].Port.FrameReceived += _handlers[i];
        }
    }

    public IReadOnlyList<RouterPort> Ports => _ports;

    public long Forwarded => Interlocked.Read(ref _forwarded);

    public long Rejected => Interlocked.Read(ref _rejected);

    private long _forwarded;
    private long _rejected;

    /// <summary>What the router does, in plain words (raised on the receiving port's thread).</summary>
    public event Action<string>? Log;

    /// <summary>Networks known behind other routers, with the port and router MAC they are reached through.</summary>
    public IReadOnlyDictionary<ushort, (int Port, byte[] Mac)> LearnedNetworks => _learned;

    /// <summary>Announce, on every port, the networks reachable through the others (I-Am-Router-To-Network).</summary>
    public async Task AnnounceAsync(CancellationToken cancellationToken = default)
    {
        for (var i = 0; i < _ports.Length; i++)
        {
            await SendIAmRouterAsync(i, ReachableFrom(i), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Networks reachable through ports other than <paramref name="port"/>.</summary>
    public List<ushort> ReachableFrom(int port) =>
        [.. _ports.Where((_, i) => i != port).Select(p => p.Network).Concat(_learned.Where(l => l.Value.Port != port).Select(l => l.Key)).Distinct().Order()];

    private void OnFrame(int from, DatalinkFrame frame)
    {
        var decoded = Npdu.Decode(frame.Npdu, frame.NpduOffset);
        if (!decoded.Success)
        {
            return;
        }

        var npdu = decoded.Value!;
        try
        {
            if (npdu.IsNetworkMessage && (npdu.Destination is null || npdu.Destination.IsGlobalBroadcast))
            {
                HandleNetworkMessage(from, frame, npdu);
                if (npdu.Destination is null)
                {
                    return;
                }
            }

            if (npdu.Destination is { } dest)
            {
                Route(from, frame, npdu, dest);
            }
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException)
        {
            Log?.Invoke($"Could not route from network {_ports[from].Network}: {ex.Message}");
        }
    }

    private void Route(int from, DatalinkFrame frame, Npdu npdu, NetworkAddress dest)
    {
        if (dest.Network == _ports[from].Network)
        {
            return; // addressed to the network it is already on
        }

        var hops = npdu.HopCount ?? 255;
        if (hops == 0)
        {
            Log?.Invoke($"Dropped a message for network {dest.Network}: hop count reached 0");
            return;
        }

        var source = npdu.Source ?? new NetworkAddress(_ports[from].Network, frame.SourceMac);
        var onward = npdu with { Source = source, HopCount = (byte)(hops - 1) };

        if (dest.IsGlobalBroadcast)
        {
            for (var i = 0; i < _ports.Length; i++)
            {
                if (i != from)
                {
                    Send(i, null, onward, from, frame, dest);
                }
            }

            return;
        }

        var direct = Array.FindIndex(_ports, p => p.Network == dest.Network);
        if (direct >= 0)
        {
            // Last hop: deliver without DNET/DADR (a broadcast if DADR is empty).
            Send(direct, dest.IsBroadcast ? null : dest.Mac, onward with { Destination = null, HopCount = null }, from, frame, dest);
            return;
        }

        if (_learned.TryGetValue(dest.Network, out var via) && via.Port != from)
        {
            Send(via.Port, via.Mac, onward, from, frame, dest);
            return;
        }

        Reject(from, frame, npdu, NetworkRejectReason.UnknownNetwork, dest.Network);
    }

    private void Send(int to, byte[]? mac, Npdu npdu, int from, DatalinkFrame frame, NetworkAddress dest)
    {
        var bytes = npdu.Encode();
        if (bytes.Length > _ports[to].Port.MaxNpduLength)
        {
            if (!dest.IsGlobalBroadcast)
            {
                Reject(from, frame, npdu, NetworkRejectReason.MessageTooLong, dest.Network);
            }

            return;
        }

        Interlocked.Increment(ref _forwarded);
        _ = SendQuietlyAsync(to, mac, bytes);
    }

    private async Task SendQuietlyAsync(int to, byte[]? mac, byte[] bytes)
    {
        try
        {
            await _ports[to].Port.SendAsync(mac, bytes).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException or ArgumentException or System.Net.Sockets.SocketException)
        {
            Log?.Invoke($"Send on network {_ports[to].Network} failed: {ex.Message}");
        }
    }

    /// <summary>Reject-Message-To-Network back to whoever sent the message (through the router it came from, if any).</summary>
    private void Reject(int from, DatalinkFrame frame, Npdu npdu, NetworkRejectReason reason, ushort network)
    {
        Interlocked.Increment(ref _rejected);
        Log?.Invoke($"Rejected a message for network {network} from {Describe(from, frame, npdu)}: {reason}");
        var data = new byte[3];
        data[0] = (byte)reason;
        BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(1), network);
        var reply = new Npdu
        {
            IsNetworkMessage = true,
            MessageType = NetworkMessageType.RejectMessageToNetwork,
            Destination = npdu.Source,
            HopCount = npdu.Source is null ? null : (byte)255,
            Payload = data,
        };
        _ = SendQuietlyAsync(from, frame.SourceMac, reply.Encode());
    }

    private string Describe(int from, DatalinkFrame frame, Npdu npdu) =>
        npdu.Source is { } s ? $"{s.Network}:{Convert.ToHexString(s.Mac)}" : $"{_ports[from].Network}:{Convert.ToHexString(frame.SourceMac)}";

    private void HandleNetworkMessage(int from, DatalinkFrame frame, Npdu npdu)
    {
        var data = npdu.Payload.Span;
        switch (npdu.MessageType)
        {
            case NetworkMessageType.WhoIsRouterToNetwork:
                var reachable = ReachableFrom(from);
                if (data.Length >= 2)
                {
                    var wanted = BinaryPrimitives.ReadUInt16BigEndian(data);
                    reachable = reachable.Contains(wanted) ? [wanted] : [];
                }

                if (reachable.Count > 0)
                {
                    _ = SendIAmRouterAsync(from, reachable, CancellationToken.None);
                }

                break;

            case NetworkMessageType.IAmRouterToNetwork:
                var announced = new List<ushort>();
                for (var i = 0; i + 1 < data.Length; i += 2)
                {
                    var net = BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
                    if (Array.Exists(_ports, p => p.Network == net))
                    {
                        Log?.Invoke($"Router {Convert.ToHexString(frame.SourceMac)} on network {_ports[from].Network} also claims network {net}, which is ours: ignored (routing conflict?)");
                        continue;
                    }

                    var known = _learned.TryGetValue(net, out var old);
                    if (!known || old.Port != from || !old.Mac.AsSpan().SequenceEqual(frame.SourceMac))
                    {
                        Log?.Invoke($"Network {net} is behind router {Convert.ToHexString(frame.SourceMac)} on network {_ports[from].Network}");
                    }

                    _learned[net] = (from, frame.SourceMac);
                    announced.Add(net);
                }

                // Pass the news on to the other networks [135 §6.6.3.3].
                for (var i = 0; i < _ports.Length; i++)
                {
                    if (i != from && announced.Count > 0)
                    {
                        _ = SendIAmRouterAsync(i, announced, CancellationToken.None);
                    }
                }

                break;

            case NetworkMessageType.WhatIsNetworkNumber:
                var answer = new byte[3];
                BinaryPrimitives.WriteUInt16BigEndian(answer, _ports[from].Network);
                answer[2] = 1; // configured, not learned
                _ = SendQuietlyAsync(from, null, new Npdu { IsNetworkMessage = true, MessageType = NetworkMessageType.NetworkNumberIs, Payload = answer }.Encode());
                break;

            case NetworkMessageType.InitRtTable when data.Length >= 1 && data[0] == 0:
                // A query: answer with our routing table (one entry per network, port ID = index + 1).
                var table = new List<byte>();
                var entries = _ports.Select((p, i) => (p.Network, Port: i)).Concat(_learned.Select(l => (Network: l.Key, l.Value.Port))).ToList();
                table.Add((byte)Math.Min(entries.Count, 255));
                foreach (var (net, port) in entries.Take(255))
                {
                    table.Add((byte)(net >> 8));
                    table.Add((byte)net);
                    table.Add((byte)(port + 1));
                    table.Add(0);
                }

                var ack = new Npdu { IsNetworkMessage = true, MessageType = NetworkMessageType.InitRtTableAck, Payload = table.ToArray(), Destination = npdu.Source, HopCount = npdu.Source is null ? null : (byte)255 };
                _ = SendQuietlyAsync(from, frame.SourceMac, ack.Encode());
                break;
        }
    }

    private async Task SendIAmRouterAsync(int port, List<ushort> networks, CancellationToken cancellationToken)
    {
        if (networks.Count == 0)
        {
            return;
        }

        var data = new byte[networks.Count * 2];
        for (var i = 0; i < networks.Count; i++)
        {
            BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(i * 2), networks[i]);
        }

        var npdu = new Npdu { IsNetworkMessage = true, MessageType = NetworkMessageType.IAmRouterToNetwork, Payload = data };
        try
        {
            await _ports[port].Port.SendAsync(null, npdu.Encode(), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or System.Net.Sockets.SocketException)
        {
            Log?.Invoke($"I-Am-Router on network {_ports[port].Network} failed: {ex.Message}");
        }
    }

    /// <summary>Stop routing. The ports stay open; their owner disposes them.</summary>
    public ValueTask DisposeAsync()
    {
        for (var i = 0; i < _ports.Length; i++)
        {
            _ports[i].Port.FrameReceived -= _handlers[i];
        }

        return ValueTask.CompletedTask;
    }
}
