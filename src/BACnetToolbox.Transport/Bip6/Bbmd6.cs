using System.Net;
using BACnetToolbox.Datalink.Bip6;

namespace BACnetToolbox.Transport.Bip6;

/// <summary>How a BACnet/IPv6 BBMD behaves [135 Annex U.4].</summary>
public sealed record Bbmd6Options
{
    /// <summary>
    /// Our own B/IPv6 address, as peers and foreign devices reach us. Needed when the port is bound to every
    /// interface (::); otherwise the bound address is used.
    /// </summary>
    public IPEndPoint? Address { get; init; }

    /// <summary>Peer BBMDs (Broadcast Distribution Table). IPv6 BDT entries have no mask: forwarding is always to the peer itself.</summary>
    public IReadOnlyList<IPEndPoint> Peers { get; init; } = [];

    /// <summary>Accept Register-Foreign-Device (false: NAK every registration).</summary>
    public bool AcceptForeignDevices { get; init; } = true;

    /// <summary>Foreign Device Table size; registrations past it get a NAK.</summary>
    public int MaxForeignDevices { get; init; } = 128;
}

/// <summary>A registered foreign device: its address, the TTL it asked for, and the seconds left (TTL + 30 s grace counted down).</summary>
public sealed record Fdt6Entry(Bip6Address Address, ushort TimeToLive, ushort Remaining);

/// <summary>
/// BBMD behaviour of a <see cref="Bip6Port"/> [135 Annex U.4]. Broadcasts and Address-Resolution from the local
/// link go to the peer BBMDs and the foreign devices as Forwarded-NPDU / Forwarded-Address-Resolution; those from
/// a peer go onto the local link (multicast) and to the foreign devices; Distribute-Broadcast-To-Network and
/// Address-Resolution from a registered foreign device go everywhere else. Annex U has no BDT/FDT read or write
/// messages: the tables are configuration (Network Port properties on a device).
/// </summary>
public sealed class Bbmd6
{
    /// <summary>Grace period on top of a foreign device's TTL [135 U.4.5.2].</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(30);

    private readonly Lock _gate = new();
    private readonly Dictionary<Bip6Address, (IPEndPoint EndPoint, ushort Ttl, DateTime Expires)> _fdt = [];
    private readonly Dictionary<Bip6Address, IPEndPoint> _peers;
    private readonly Vmac6 _vmac;
    private readonly IPEndPoint _localBroadcast;
    private readonly Action<IPEndPoint, byte[]> _send;
    private readonly Func<DateTime> _now;
    private long _forwarded;

    internal Bbmd6(Bbmd6Options options, Vmac6 vmac, Bip6Address self, IPEndPoint localBroadcast, Action<IPEndPoint, byte[]> send, Func<DateTime>? now = null)
    {
        Options = options;
        _vmac = vmac;
        Address = self;
        _localBroadcast = localBroadcast;
        _send = send;
        _now = now ?? (() => DateTime.UtcNow);
        _peers = options.Peers.Select(p => (Key: Bip6Address.From(p), EndPoint: p)).Where(p => p.Key != self).DistinctBy(p => p.Key).ToDictionary(p => p.Key, p => p.EndPoint);
    }

    public Bbmd6Options Options { get; }

    /// <summary>Our B/IPv6 address, as put in Forwarded messages we originate.</summary>
    public Bip6Address Address { get; }

    public IReadOnlyList<Bip6Address> Peers => [.. _peers.Keys];

    /// <summary>Registered foreign devices with their seconds left.</summary>
    public IReadOnlyList<Fdt6Entry> Fdt
    {
        get
        {
            lock (_gate)
            {
                Expire();
                var now = _now();
                return [.. _fdt.Select(e => new Fdt6Entry(e.Key, e.Value.Ttl, (ushort)Math.Clamp(Math.Ceiling((e.Value.Expires - now).TotalSeconds), 0, ushort.MaxValue)))];
            }
        }
    }

    /// <summary>Messages forwarded to peers, foreign devices or the local link.</summary>
    public long Forwarded => Interlocked.Read(ref _forwarded);

    /// <summary>Registrations, refusals, expiries and deletions, as text.</summary>
    public event Action<string>? Log;

    /// <summary>
    /// Handle one message received from <paramref name="from"/> (not from ourselves). Returns false when the port
    /// must not process it further (registrations, deletions, refused Distribute-Broadcast-To-Network).
    /// </summary>
    internal bool Handle(IPEndPoint from, Bvlc6Message msg)
    {
        var sender = Bip6Address.From(from);
        switch (msg.Function)
        {
            case Bvlc6Function.OriginalBroadcastNpdu:
                // From the local link: to the peers and the foreign devices.
                Distribute(Bvlc6Message.Forwarded(msg.Source, sender, msg.Npdu), local: false, peers: true, except: null);
                return true;

            case Bvlc6Function.ForwardedNpdu when IsPeer(sender) && msg.Address != Address:
                // From a peer BBMD: onto our link and to our foreign devices.
                Distribute(Bvlc6Message.Forwarded(msg.Source, msg.Address!.Value, msg.Npdu), local: true, peers: false, except: null);
                return true;

            case Bvlc6Function.DistributeBroadcastToNetwork:
                if (!IsRegistered(sender))
                {
                    Log?.Invoke($"BBMD: Distribute-Broadcast-To-Network from {from}, which is not a registered foreign device: NAK.");
                    Reply(from, Bvlc6ResultCode.DistributeBroadcastToNetworkNak);
                    return false;
                }

                Distribute(Bvlc6Message.Forwarded(msg.Source, sender, msg.Npdu), local: true, peers: true, except: sender);
                return true;

            case Bvlc6Function.AddressResolution when msg.Destination != _vmac:
                if (IsRegistered(sender))
                {
                    // A foreign device cannot multicast: we do it for it, and ask the peers and the other foreign devices.
                    Distribute(Bvlc6Message.ForwardedResolve(msg.Source, msg.Destination!.Value, sender), local: true, peers: true, except: sender);
                }
                else if (!IsPeer(sender))
                {
                    Distribute(Bvlc6Message.ForwardedResolve(msg.Source, msg.Destination!.Value, sender), local: false, peers: true, except: null);
                }

                return true;

            case Bvlc6Function.ForwardedAddressResolution when IsPeer(sender) && msg.Destination != _vmac:
                Distribute(Bvlc6Message.ForwardedResolve(msg.Source, msg.Destination!.Value, msg.Address!.Value), local: true, peers: false, except: null);
                return true;

            case Bvlc6Function.RegisterForeignDevice:
                Register(from, sender, msg.TimeToLive ?? 0);
                return false;

            case Bvlc6Function.DeleteForeignDeviceTableEntry:
                bool removed;
                lock (_gate)
                {
                    removed = _fdt.Remove(msg.Address!.Value);
                }

                if (removed)
                {
                    Log?.Invoke($"BBMD: foreign device {msg.Address} deleted by {from}.");
                }

                Reply(from, removed ? Bvlc6ResultCode.Successful : Bvlc6ResultCode.DeleteForeignDeviceTableEntryNak);
                return false;

            default:
                return true;
        }
    }

    /// <summary>A broadcast from this node: multicast on the link, and forwarded to the peers and foreign devices.</summary>
    internal void BroadcastOwn(ReadOnlyMemory<byte> npdu)
    {
        _send(_localBroadcast, Bvlc6Message.Broadcast(_vmac, npdu).Encode());
        Distribute(Bvlc6Message.Forwarded(_vmac, Address, npdu), local: false, peers: true, except: null);
    }

    /// <summary>Our own Address-Resolution: multicast on the link, and forwarded to the peers and foreign devices.</summary>
    internal void ResolveOwn(Vmac6 target)
    {
        _send(_localBroadcast, Bvlc6Message.Resolve(_vmac, target).Encode());
        Distribute(Bvlc6Message.ForwardedResolve(_vmac, target, Address), local: false, peers: true, except: null);
    }

    private void Register(IPEndPoint from, Bip6Address sender, ushort ttl)
    {
        bool ok;
        bool known;
        lock (_gate)
        {
            Expire();
            known = _fdt.ContainsKey(sender);
            ok = Options.AcceptForeignDevices && (known || _fdt.Count < Options.MaxForeignDevices);
            if (ok)
            {
                _fdt[sender] = (from, ttl, _now() + TimeSpan.FromSeconds(ttl) + Grace);
            }
        }

        if (!ok)
        {
            Log?.Invoke($"BBMD: registration of {from} refused" + (Options.AcceptForeignDevices ? $" (table full, {Options.MaxForeignDevices})." : " (foreign devices not accepted)."));
        }
        else if (!known)
        {
            Log?.Invoke($"BBMD: foreign device {from} registered, TTL {ttl} s.");
        }

        Reply(from, ok ? Bvlc6ResultCode.Successful : Bvlc6ResultCode.RegisterForeignDeviceNak);
    }

    private void Distribute(Bvlc6Message forwarded, bool local, bool peers, Bip6Address? except)
    {
        var octets = forwarded.Encode();
        var origin = forwarded.Address;
        List<IPEndPoint> targets = [];
        lock (_gate)
        {
            Expire();
            if (peers)
            {
                targets.AddRange(_peers.Values);
            }

            targets.AddRange(_fdt.Where(e => e.Key != except && e.Key != origin).Select(e => e.Value.EndPoint));
        }

        if (local)
        {
            targets.Add(_localBroadcast);
        }

        foreach (var t in targets)
        {
            _send(t, octets);
            Interlocked.Increment(ref _forwarded);
        }
    }

    private bool IsPeer(Bip6Address sender) => _peers.ContainsKey(sender);

    private bool IsRegistered(Bip6Address sender)
    {
        lock (_gate)
        {
            Expire();
            return _fdt.ContainsKey(sender);
        }
    }

    private void Reply(IPEndPoint to, Bvlc6ResultCode code) => _send(to, Bvlc6Message.Result(_vmac, code).Encode());

    private void Expire()
    {
        var now = _now();
        foreach (var gone in _fdt.Where(e => e.Value.Expires <= now).Select(e => e.Key).ToList())
        {
            _fdt.Remove(gone);
            Log?.Invoke($"BBMD: foreign device {gone} expired.");
        }
    }
}
