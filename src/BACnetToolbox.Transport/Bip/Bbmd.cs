using System.Net;
using BACnetToolbox.Datalink.Bip;

namespace BACnetToolbox.Transport.Bip;

/// <summary>How an emulated BBMD behaves.</summary>
public sealed record BbmdOptions
{
    /// <summary>
    /// Broadcast Distribution Table: peer BBMDs and their masks (255.255.255.255 = send to the BBMD itself, which
    /// rebroadcasts; anything else = directed broadcast to the peer's subnet). This BBMD's own entry is added if missing.
    /// </summary>
    public IReadOnlyList<BdtEntry> Bdt { get; init; } = [];

    /// <summary>Accept Register-Foreign-Device (false: NAK every registration).</summary>
    public bool AcceptForeignDevices { get; init; } = true;

    /// <summary>Foreign Device Table size; registrations past it get a NAK.</summary>
    public int MaxForeignDevices { get; init; } = 128;

    /// <summary>Accept Write-Broadcast-Distribution-Table (many BBMDs NAK it; so does this one by default).</summary>
    public bool AcceptBdtWrites { get; init; }
}

/// <summary>
/// BBMD behaviour of a <see cref="BipPort"/> [135 Annex J.4]: forwards broadcasts between the local subnet, the peer
/// BBMDs of its BDT and its registered foreign devices, and answers BDT/FDT reads, registrations and deletions.
/// </summary>
public sealed class Bbmd
{
    /// <summary>Grace period on top of a foreign device's TTL [135 J.5.2.3].</summary>
    public static readonly TimeSpan Grace = TimeSpan.FromSeconds(30);

    public const uint DirectMask = 0xFFFFFFFF;

    private readonly Lock _gate = new();
    private readonly Dictionary<BipAddress, (ushort Ttl, DateTime Expires)> _fdt = [];
    private readonly BipAddress _self;
    private readonly IPEndPoint _localBroadcast;
    private readonly Action<IPEndPoint, byte[]> _send;
    private readonly Func<DateTime> _now;
    private List<BdtEntry> _bdt;
    private long _forwarded;

    internal Bbmd(BbmdOptions options, BipAddress self, IPEndPoint localBroadcast, Action<IPEndPoint, byte[]> send, Func<DateTime>? now = null)
    {
        Options = options;
        _self = self;
        _localBroadcast = localBroadcast;
        _send = send;
        _now = now ?? (() => DateTime.UtcNow);
        _bdt = WithSelf(options.Bdt);
    }

    public BbmdOptions Options { get; }

    public BipAddress Address => _self;

    /// <summary>The BDT, this BBMD's own entry first.</summary>
    public IReadOnlyList<BdtEntry> Bdt
    {
        get
        {
            lock (_gate)
            {
                return [.. _bdt];
            }
        }
    }

    /// <summary>Registered foreign devices with their seconds left (TTL + 30 s grace counted down).</summary>
    public IReadOnlyList<FdtEntry> Fdt
    {
        get
        {
            lock (_gate)
            {
                Expire();
                var now = _now();
                return [.. _fdt.Select(e => new FdtEntry(e.Key, e.Value.Ttl, (ushort)Math.Clamp(Math.Ceiling((e.Value.Expires - now).TotalSeconds), 0, ushort.MaxValue)))];
            }
        }
    }

    /// <summary>Messages forwarded to peers, foreign devices or the local subnet.</summary>
    public long Forwarded => Interlocked.Read(ref _forwarded);

    /// <summary>Registrations, NAKs, deletions and BDT writes, as text.</summary>
    public event Action<string>? Log;

    private List<BdtEntry> WithSelf(IReadOnlyList<BdtEntry> bdt) =>
        bdt.Any(e => e.Address == _self) ? [.. bdt.OrderBy(e => e.Address == _self ? 0 : 1)] : [new BdtEntry(_self, DirectMask), .. bdt];

    /// <summary>
    /// Handle one received message. Returns the frame to deliver to this node's own network layer (source address,
    /// broadcast or not), or null if there is none.
    /// </summary>
    internal (BipAddress Source, bool Broadcast)? Handle(BipAddress sender, BvlcMessage msg)
    {
        switch (msg.Function)
        {
            case BvlcFunction.OriginalUnicastNpdu:
                return (sender, false);

            case BvlcFunction.OriginalBroadcastNpdu:
                // From the local subnet: to every peer and foreign device.
                Distribute(BvlcMessage.Forwarded(sender, msg.Npdu), toLocal: false, toPeers: true, exceptFd: null);
                return (sender, true);

            case BvlcFunction.ForwardedNpdu:
                var source = msg.Address!.Value;
                if (source == _self)
                {
                    return null;
                }

                if (PeerMask(sender) is { } mask)
                {
                    // From a peer: sent to us directly (two-hop), so we put it on our subnet; and to our foreign devices.
                    Distribute(BvlcMessage.Forwarded(source, msg.Npdu), toLocal: mask == DirectMask, toPeers: false, exceptFd: null);
                }

                return (source, true);

            case BvlcFunction.DistributeBroadcastToNetwork:
                if (!IsRegistered(sender))
                {
                    Reply(sender, BvlcResultCode.DistributeBroadcastToNetworkNak);
                    return null;
                }

                Distribute(BvlcMessage.Forwarded(sender, msg.Npdu), toLocal: true, toPeers: true, exceptFd: sender);
                return (sender, true);

            case BvlcFunction.RegisterForeignDevice:
                Register(sender, msg.TimeToLive ?? 0);
                return null;

            case BvlcFunction.ReadBroadcastDistributionTable:
                _send(sender.ToEndPoint(), new BvlcMessage(BvlcFunction.ReadBroadcastDistributionTableAck) { BroadcastDistributionTable = Bdt }.Encode());
                return null;

            case BvlcFunction.ReadForeignDeviceTable:
                _send(sender.ToEndPoint(), new BvlcMessage(BvlcFunction.ReadForeignDeviceTableAck) { ForeignDeviceTable = Fdt }.Encode());
                return null;

            case BvlcFunction.WriteBroadcastDistributionTable:
                if (!Options.AcceptBdtWrites)
                {
                    Reply(sender, BvlcResultCode.WriteBroadcastDistributionTableNak);
                    return null;
                }

                lock (_gate)
                {
                    _bdt = WithSelf(msg.BroadcastDistributionTable ?? []);
                }

                Log?.Invoke($"BBMD {_self}: BDT written by {sender} ({msg.BroadcastDistributionTable?.Count ?? 0} entries)");
                Reply(sender, BvlcResultCode.Successful);
                return null;

            case BvlcFunction.DeleteForeignDeviceTableEntry:
                bool removed;
                lock (_gate)
                {
                    removed = _fdt.Remove(msg.Address!.Value);
                }

                if (removed)
                {
                    Log?.Invoke($"BBMD {_self}: foreign device {msg.Address} deleted by {sender}");
                }

                Reply(sender, removed ? BvlcResultCode.Successful : BvlcResultCode.DeleteForeignDeviceTableEntryNak);
                return null;

            default:
                return null;
        }
    }

    /// <summary>A broadcast from this node itself: on the local subnet, and forwarded to peers and foreign devices.</summary>
    internal void BroadcastOwn(ReadOnlyMemory<byte> npdu)
    {
        _send(_localBroadcast, BvlcMessage.Broadcast(npdu).Encode());
        Distribute(BvlcMessage.Forwarded(_self, npdu), toLocal: false, toPeers: true, exceptFd: null);
    }

    private void Register(BipAddress sender, ushort ttl)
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
                _fdt[sender] = (ttl, _now() + TimeSpan.FromSeconds(ttl) + Grace);
            }
        }

        if (!ok)
        {
            Log?.Invoke($"BBMD {_self}: registration of {sender} refused" + (Options.AcceptForeignDevices ? $" (table full, {Options.MaxForeignDevices})" : ""));
        }
        else if (!known)
        {
            Log?.Invoke($"BBMD {_self}: foreign device {sender} registered, TTL {ttl} s");
        }

        Reply(sender, ok ? BvlcResultCode.Successful : BvlcResultCode.RegisterForeignDeviceNak);
    }

    private void Distribute(BvlcMessage forwarded, bool toLocal, bool toPeers, BipAddress? exceptFd)
    {
        var octets = forwarded.Encode();
        var origin = forwarded.Address!.Value;
        List<IPEndPoint> targets = [];
        lock (_gate)
        {
            Expire();
            if (toPeers)
            {
                targets.AddRange(_bdt.Where(e => e.Address != _self).Select(PeerEndPoint));
            }

            targets.AddRange(_fdt.Keys.Where(a => a != exceptFd && a != origin).Select(a => a.ToEndPoint()));
        }

        if (toLocal)
        {
            targets.Add(_localBroadcast);
        }

        foreach (var t in targets)
        {
            _send(t, octets);
            Interlocked.Increment(ref _forwarded);
        }
    }

    /// <summary>Where to send to a peer: the BBMD itself (mask all ones) or its subnet's directed broadcast address.</summary>
    private static IPEndPoint PeerEndPoint(BdtEntry e) =>
        e.Mask == DirectMask ? e.Address.ToEndPoint() : new BipAddress(e.Address.Ip | ~e.Mask, e.Address.Port).ToEndPoint();

    private uint? PeerMask(BipAddress sender)
    {
        lock (_gate)
        {
            return _bdt.FirstOrDefault(e => e.Address == sender && e.Address != _self) is { Address.Port: > 0 } e ? e.Mask : null;
        }
    }

    private bool IsRegistered(BipAddress sender)
    {
        lock (_gate)
        {
            Expire();
            return _fdt.ContainsKey(sender);
        }
    }

    private void Reply(BipAddress to, BvlcResultCode code) => _send(to.ToEndPoint(), BvlcMessage.Result(code).Encode());

    private void Expire()
    {
        var now = _now();
        foreach (var gone in _fdt.Where(e => e.Value.Expires <= now).Select(e => e.Key).ToList())
        {
            _fdt.Remove(gone);
            Log?.Invoke($"BBMD {_self}: foreign device {gone} expired");
        }
    }
}
