using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.IpAnalysis;

public enum FindingSeverity
{
    Info,
    Warning,
    Problem,
}

/// <summary>One health-check result: what, how bad, who, and since when.</summary>
public sealed record IpFinding(FindingSeverity Severity, string Kind, string Text, string? Who = null, DateTime? First = null, long Count = 1)
{
    public override string ToString() => $"{Severity}: {Text}";
}

/// <summary>Limits for the health checks.</summary>
public sealed record IpAnalyzerOptions
{
    /// <summary>A confirmed request with no reply after this long is a timeout.</summary>
    public TimeSpan ReplyTimeout { get; init; } = TimeSpan.FromSeconds(6);

    /// <summary>Broadcasts per second from one source that count as a storm.</summary>
    public double StormPerSecond { get; init; } = 10;

    /// <summary>Who-Is per minute from one source that is too many.</summary>
    public double WhoIsPerMinute { get; init; } = 20;

    /// <summary>The same broadcast seen again within this window is a duplicate.</summary>
    public TimeSpan DuplicateWindow { get; init; } = TimeSpan.FromSeconds(1);

    /// <summary>Transactions (and latencies per device) kept for the report; later ones still count in the statistics.</summary>
    public int MaxTransactions { get; init; } = int.MaxValue;
}

/// <summary>Traffic of one device (by its BACnet address), as a server and as a sender.</summary>
public sealed class IpDeviceStats(string address)
{
    public string Address { get; } = address;

    public uint? Instance { get; set; }

    public long RequestsReceived { get; set; }

    public long RequestsSent { get; set; }

    public long Replies { get; set; }

    public long Timeouts { get; set; }

    public long Retries { get; set; }

    public long Rejects { get; set; }

    public long Aborts { get; set; }

    public long CovNotifications { get; set; }

    public long Broadcasts { get; set; }

    public Dictionary<string, long> Errors { get; } = [];

    public List<double> LatencyMs { get; } = [];
}

/// <summary>A confirmed request and what came back.</summary>
public sealed record IpTransaction(
    DateTime Time, string Client, string Server, byte InvokeId, ConfirmedService Service, string Outcome, double? LatencyMs, int Segments, int Retries);

/// <summary>What the analyzer found in a capture.</summary>
public sealed record IpAnalysisReport(
    long Packets,
    long Bacnet,
    long Malformed,
    DateTime? First,
    DateTime? Last,
    IReadOnlyList<IpFinding> Findings,
    IReadOnlyList<IpDeviceStats> Devices,
    IReadOnlyList<(string Source, long Count, double PerMinute)> Broadcasters,
    IReadOnlyList<IpTransaction> Transactions,
    IReadOnlyDictionary<string, long> Services)
{
    public TimeSpan Duration => First is { } f && Last is { } l ? l - f : TimeSpan.Zero;
}

/// <summary>
/// BACnet/IP analyzer [§3.6 of the plan]: pairs confirmed requests with their replies (by addresses and invoke ID,
/// segmented replies counted), keeps per-device statistics, and runs the health checks: broadcast storms,
/// Who-Is rate, duplicate device instances, devices that change address, two hosts on one IP, two routers for
/// one network, routing loops and hop counts at 0, network-number conflicts, duplicate broadcasts (two BBMDs on
/// one subnet, or a BDT mixing one-hop and two-hop), BVLC NAKs and malformed packets.
/// </summary>
public sealed class BipAnalyzer(IpAnalyzerOptions? options = null)
{
    private const int MaxSeen = 10_000;
    private readonly IpAnalyzerOptions _options = options ?? new IpAnalyzerOptions();
    private readonly Dictionary<string, IpDeviceStats> _devices = [];
    private readonly Dictionary<(string Client, string Server, byte Invoke), Open> _open = [];
    private readonly List<IpTransaction> _transactions = [];
    private readonly Dictionary<string, (long Count, DateTime First, DateTime Last)> _broadcasters = [];
    private readonly Dictionary<string, Queue<DateTime>> _recentBroadcasts = [];
    private readonly Dictionary<string, Queue<DateTime>> _recentWhoIs = [];
    private readonly Dictionary<uint, Dictionary<string, (DateTime First, DateTime Last, long Count)>> _iAm = [];
    private readonly Dictionary<IPAddress, HashSet<string>> _macs = [];
    private readonly Dictionary<ushort, Dictionary<string, DateTime>> _routes = [];
    private readonly Dictionary<string, ushort> _networkNumbers = [];
    private readonly Dictionary<int, List<(DateTime Time, string Origin, byte? Hops, string Via)>> _seen = [];
    private readonly Dictionary<string, long> _services = [];
    private readonly Dictionary<(string Kind, string Who), IpFinding> _findings = [];
    private long _packets;
    private long _bacnet;
    private long _malformed;
    private DateTime? _first;
    private DateTime? _last;

    private sealed class Open(DateTime time, ConfirmedService service, int hash)
    {
        public DateTime Time { get; } = time;

        public ConfirmedService Service { get; } = service;

        public int Hash { get; } = hash;

        public int Retries { get; set; }

        public int Segments { get; set; }
    }

    /// <summary>A request got its last reply or timed out, also past <see cref="IpAnalyzerOptions.MaxTransactions"/>.</summary>
    public event Action<IpTransaction>? TransactionClosed;

    /// <summary>Live captures: time passes also when no packet arrives, so unanswered requests time out.</summary>
    public void Advance(DateTime nowUtc) => Expire(nowUtc);

    /// <summary>Count a frame that was not BACnet (for the totals).</summary>
    public void CountOther() => _packets++;

    public void Add(BipPacket p)
    {
        _packets++;
        _bacnet++;
        _first ??= p.TimestampUtc;
        _last = p.TimestampUtc;
        Expire(p.TimestampUtc);

        if (p.SourceMac is { } mac)
        {
            if (!_macs.TryGetValue(p.Source.Address, out var set))
            {
                _macs[p.Source.Address] = set = [];
            }

            if (set.Add(mac) && set.Count == 2)
            {
                Find(FindingSeverity.Problem, "duplicate-ip", $"{p.Source.Address} is used by two hosts (MAC {string.Join(", ", set.Select(FormatMac))}).", p.Source.Address.ToString(), p.TimestampUtc);
            }
        }

        if (p.Problem is { } problem)
        {
            _malformed++;
            Find(FindingSeverity.Warning, "malformed", $"Malformed packets from {p.Source}: {problem}", p.Source.ToString(), p.TimestampUtc);
            return;
        }

        if (p.Bvlc is { Function: BvlcFunction.Result, ResultCode: { } code and not BvlcResultCode.Successful })
        {
            Find(FindingSeverity.Warning, "bvlc-nak", $"{p.Source} answered {p.Destination} with {code}.", $"{p.Source}>{p.Destination}:{code}", p.TimestampUtc);
        }

        if (p.Npdu is not { } npdu)
        {
            return;
        }

        // Count each broadcast as it is put on this wire (to a broadcast IP), not the unicast copies BBMDs pass to peers.
        if (p.IsLocalBroadcast)
        {
            Broadcast(p);
        }

        if (npdu.Destination is { } && npdu.HopCount == 0)
        {
            Find(FindingSeverity.Problem, "hop-count", $"A message from {Address(p.Origin, npdu.Source)} reached hop count 0 (routing loop, or too many routers).", Address(p.Origin, npdu.Source), p.TimestampUtc);
        }

        if (npdu.IsNetworkMessage)
        {
            NetworkMessage(p, npdu);
            return;
        }

        switch (p.Apdu)
        {
            case ConfirmedRequestPdu c:
                Request(p, npdu, c);
                break;
            case UnconfirmedRequestPdu u:
                Unconfirmed(p, npdu, u);
                break;
            case SimpleAckPdu or ComplexAckPdu or ErrorPdu or RejectPdu or AbortPdu or SegmentAckPdu:
                Reply(p, npdu, p.Apdu);
                break;
        }
    }

    private static string FormatMac(string hex) => string.Join(":", Enumerable.Range(0, hex.Length / 2).Select(i => hex.Substring(i * 2, 2)));

    /// <summary>A device's BACnet address: IP:port, plus network and MAC when it sits behind a router.</summary>
    public static string Address(IPEndPoint ip, NetworkAddress? routed) =>
        routed is { IsBroadcast: false } r ? $"{ip} net {r.Network} mac {Convert.ToHexString(r.Mac)}" : ip.ToString();

    private IpDeviceStats Device(string address)
    {
        if (!_devices.TryGetValue(address, out var d))
        {
            _devices[address] = d = new IpDeviceStats(address);
        }

        return d;
    }

    private void Count(string service) => _services[service] = _services.GetValueOrDefault(service) + 1;

    // ---- broadcasts -----------------------------------------------------------------------------

    private void Broadcast(BipPacket p)
    {
        var npdu = p.Npdu!;
        var who = Address(p.Origin, npdu.Source);
        var now = p.TimestampUtc;
        _broadcasters[who] = _broadcasters.TryGetValue(who, out var b) ? (b.Count + 1, b.First, now) : (1, now, now);
        Device(who).Broadcasts++;
        if (Rate(_recentBroadcasts, who, now, TimeSpan.FromSeconds(1)) > _options.StormPerSecond)
        {
            Find(FindingSeverity.Problem, "broadcast-storm", $"Broadcast storm from {who}: more than {_options.StormPerSecond:0} broadcasts a second.", who, now);
        }

        var key = ContentHash(npdu);
        if (!_seen.TryGetValue(key, out var copies))
        {
            if (_seen.Count >= MaxSeen)
            {
                // A long capture: contents not repeated lately cannot be duplicates any more.
                foreach (var old in _seen.Where(s => s.Value.TrueForAll(c => now - c.Time > _options.DuplicateWindow)).Select(s => s.Key).ToList())
                {
                    _seen.Remove(old);
                }
            }

            _seen[key] = copies = [];
        }

        copies.RemoveAll(c => now - c.Time > _options.DuplicateWindow);
        var via = $"{BacnetNames.Of(p.Bvlc!.Function)} from {p.Source}";

        // The same broadcast from the same origin twice on this wire: two BBMDs on one subnet, or a BDT that forwards it twice.
        if (copies.FirstOrDefault(c => c.Origin == who && c.Hops == npdu.HopCount) is { Via: not null } twin)
        {
            Find(FindingSeverity.Warning, "duplicate-broadcast", $"Broadcasts from {who} arrive twice ({twin.Via}, then {via}): two BBMDs on one subnet, or a BDT that forwards them twice.", who, now);
        }

        // The same message back with fewer hops left: it went round a loop of routers.
        if (npdu.HopCount is { } h && copies.FirstOrDefault(c => c.Hops is { } ch && ch > h) is { Via: not null } earlier)
        {
            Find(FindingSeverity.Problem, "routing-loop", $"A broadcast first seen from {earlier.Origin} (hop count {earlier.Hops}) comes back from {who} with hop count {h}: a routing loop.", key.ToString(CultureInfo.InvariantCulture), now);
        }

        copies.Add((now, who, npdu.HopCount, via));
    }

    /// <summary>A message's identity without its hop count and source (which change as routers pass it on).</summary>
    private static int ContentHash(Npdu npdu)
    {
        var h = new HashCode();
        h.Add(npdu.IsNetworkMessage);
        h.Add(npdu.MessageType);
        h.Add(npdu.Destination?.Network);
        h.AddBytes(npdu.Destination?.Mac ?? []);
        h.AddBytes(npdu.Payload.Span);
        return h.ToHashCode();
    }

    private static int Rate(Dictionary<string, Queue<DateTime>> recent, string who, DateTime now, TimeSpan window)
    {
        if (!recent.TryGetValue(who, out var q))
        {
            recent[who] = q = new Queue<DateTime>();
        }

        q.Enqueue(now);
        while (q.Count > 0 && now - q.Peek() > window)
        {
            q.Dequeue();
        }

        return q.Count;
    }

    // ---- network layer --------------------------------------------------------------------------

    private void NetworkMessage(BipPacket p, Npdu npdu)
    {
        var who = Address(p.Origin, npdu.Source);
        var type = npdu.MessageType ?? NetworkMessageType.WhoIsRouterToNetwork;
        Count(BacnetNames.Of(type));
        var data = npdu.Payload.Span;
        switch (type)
        {
            case NetworkMessageType.IAmRouterToNetwork:
                for (var i = 0; i + 1 < data.Length; i += 2)
                {
                    var net = BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
                    if (!_routes.TryGetValue(net, out var routers))
                    {
                        _routes[net] = routers = [];
                    }

                    routers[who] = p.TimestampUtc;
                    if (routers.Count == 2)
                    {
                        Find(FindingSeverity.Problem, "router-conflict", $"Two routers claim network {net}: {string.Join(" and ", routers.Keys)}.", net.ToString(CultureInfo.InvariantCulture), p.TimestampUtc);
                    }
                }

                break;
            case NetworkMessageType.RejectMessageToNetwork when data.Length >= 3:
                var reason = data[0] switch
                {
                    1 => "no route to the network",
                    2 => "router busy",
                    3 => "unknown network message",
                    4 => "message too long",
                    5 => "security error",
                    6 => "addressing error",
                    _ => $"reason {data[0]}",
                };
                Find(FindingSeverity.Warning, "reject-message", $"{who} rejected a message to network {BinaryPrimitives.ReadUInt16BigEndian(data[1..])}: {reason}.", $"{who}:{BinaryPrimitives.ReadUInt16BigEndian(data[1..])}", p.TimestampUtc);
                break;
            case NetworkMessageType.RouterBusyToNetwork:
                Find(FindingSeverity.Warning, "router-busy", $"Router {who} says it is busy.", who, p.TimestampUtc);
                break;
            case NetworkMessageType.NetworkNumberIs when data.Length >= 2:
                var number = BinaryPrimitives.ReadUInt16BigEndian(data);
                _networkNumbers[who] = number;
                var others = _networkNumbers.Where(n => n.Value != number).ToList();
                if (others.Count > 0)
                {
                    Find(FindingSeverity.Problem, "network-number", $"The IP network has two numbers: {who} says {number}, {others[0].Key} says {others[0].Value} (BBMDs joining networks that were numbered apart?).", "ip", p.TimestampUtc);
                }

                break;
        }
    }

    // ---- application layer ----------------------------------------------------------------------

    private void Unconfirmed(BipPacket p, Npdu npdu, UnconfirmedRequestPdu u)
    {
        var who = Address(p.Origin, npdu.Source);
        Count(BacnetNames.Of(u.Service));
        var now = p.TimestampUtc;
        switch (u.Service)
        {
            case UnconfirmedService.IAm when ServiceCodec.Decode<IAm>(u.ServiceData).Value is { } iam:
                var instance = iam.Device.Instance;
                Device(who).Instance = instance;
                if (!_iAm.TryGetValue(instance, out var where))
                {
                    _iAm[instance] = where = [];
                }

                where[who] = where.TryGetValue(who, out var w) ? (w.First, now, w.Count + 1) : (now, now, 1);
                break;
            case UnconfirmedService.WhoIs:
                var perMinute = Rate(_recentWhoIs, who, now, TimeSpan.FromMinutes(1));
                if (perMinute > _options.WhoIsPerMinute)
                {
                    Find(FindingSeverity.Warning, "who-is-rate", $"{who} sends more than {_options.WhoIsPerMinute:0} Who-Is a minute.", who, now);
                }

                break;
            case UnconfirmedService.UnconfirmedCovNotification:
                Device(who).CovNotifications++;
                break;
        }
    }

    private void Request(BipPacket p, Npdu npdu, ConfirmedRequestPdu c)
    {
        var client = Address(p.Origin, npdu.Source);
        var server = Address(p.Destination, npdu.Destination);
        Count(BacnetNames.Of(c.Service));
        if (c.Service == ConfirmedService.ConfirmedCovNotification)
        {
            Device(client).CovNotifications++;
        }

        var key = (client, server, c.InvokeId);
        var hash = ContentHash(npdu) ^ c.InvokeId;
        if (_open.TryGetValue(key, out var open))
        {
            if (c.Segmented && c.SequenceNumber > 0)
            {
                open.Segments++;
                return;
            }

            if (open.Hash == hash)
            {
                open.Retries++;
                Device(server).Retries++;
                return;
            }

            // A new request reusing the invoke ID: the old one was never answered.
            Close(key, open, p.TimestampUtc, "timeout", null);
        }

        Device(client).RequestsSent++;
        Device(server).RequestsReceived++;
        _open[key] = new Open(p.TimestampUtc, c.Service, hash) { Segments = c.Segmented ? 1 : 0 };
    }

    private void Reply(BipPacket p, Npdu npdu, Apdu apdu)
    {
        var server = Address(p.Origin, npdu.Source);
        var client = Address(p.Destination, npdu.Destination);
        var (invoke, outcome, last) = apdu switch
        {
            SimpleAckPdu s => (s.InvokeId, "ok", true),
            ComplexAckPdu a => (a.InvokeId, "ok", !a.Segmented || !a.MoreFollows),
            ErrorPdu e => (e.InvokeId, "error " + (ServiceCodec.Decode<BacnetError>(e.ServiceData).Value is { } be ? $"{BacnetNames.Of(be.Class)}:{BacnetNames.Of(be.Code)}" : "?"), true),
            RejectPdu r => (r.InvokeId, "reject " + BacnetNames.Of(r.Reason), true),
            AbortPdu a => (a.InvokeId, "abort " + BacnetNames.Of(a.Reason), true),
            SegmentAckPdu s => (s.InvokeId, s.NegativeAck ? "segment-nak" : "segment-ack", false),
            _ => ((byte)0, "", false),
        };

        // An Abort or SegmentACK may come from the client side of the transaction.
        var key = (client, server, invoke);
        if (!_open.TryGetValue(key, out var open))
        {
            key = (server, client, invoke);
            if (!_open.TryGetValue(key, out open))
            {
                return;
            }
        }

        if (apdu is SegmentAckPdu { NegativeAck: true })
        {
            Find(FindingSeverity.Warning, "segment-nak", $"Negative segment ACKs between {key.Item1} and {key.Item2} (lost segments).", $"{key.Item1}>{key.Item2}", p.TimestampUtc);
        }

        if (apdu is ComplexAckPdu { Segmented: true })
        {
            open.Segments++;
        }

        if (!last)
        {
            return;
        }

        Close(key, open, p.TimestampUtc, outcome, (p.TimestampUtc - open.Time).TotalMilliseconds);
    }

    private void Close((string Client, string Server, byte Invoke) key, Open open, DateTime now, string outcome, double? latency)
    {
        _open.Remove(key);
        var server = Device(key.Server);
        switch (outcome.Split(' ')[0])
        {
            case "ok":
                server.Replies++;
                break;
            case "error":
                server.Replies++;
                var e = outcome[6..];
                server.Errors[e] = server.Errors.GetValueOrDefault(e) + 1;
                break;
            case "reject":
                server.Rejects++;
                break;
            case "abort":
                server.Aborts++;
                break;
            case "timeout":
                server.Timeouts++;
                break;
        }

        if (latency is { } ms && outcome != "timeout" && server.LatencyMs.Count < _options.MaxTransactions)
        {
            server.LatencyMs.Add(ms);
        }

        var closed = new IpTransaction(open.Time, key.Client, key.Server, key.Invoke, open.Service, outcome, outcome == "timeout" ? null : latency, open.Segments, open.Retries);
        if (_transactions.Count < _options.MaxTransactions)
        {
            _transactions.Add(closed);
        }

        TransactionClosed?.Invoke(closed);
    }

    private void Expire(DateTime now)
    {
        foreach (var (key, open) in _open.Where(o => now - o.Value.Time > _options.ReplyTimeout).ToList())
        {
            Close(key, open, now, "timeout", null);
        }
    }

    private void Find(FindingSeverity severity, string kind, string text, string who, DateTime when)
    {
        if (_findings.TryGetValue((kind, who), out var f))
        {
            _findings[(kind, who)] = f with { Count = f.Count + 1 };
        }
        else
        {
            _findings[(kind, who)] = new IpFinding(severity, kind, text, who, when);
        }
    }

    // ---- report ---------------------------------------------------------------------------------

    /// <summary>The report so far. <paramref name="final"/>: requests still open count as timeouts.</summary>
    public IpAnalysisReport Report(bool final = true)
    {
        if (final && _last is { } end)
        {
            Expire(end + _options.ReplyTimeout + TimeSpan.FromTicks(1));
        }

        var findings = _findings.Values.ToList();

        // One device instance at two addresses: at the same time (duplicate) or one after the other (moved).
        foreach (var (instance, where) in _iAm.Where(i => i.Value.Count > 1))
        {
            var spans = where.OrderBy(w => w.Value.First).ToList();
            var overlap = spans.Zip(spans.Skip(1)).Any(x => x.Second.Value.First <= x.First.Value.Last);
            findings.Add(overlap
                ? new IpFinding(FindingSeverity.Problem, "duplicate-instance", $"Device instance {instance} answers from {string.Join(" and ", spans.Select(s => s.Key))}.", instance.ToString(CultureInfo.InvariantCulture), spans[0].Value.First, spans.Sum(s => s.Value.Count))
                : new IpFinding(FindingSeverity.Info, "device-moved", $"Device {instance} moved: {string.Join(" → ", spans.Select(s => s.Key))}.", instance.ToString(CultureInfo.InvariantCulture), spans[1].Value.First));
        }

        // One address announcing two instances.
        foreach (var g in _iAm.SelectMany(i => i.Value.Keys.Select(a => (Address: a, Instance: i.Key))).GroupBy(x => x.Address).Where(g => g.Count() > 1))
        {
            findings.Add(new IpFinding(FindingSeverity.Problem, "address-conflict", $"{g.Key} announces device instances {string.Join(" and ", g.Select(x => x.Instance).Order())}.", g.Key));
        }

        foreach (var d in _devices.Values.Where(d => d.Timeouts > 0 && d.Timeouts * 5 >= d.RequestsReceived))
        {
            findings.Add(new IpFinding(FindingSeverity.Warning, "timeouts", $"{d.Address} left {d.Timeouts} of {d.RequestsReceived} requests unanswered.", d.Address, null, d.Timeouts));
        }

        var minutes = Math.Max((_last - _first)?.TotalMinutes ?? 0, 1.0 / 60);
        return new IpAnalysisReport(
            _packets,
            _bacnet,
            _malformed,
            _first,
            _last,
            [.. findings.OrderByDescending(f => f.Severity).ThenBy(f => f.First ?? DateTime.MaxValue)],
            [.. _devices.Values.OrderByDescending(d => d.RequestsReceived + d.RequestsSent + d.Broadcasts)],
            [.. _broadcasters.OrderByDescending(b => b.Value.Count).Select(b => (b.Key, b.Value.Count, b.Value.Count / minutes))],
            [.. _transactions],
            _services.OrderByDescending(s => s.Value).ToDictionary(s => s.Key, s => s.Value));
    }
}
