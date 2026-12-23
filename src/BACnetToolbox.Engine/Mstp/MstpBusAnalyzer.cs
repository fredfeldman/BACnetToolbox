using System.Globalization;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Engine.Mstp;

/// <summary>MS/TP timing parameters the analyzer checks against [135 §9.5.3].</summary>
public static class MstpTiming
{
    /// <summary>A node must start sending within this time of getting the token or a PFM.</summary>
    public const double TusageDelayMs = 15;

    /// <summary>How long a node waits for the next station to start using the token or answer a PFM.</summary>
    public const double TusageTimeoutMs = 20;

    /// <summary>A node must answer a Data-Expecting-Reply (or postpone) within this time.</summary>
    public const double TreplyDelayMs = 250;

    /// <summary>Silence after which the token is considered lost.</summary>
    public const double TnoTokenMs = 500;

    /// <summary>Minimum silence before a node may transmit after the previous frame.</summary>
    public const int TturnaroundBits = 40;
}

/// <summary>Running min/mean/max of a timing in milliseconds, with the samples kept for percentiles and histograms.</summary>
public sealed class TimingStats
{
    private const int MaxSamples = 200_000;
    private readonly List<double> _samples = [];
    private double _sum;

    public int Count { get; private set; }

    public double Min { get; private set; } = double.MaxValue;

    public double Max { get; private set; }

    public double Mean => Count == 0 ? 0 : _sum / Count;

    public IReadOnlyList<double> Samples => _samples;

    public void Add(double ms)
    {
        Count++;
        _sum += ms;
        Min = Math.Min(Min, ms);
        Max = Math.Max(Max, ms);
        if (_samples.Count < MaxSamples)
        {
            _samples.Add(ms);
        }
    }

    public double Percentile(double p)
    {
        if (_samples.Count == 0)
        {
            return 0;
        }

        var sorted = _samples.Order().ToArray();
        return sorted[Math.Clamp((int)Math.Ceiling(p / 100 * sorted.Length) - 1, 0, sorted.Length - 1)];
    }

    public override string ToString() => Count == 0
        ? "—"
        : string.Create(CultureInfo.InvariantCulture, $"min {Min:0.0} / avg {Mean:0.0} / p95 {Percentile(95):0.0} / max {Max:0.0} ms (n={Count})");
}

public enum MstpNodeRole
{
    Unknown,
    Master,
    Slave,
}

/// <summary>Everything the analyzer has learned about one MAC address.</summary>
public sealed class MstpNodeStats(byte mac)
{
    public byte Mac { get; } = mac;

    public MstpNodeRole Role { get; internal set; }

    public int FramesSent { get; internal set; }

    public long OctetsSent { get; internal set; }

    public int TokensSent { get; internal set; }

    public int TokensReceived { get; internal set; }

    /// <summary>Tokens passed to this node that it did not use (the sender passed it again or moved on).</summary>
    public int MissedTokens { get; internal set; }

    public int PollsSent { get; internal set; }

    public int TimesPolled { get; internal set; }

    public int PollReplies { get; internal set; }

    public int RequestsSent { get; internal set; }

    public int RepliesSent { get; internal set; }

    public int RepliesPostponed { get; internal set; }

    public int RequestsUnanswered { get; internal set; }

    public int LateReplies { get; internal set; }

    public int Retries { get; internal set; }

    public int Broadcasts { get; internal set; }

    /// <summary>Data CRC errors in frames whose header (and so source) was good.</summary>
    public int DataCrcErrors { get; internal set; }

    /// <summary>Broken frames, noise and UART errors seen when this node was the one expected to transmit.</summary>
    public int ErrorsOnItsTurn { get; internal set; }

    public int DropOuts { get; internal set; }

    public byte? HighestPolled { get; internal set; }

    public TimingStats UsageDelay { get; } = new();

    public TimingStats TokenHold { get; } = new();

    public TimingStats TokenLoop { get; } = new();

    public TimingStats ReplyLatency { get; } = new();

    public TimingStats PollReplyLatency { get; } = new();

    /// <summary>Reply latency of this node by service it answered.</summary>
    public Dictionary<string, TimingStats> ServiceLatency { get; } = [];
}

/// <summary>Something worth showing on a timeline.</summary>
public sealed record MstpEvent(long Timestamp, string Kind, string Text, byte? Node = null);

/// <summary>
/// A Data-Expecting-Reply frame and what came back: ok, error …, reject …, abort …, postponed (the answer comes later,
/// when the node holds the token) or unanswered. <paramref name="Timestamp"/> is the start of the request.
/// </summary>
public sealed record MstpTransaction(long Timestamp, byte Client, byte Server, string Service, string Outcome, double? LatencyMs, bool Retry);

/// <summary>A hint with its kind (node-errors, lost-token, duplicate-mac …), the node it is about, and how often it was seen.</summary>
public sealed record MstpFinding(FindingSeverity Severity, string Kind, string Text, byte? Node = null, long Count = 1);

/// <summary>A snapshot of what the analyzer has found.</summary>
public sealed record MstpBusReport
{
    public required int BaudRate { get; init; }

    public required TimestampSource TimestampSource { get; init; }

    public required double DurationSeconds { get; init; }

    public required long Octets { get; init; }

    public required long NoiseOctets { get; init; }

    public required int ValidFrames { get; init; }

    public required IReadOnlyDictionary<MstpFrameType, int> FramesByType { get; init; }

    public required int HeaderCrcErrors { get; init; }

    public required int DataCrcErrors { get; init; }

    public required int TruncatedFrames { get; init; }

    public required int TooLongFrames { get; init; }

    public required int LineErrors { get; init; }

    /// <summary>Share of the time the line carried octets.</summary>
    public required double Utilisation { get; init; }

    /// <summary>Token order, starting at the lowest master.</summary>
    public required IReadOnlyList<byte> Ring { get; init; }

    public required int RingChanges { get; init; }

    public required TimingStats TokenLoop { get; init; }

    public required int LostTokens { get; init; }

    public required byte? HighestMaster { get; init; }

    public required byte? HighestPolled { get; init; }

    public required byte? SuggestedMaxMaster { get; init; }

    /// <summary>Share of the time spent waiting on Poll-For-Master frames nobody answered.</summary>
    public required double PollOverhead { get; init; }

    public required IReadOnlyList<MstpNodeStats> Nodes { get; init; }

    public required IReadOnlyList<MstpEvent> Events { get; init; }

    public required IReadOnlyList<MstpFinding> Findings { get; init; }

    /// <summary>The findings' texts.</summary>
    public IReadOnlyList<string> Hints => [.. Findings.Select(f => f.Text)];

    /// <summary>True when timestamps are precise enough to check sub-20 ms timings (turnaround, usage delay).</summary>
    public bool FineTiming => TimestampSource != TimestampSource.SerialDriver;
}

/// <summary>
/// Passive MS/TP bus analysis: token ring map and changes, token loop time, per-node usage and reply timing,
/// Poll-For-Master sweep and Max_Master advice, lost tokens, duplicate-MAC suspicion, error attribution,
/// utilisation, and plain-language hints. Feed it frames, noise and line errors in time order.
/// </summary>
public sealed class MstpBusAnalyzer
{
    private const int MaxEvents = 2000;
    private readonly int _baud;
    private readonly TimestampSource _source;
    private readonly long _octetTicks;
    private readonly Dictionary<byte, MstpNodeStats> _nodes = [];
    private readonly Dictionary<MstpFrameType, int> _byType = [];
    private readonly Dictionary<byte, byte> _successor = [];
    private readonly Dictionary<byte, long> _tokenReceivedAt = [];
    private readonly Dictionary<byte, long> _lastTokenSentAt = [];
    private readonly Dictionary<byte, (byte Destination, long At)> _lastTokenFrom = [];
    private readonly HashSet<byte> _pollingSinceToken = [];
    private readonly List<MstpEvent> _events = [];
    private readonly TimingStats _tokenLoop = new();

    private long _first = -1;
    private long _lastEnd = -1;
    private long _busyTicks;
    private long _pollWaitTicks;
    private long _octets;
    private long _noiseOctets;
    private int _valid;
    private int _headerErrors;
    private int _dataErrors;
    private int _truncated;
    private int _tooLong;
    private int _lineErrors;
    private int _ringChanges;
    private int _lostTokens;

    private byte? _holder;
    private byte? _expected;
    private MstpCapturedFrame? _pendingToken;
    private bool _holderUsedToken;
    private (MstpCapturedFrame Frame, int Replies)? _pendingPoll;
    private (MstpCapturedFrame Frame, string Service, bool Retry)? _pendingRequest;
    private MstpCapturedFrame? _lastRequest;

    public MstpBusAnalyzer(int baudRate, TimestampSource source)
    {
        _baud = baudRate;
        _source = source;
        _octetTicks = MstpReceiver.OctetTicksFor(baudRate);
    }

    public event Action<MstpEvent>? EventRaised;

    /// <summary>A request got its reply, or another node spoke instead.</summary>
    public event Action<MstpTransaction>? TransactionClosed;

    private static double Ms(long ticks) => CaptureClock.Milliseconds(ticks);

    private MstpNodeStats Node(byte mac)
    {
        if (!_nodes.TryGetValue(mac, out var n))
        {
            n = new MstpNodeStats(mac);
            _nodes[mac] = n;
        }

        return n;
    }

    private void Raise(long at, string kind, string text, byte? node = null)
    {
        var e = new MstpEvent(at, kind, text, node);
        if (_events.Count < MaxEvents)
        {
            _events.Add(e);
        }

        EventRaised?.Invoke(e);
    }

    private void Activity(long start, long end, int octets)
    {
        if (_first < 0)
        {
            _first = start;
        }

        // Silence longer than Tno_token means the token was lost; the next sender regenerates it.
        if (_lastEnd >= 0 && Ms(start - _lastEnd) > MstpTiming.TnoTokenMs)
        {
            _lostTokens++;
            Raise(start, "lost-token", string.Create(CultureInfo.InvariantCulture, $"{Ms(start - _lastEnd):0} ms of silence: token lost"));
            _holder = null;
            _expected = null;
            _pendingToken = null;
            _pendingPoll = null;
            _pendingRequest = null;
            _tokenReceivedAt.Clear();
            _lastTokenSentAt.Clear();
            _lastTokenFrom.Clear();
        }

        _busyTicks += Math.Max(0, end - Math.Max(start, _lastEnd));
        _lastEnd = Math.Max(_lastEnd, end);
        _octets += octets;
    }

    public void OnNoise(MstpNoise noise)
    {
        Activity(noise.Start, noise.End, noise.Octets.Length);
        _noiseOctets += noise.Octets.Length;
        if (_expected is { } who)
        {
            Node(who).ErrorsOnItsTurn++;
        }
    }

    public void OnLineErrors(SerialLineErrors errors, long timestamp)
    {
        if (errors == SerialLineErrors.None)
        {
            return;
        }

        _lineErrors++;
        if (_expected is { } who)
        {
            Node(who).ErrorsOnItsTurn++;
        }

        Raise(timestamp, "line-error", $"UART reported {errors}", _expected);
    }

    public void OnFrame(MstpCapturedFrame f)
    {
        Activity(f.Start, f.End, f.Raw.Length);
        switch (f.Status)
        {
            case MstpFrameStatus.Ok:
                _valid++;
                OnValidFrame(f, f.Frame!);
                return;
            case MstpFrameStatus.BadHeaderCrc:
                _headerErrors++;
                break;
            case MstpFrameStatus.BadDataCrc:
                _dataErrors++;
                Node(f.Frame!.Source).DataCrcErrors++;
                break;
            case MstpFrameStatus.Truncated:
                _truncated++;
                break;
            case MstpFrameStatus.TooLong:
                _tooLong++;
                break;
        }

        var blame = f.Status == MstpFrameStatus.BadDataCrc ? f.Frame!.Source : _expected;
        if (blame is { } b)
        {
            Node(b).ErrorsOnItsTurn++;
            if (_pendingToken?.Frame!.Destination == b)
            {
                // Probably the holder's own frame, damaged: it did use the token (delay not measurable).
                _holderUsedToken = true;
            }
        }
    }

    private void OnValidFrame(MstpCapturedFrame cf, MstpFrame f)
    {
        _byType[f.FrameType] = _byType.GetValueOrDefault(f.FrameType) + 1;
        var src = Node(f.Source);
        src.FramesSent++;
        src.OctetsSent += cf.Raw.Length;

        if (f.FrameType == MstpFrameType.Token && IsForkedToken(cf, f))
        {
            // A second device with the same MAC passed the token too. Report it, but keep following the
            // first token so the ring map and missed-token counts are not thrown off.
            src.TokensSent++;
            Raise(cf.End, "duplicate-mac", $"node {f.Source} passed the token to {_lastTokenFrom[f.Source].Destination} and then to {f.Destination} without getting it back: two devices may share MAC {f.Source}", f.Source);
            return;
        }

        ClosePendingPoll(cf, f);
        ClosePendingRequest(cf, f);
        CheckTokenUse(cf, f);

        switch (f.FrameType)
        {
            case MstpFrameType.Token:
                OnToken(cf, f, src);
                _expected = f.Destination;
                break;

            case MstpFrameType.PollForMaster:
                src.Role = MstpNodeRole.Master;
                src.PollsSent++;
                Node(f.Destination).TimesPolled++;
                src.HighestPolled = (byte)Math.Max(src.HighestPolled ?? 0, f.Destination);
                _pollingSinceToken.Add(f.Source);
                _pendingPoll = (cf, 0);
                _expected = IsKnownSender(f.Destination) ? f.Destination : f.Source;
                break;

            case MstpFrameType.ReplyToPollForMaster:
                src.Role = MstpNodeRole.Master;
                _expected = f.Destination;
                break;

            case MstpFrameType.BacnetDataExpectingReply or MstpFrameType.BacnetExtendedDataExpectingReply:
                src.RequestsSent++;
                OnRequest(cf, f, src);
                _expected = f.Destination;
                break;

            case MstpFrameType.TestRequest:
                _expected = f.Destination;
                break;

            default:
                if (f.IsBroadcast)
                {
                    src.Broadcasts++;
                }

                _expected = f.IsBroadcast || f.Destination != _holder ? f.Source : f.Destination;
                break;
        }
    }

    private void CheckTokenUse(MstpCapturedFrame cf, MstpFrame f)
    {
        if (_pendingToken is not { } token)
        {
            return;
        }

        var to = token.Frame!.Destination;
        if (f.Source == to)
        {
            if (!_holderUsedToken)
            {
                _holderUsedToken = true;
                Node(to).UsageDelay.Add(Ms(cf.Start - token.End));
                if (Ms(cf.Start - token.End) > MstpTiming.TusageDelayMs && FineTiming)
                {
                    Raise(cf.Start, "slow-token-use", string.Create(CultureInfo.InvariantCulture, $"node {to} took {Ms(cf.Start - token.End):0.0} ms to use the token (Tusage_delay {MstpTiming.TusageDelayMs} ms)"), to);
                }
            }

            return;
        }

        if (!_holderUsedToken)
        {
            // Someone else spoke first: the token was not taken.
            Node(to).MissedTokens++;
            _pendingToken = null;
        }
    }

    private bool FineTiming => _source != TimestampSource.SerialDriver;

    /// <summary>
    /// Duplicate MAC: one address passing the token again, to a different successor, soon after, without
    /// receiving it in between and without a successor search (Poll-For-Master) to explain it.
    /// </summary>
    private bool IsForkedToken(MstpCapturedFrame cf, MstpFrame f) =>
        _lastTokenFrom.TryGetValue(f.Source, out var previous)
        && !_tokenReceivedAt.ContainsKey(f.Source)
        && previous.Destination != f.Destination
        && !_pollingSinceToken.Contains(f.Source)
        && Ms(cf.End - previous.At) < MstpTiming.TusageTimeoutMs * 2;

    private bool IsKnownSender(byte mac) => _nodes.TryGetValue(mac, out var n) && n.FramesSent > 0;

    private void OnToken(MstpCapturedFrame cf, MstpFrame f, MstpNodeStats src)
    {
        src.Role = MstpNodeRole.Master;
        src.TokensSent++;
        var dst = Node(f.Destination);
        dst.TokensReceived++;

        if (_tokenReceivedAt.Remove(f.Source, out var received))
        {
            src.TokenHold.Add(Ms(cf.End - received));
        }

        if (_lastTokenSentAt.TryGetValue(f.Source, out var lastSent))
        {
            var loop = Ms(cf.End - lastSent);
            src.TokenLoop.Add(loop);
            _tokenLoop.Add(loop);
        }

        _lastTokenSentAt[f.Source] = cf.End;
        _lastTokenFrom[f.Source] = (f.Destination, cf.End);
        _pollingSinceToken.Remove(f.Source);

        if (_successor.TryGetValue(f.Source, out var oldNext) && oldNext != f.Destination)
        {
            _ringChanges++;
            var modulus = 128;
            int Distance(byte to) => ((to - f.Source) % modulus + modulus) % modulus;
            if (Distance(f.Destination) > Distance(oldNext))
            {
                Node(oldNext).DropOuts++;
                Raise(cf.End, "ring-change", $"node {f.Source} now passes the token to {f.Destination}: node {oldNext} dropped out of the ring", oldNext);
            }
            else
            {
                Raise(cf.End, "ring-change", $"node {f.Destination} joined the ring after node {f.Source}", f.Destination);
            }
        }

        _successor[f.Source] = f.Destination;
        _tokenReceivedAt[f.Destination] = cf.End;
        _holder = f.Destination;
        _pendingToken = cf;
        _holderUsedToken = false;
    }

    private void ClosePendingPoll(MstpCapturedFrame cf, MstpFrame f)
    {
        if (_pendingPoll is not { } poll)
        {
            return;
        }

        var pfm = poll.Frame.Frame!;
        if (f.FrameType == MstpFrameType.ReplyToPollForMaster && f.Source == pfm.Destination && f.Destination == pfm.Source)
        {
            var replier = Node(f.Source);
            replier.PollReplies++;
            replier.PollReplyLatency.Add(Ms(cf.Start - poll.Frame.End));
            if (poll.Replies == 1)
            {
                Raise(cf.End, "duplicate-mac", $"two replies to one Poll-For-Master for node {f.Source}: two devices may share that MAC", f.Source);
            }

            _pendingPoll = (poll.Frame, poll.Replies + 1);
            return;
        }

        if (poll.Replies == 0)
        {
            _pollWaitTicks += cf.Start - poll.Frame.End;
        }

        _pendingPoll = null;
    }

    private void OnRequest(MstpCapturedFrame cf, MstpFrame f, MstpNodeStats src)
    {
        var retry = false;
        if (_lastRequest is { } last && last.Frame!.Source == f.Source && last.Frame.Destination == f.Destination
            && last.Frame.Data.Span.SequenceEqual(f.Data.Span) && Ms(cf.Start - last.End) < 2000 && _pendingRequest is null)
        {
            src.Retries++;
            retry = true;
        }

        _lastRequest = cf;
        _pendingRequest = (cf, ServiceName(f.Data), retry);
    }

    private void ClosePendingRequest(MstpCapturedFrame cf, MstpFrame f)
    {
        if (_pendingRequest is not { } pending)
        {
            return;
        }

        var request = pending.Frame.Frame!;
        var answered = f.Source == request.Destination && (f.Destination == request.Source || f.FrameType == MstpFrameType.ReplyPostponed);
        if (answered)
        {
            var replier = Node(f.Source);
            var latency = Ms(cf.Start - pending.Frame.End);
            if (f.FrameType == MstpFrameType.ReplyPostponed)
            {
                replier.RepliesPostponed++;
            }
            else
            {
                replier.RepliesSent++;
                if (replier.Role == MstpNodeRole.Unknown)
                {
                    replier.Role = MstpNodeRole.Slave;
                }
            }

            replier.ReplyLatency.Add(latency);
            if (!replier.ServiceLatency.TryGetValue(pending.Service, out var s))
            {
                s = new TimingStats();
                replier.ServiceLatency[pending.Service] = s;
            }

            s.Add(latency);
            if (latency > MstpTiming.TreplyDelayMs)
            {
                replier.LateReplies++;
                Raise(cf.Start, "late-reply", string.Create(CultureInfo.InvariantCulture, $"node {f.Source} answered {pending.Service} after {latency:0} ms (Treply_delay {MstpTiming.TreplyDelayMs} ms)"), f.Source);
            }
        }
        else
        {
            Node(request.Destination).RequestsUnanswered++;
        }

        if (TransactionClosed is { } closed)
        {
            var outcome = !answered ? "unanswered" : f.FrameType == MstpFrameType.ReplyPostponed ? "postponed" : Outcome(f.Data);
            closed(new MstpTransaction(pending.Frame.Start, request.Source, request.Destination, pending.Service, outcome, answered ? Ms(cf.Start - pending.Frame.End) : null, pending.Retry));
        }

        _pendingRequest = null;
    }

    /// <summary>"read-property" etc. from a Data-Expecting-Reply frame's NPDU, or "?" when it does not decode.</summary>
    public static string ServiceName(ReadOnlyMemory<byte> npdu)
    {
        var n = Npdu.Decode(npdu);
        if (!n.Success)
        {
            return "?";
        }

        if (n.Value!.IsNetworkMessage)
        {
            return n.Value.MessageType is { } t ? BacnetNames.Of(t) : "network-message";
        }

        var a = Apdu.Decode(n.Value.Payload);
        return a.Success ? ServiceRegistry.Describe(a.Value!) : "?";
    }

    /// <summary>"ok", "error object:unknown-object", "reject …" or "abort …" from a reply's NPDU.</summary>
    private static string Outcome(ReadOnlyMemory<byte> npdu)
    {
        var n = Npdu.Decode(npdu);
        if (!n.Success || n.Value!.IsNetworkMessage)
        {
            return n.Success ? "ok" : "?";
        }

        var a = Apdu.Decode(n.Value.Payload);
        return !a.Success ? "?" : a.Value switch
        {
            ErrorPdu e => "error " + (ServiceCodec.Decode<BacnetError>(e.ServiceData).Value is { } be ? $"{BacnetNames.Of(be.Class)}:{BacnetNames.Of(be.Code)}" : "?"),
            RejectPdu r => "reject " + BacnetNames.Of(r.Reason),
            AbortPdu b => "abort " + BacnetNames.Of(b.Reason),
            _ => "ok",
        };
    }

    /// <summary>The token order, following each master's last successor from the lowest master.</summary>
    private List<byte> Ring()
    {
        var ring = new List<byte>();
        if (_successor.Count == 0)
        {
            return ring;
        }

        var start = _successor.Keys.Min();
        var at = start;
        while (!ring.Contains(at))
        {
            ring.Add(at);
            if (!_successor.TryGetValue(at, out var next))
            {
                break;
            }

            at = next;
        }

        return ring;
    }

    public MstpBusReport Report()
    {
        var duration = _first < 0 ? 0 : Ms(_lastEnd - _first) / 1000;
        var masters = _nodes.Values.Where(n => n.Role == MstpNodeRole.Master).Select(n => n.Mac).ToList();
        byte? highestMaster = masters.Count == 0 ? null : masters.Max();
        var polled = _nodes.Values.Where(n => n.HighestPolled is not null).Select(n => n.HighestPolled!.Value).ToList();
        byte? highestPolled = polled.Count == 0 ? null : polled.Max();
        byte? suggested = highestMaster is { } hm && highestPolled is { } hp && hp > hm + 1 ? hm : null;
        // Addresses that were only polled (nobody there) are not nodes.
        var nodes = _nodes.Values.Where(n => n.FramesSent > 0 || n.ErrorsOnItsTurn > 0 || n.MissedTokens > 0).OrderBy(n => n.Mac).ToList();
        var report = new MstpBusReport
        {
            BaudRate = _baud,
            TimestampSource = _source,
            DurationSeconds = duration,
            Octets = _octets,
            NoiseOctets = _noiseOctets,
            ValidFrames = _valid,
            FramesByType = new Dictionary<MstpFrameType, int>(_byType),
            HeaderCrcErrors = _headerErrors,
            DataCrcErrors = _dataErrors,
            TruncatedFrames = _truncated,
            TooLongFrames = _tooLong,
            LineErrors = _lineErrors,
            Utilisation = duration <= 0 ? 0 : Ms(_busyTicks) / 1000 / duration,
            Ring = Ring(),
            RingChanges = _ringChanges,
            TokenLoop = _tokenLoop,
            LostTokens = _lostTokens,
            HighestMaster = highestMaster,
            HighestPolled = highestPolled,
            SuggestedMaxMaster = suggested,
            PollOverhead = duration <= 0 ? 0 : Ms(_pollWaitTicks) / 1000 / duration,
            Nodes = nodes,
            Events = [.. _events],
            Findings = [],
        };
        return report with { Findings = Find(report) };
    }

    private static List<MstpFinding> Find(MstpBusReport r)
    {
        var hints = new List<MstpFinding>();
        void Add(FindingSeverity severity, string kind, string text, byte? node = null, long count = 1) => hints.Add(new MstpFinding(severity, kind, text, node, count));
        var errors = r.HeaderCrcErrors + r.DataCrcErrors + r.TruncatedFrames + r.TooLongFrames + r.LineErrors;
        var totalBlamed = r.Nodes.Sum(n => n.ErrorsOnItsTurn);
        foreach (var n in r.Nodes.Where(n => n.ErrorsOnItsTurn >= 3 && n.ErrorsOnItsTurn * 2 >= totalBlamed))
        {
            Add(FindingSeverity.Problem, "node-errors", $"Errors cluster on node {n.Mac}'s turn ({n.ErrorsOnItsTurn} of {totalBlamed}). Check that node's wiring: A/B polarity, termination (120 Ω at the two ends only), bias, and shield/common reference [TIA-485].", n.Mac, n.ErrorsOnItsTurn);
        }

        if (errors > 0 && hints.Count == 0 && totalBlamed > 0)
        {
            Add(FindingSeverity.Warning, "broken-frames", $"{errors} broken frames spread across nodes: suspect the segment as a whole (missing or extra termination, no bias, cable too long for {r.BaudRate} baud, star wiring).", null, errors);
        }

        if (r.Octets > 200 && r.NoiseOctets * 50 > r.Octets)
        {
            Add(FindingSeverity.Warning, "noise", string.Create(CultureInfo.InvariantCulture, $"{100.0 * r.NoiseOctets / r.Octets:0.#}% of octets are outside any frame: wrong baud rate, a floating line (no bias) or reflections."), null, r.NoiseOctets);
        }

        foreach (var n in r.Nodes.Where(n => n.TimesPolled >= 5 && n.PollReplies > 0 && n.PollReplies * 5 < n.TimesPolled * 4))
        {
            Add(FindingSeverity.Warning, "poll-replies", $"Node {n.Mac} answers only {n.PollReplies} of {n.TimesPolled} Poll-For-Master frames: marginal signal, a baud mismatch, or a node that is busy or resetting.", n.Mac, n.TimesPolled - n.PollReplies);
        }

        foreach (var n in r.Nodes.Where(n => n.MissedTokens >= 3 || n.DropOuts >= 2))
        {
            var what = string.Join(" and ", new[] { n.MissedTokens > 0 ? $"missed {n.MissedTokens} tokens" : null, n.DropOuts > 0 ? $"dropped out of the ring {n.DropOuts} times" : null }.Where(x => x is not null));
            Add(FindingSeverity.Warning, "missed-tokens", $"Node {n.Mac} {what}: check its power and wiring, and whether it resets.", n.Mac, n.MissedTokens + n.DropOuts);
        }

        if (r.SuggestedMaxMaster is { } s)
        {
            Add(FindingSeverity.Info, "max-master", string.Create(CultureInfo.InvariantCulture, $"Masters poll up to address {r.HighestPolled} but the highest master is {r.HighestMaster}. Setting Max_Master to {s} on every master (plus room for planned devices) cuts the {100 * r.PollOverhead:0.#}% of bus time spent polling empty addresses."));
        }

        var duplicates = r.Events.Where(e => e.Kind == "duplicate-mac").Select(e => e.Node).Distinct().ToList();
        foreach (var d in duplicates)
        {
            Add(FindingSeverity.Problem, "duplicate-mac", $"Two devices probably share MAC {d}: the token forks or a poll gets two replies. Find both and readdress one.", d, r.Events.Count(e => e.Kind == "duplicate-mac" && e.Node == d));
        }

        if (r.LostTokens > 0)
        {
            Add(FindingSeverity.Problem, "lost-token", $"The token was lost {r.LostTokens} time(s): a node reset or crashed while holding it, or the line dropped out. Check the events around each loss.", null, r.LostTokens);
        }

        foreach (var n in r.Nodes.Where(n => n.LateReplies > 0))
        {
            Add(FindingSeverity.Warning, "late-reply", string.Create(CultureInfo.InvariantCulture, $"Node {n.Mac} replied late {n.LateReplies} time(s) (max {n.ReplyLatency.Max:0} ms, limit {MstpTiming.TreplyDelayMs} ms). Clients will time out; the device should send Reply-Postponed instead."), n.Mac, n.LateReplies);
        }

        foreach (var n in r.Nodes.Where(n => n.RequestsUnanswered >= 3))
        {
            Add(FindingSeverity.Warning, "unanswered", $"{n.RequestsUnanswered} requests to node {n.Mac} got no reply.", n.Mac, n.RequestsUnanswered);
        }

        if (r.Utilisation > 0.6)
        {
            Add(FindingSeverity.Warning, "busy-bus", string.Create(CultureInfo.InvariantCulture, $"The bus is busy {100 * r.Utilisation:0}% of the time. Reduce polling/COV traffic, raise the baud rate, or split the trunk."));
        }

        if (!r.FineTiming)
        {
            Add(FindingSeverity.Info, "coarse-timing", "Timestamps come from the serial driver (USB adds 1–16 ms jitter): times under about 20 ms (usage delay, turnaround) are approximate.");
        }

        return hints;
    }
}
