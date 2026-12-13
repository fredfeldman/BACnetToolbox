using System.Diagnostics;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Mstp;

/// <summary>What the generated bus looks like, and which faults to seed into it.</summary>
public sealed record MstpTrafficOptions
{
    public int BaudRate { get; init; } = 38400;

    public IReadOnlyList<byte> Masters { get; init; } = [1, 2, 3, 5];

    public IReadOnlyList<byte> Slaves { get; init; } = [];

    public byte MaxMaster { get; init; } = 127;

    public int MaxInfoFrames { get; init; } = 1;

    /// <summary>Token passes between Poll-For-Master frames [135 §9.5.3, Npoll].</summary>
    public int NPoll { get; init; } = 50;

    /// <summary>Chance that a node with the token sends a confirmed request.</summary>
    public double RequestProbability { get; init; } = 0.3;

    /// <summary>Chance that a node with the token broadcasts an unconfirmed I-Am.</summary>
    public double BroadcastProbability { get; init; } = 0.02;

    public TimeSpan Duration { get; init; } = TimeSpan.FromSeconds(10);

    public int Seed { get; init; } = 1;

    /// <summary>Frames sent by this node get a flipped bit with <see cref="NoiseProbability"/>.</summary>
    public byte? NoisyNode { get; init; }

    public double NoiseProbability { get; init; } = 0.1;

    /// <summary>Two devices share this MAC: sometimes both pass the token on (to different successors).</summary>
    public byte? DuplicateMac { get; init; }

    public double DuplicateProbability { get; init; } = 0.2;

    /// <summary>This master misses tokens with <see cref="MissProbability"/>, so it drops out and is re-polled.</summary>
    public byte? FlakyNode { get; init; }

    public double MissProbability { get; init; } = 0.3;

    /// <summary>At these times the token holder goes silent and the ring must regenerate the token.</summary>
    public IReadOnlyList<TimeSpan> LostTokenAt { get; init; } = [];

    /// <summary>This node answers confirmed requests after <see cref="SlowReplyDelay"/> instead of a few ms.</summary>
    public byte? SlowReplier { get; init; }

    public TimeSpan SlowReplyDelay { get; init; } = TimeSpan.FromMilliseconds(400);
}

/// <summary>A frame put on the simulated wire. Timestamps are Stopwatch ticks from 0.</summary>
public sealed record GeneratedFrame(byte[] Octets, long Start, long End, byte Sender, bool Corrupted);

/// <summary>
/// Generates realistic MS/TP traffic for a token ring, octet-exact and with timing that follows [135 §9]:
/// token passing, Poll-For-Master sweeps of the gap after each master, confirmed requests with replies,
/// broadcasts, and optional faults. Used to test the analyzer and to make sample captures.
/// </summary>
public sealed class MstpTrafficGenerator
{
    private const double TusageTimeoutMs = 20;
    private const double TnoTokenMs = 500;
    private const double TslotMs = 10;

    private readonly MstpTrafficOptions _o;
    private readonly Random _random;
    private readonly long _octet;
    private readonly long _turnaround;
    private readonly List<GeneratedFrame> _frames = [];
    private readonly SortedSet<byte> _masters;
    private readonly Dictionary<byte, byte> _next = [];
    private readonly Dictionary<byte, byte> _pollStation = [];
    private readonly Dictionary<byte, int> _tokenCount = [];
    private readonly Queue<TimeSpan> _lostTokens;
    private long _now;
    private byte _invokeId;
    private bool _twinPending;

    private MstpTrafficGenerator(MstpTrafficOptions options)
    {
        _o = options;
        _random = new Random(options.Seed);
        _octet = MstpReceiver.OctetTicksFor(options.BaudRate);
        _turnaround = _octet * 4; // 40 bit times
        _masters = new SortedSet<byte>(options.Masters);
        if (_masters.Count == 0)
        {
            throw new ArgumentException("At least one master is needed.", nameof(options));
        }

        foreach (var m in _masters)
        {
            _next[m] = _masters.GetViewBetween((byte)(m + 1), 255).Min is var after && after != 0 && after > m ? after : _masters.Min;
            _pollStation[m] = m;
            _tokenCount[m] = 0;
        }

        _lostTokens = new Queue<TimeSpan>(options.LostTokenAt.Order());
    }

    public static IReadOnlyList<GeneratedFrame> Generate(MstpTrafficOptions options) => [.. Stream(options)];

    /// <summary>
    /// The same traffic produced lazily, one token turn at a time. With <see cref="MstpTrafficOptions.Duration"/>
    /// set to <see cref="Timeout.InfiniteTimeSpan"/> it never ends (a simulated bus for live capture).
    /// </summary>
    public static IEnumerable<GeneratedFrame> Stream(MstpTrafficOptions options)
    {
        var g = new MstpTrafficGenerator(options);
        var holder = g._masters.Min;
        while (g._now < g.DurationTicks)
        {
            holder = g.Step(holder);
            foreach (var f in g._frames)
            {
                yield return f;
            }

            g._frames.Clear();
        }
    }

    /// <summary>
    /// The wire as a serial driver would deliver it: octets grouped into chunks of up to
    /// <paramref name="chunkSize"/>, stamped when the chunk's last octet arrived plus up to
    /// <paramref name="latency"/> of random delivery delay (as a USB adapter adds).
    /// </summary>
    public static IEnumerable<(byte[] Octets, long Timestamp)> ToChunks(IEnumerable<GeneratedFrame> frames, int baudRate, int chunkSize = 1, TimeSpan latency = default, int seed = 1)
    {
        var random = new Random(seed);
        var octet = MstpReceiver.OctetTicksFor(baudRate);
        var latencyTicks = (long)(latency.TotalSeconds * Stopwatch.Frequency);
        var pending = new List<byte>();
        long lastArrival = 0;
        long lastStamp = 0;
        foreach (var f in frames)
        {
            for (var i = 0; i < f.Octets.Length; i++)
            {
                var arrival = f.Start + ((i + 1) * octet);
                if (pending.Count > 0 && (pending.Count >= chunkSize || arrival - lastArrival > octet * 2))
                {
                    yield return Flush();
                }

                pending.Add(f.Octets[i]);
                lastArrival = arrival;
            }
        }

        if (pending.Count > 0)
        {
            yield return Flush();
        }

        (byte[], long) Flush()
        {
            var stamp = Math.Max(lastStamp, lastArrival + (latencyTicks == 0 ? 0 : random.NextInt64(latencyTicks)));
            lastStamp = stamp;
            var chunk = pending.ToArray();
            pending.Clear();
            return (chunk, stamp);
        }
    }

    private static long Ms(double ms) => (long)(ms * Stopwatch.Frequency / 1000);

    private long DurationTicks => _o.Duration == Timeout.InfiniteTimeSpan || _o.Duration.TotalSeconds * Stopwatch.Frequency >= long.MaxValue
        ? long.MaxValue
        : (long)(_o.Duration.TotalSeconds * Stopwatch.Frequency);

    /// <summary>One turn: the holder uses the token and passes it on (or a scheduled token loss). Returns the next holder.</summary>
    private byte Step(byte holder)
    {
        if (_lostTokens.TryPeek(out var at) && _now >= (long)(at.TotalSeconds * Stopwatch.Frequency))
        {
            _lostTokens.Dequeue();
            return RegenerateToken();
        }

        UseToken(holder);
        return PassToken(holder);
    }

    private void UseToken(byte holder)
    {
        // Tusage_delay: start within 15 ms of getting the token; real nodes take a few ms.
        _now += Ms(0.5 + (_random.NextDouble() * 3));
        for (var i = 0; i < _o.MaxInfoFrames; i++)
        {
            if (_random.NextDouble() < _o.BroadcastProbability)
            {
                var iam = new UnconfirmedRequestPdu(UnconfirmedService.IAm)
                {
                    ServiceData = ServiceCodec.Encode(new IAm(new ObjectIdentifier(ObjectType.Device, 100000u + holder), 480, Segmentation.NoSegmentation, 260)),
                };
                Send(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, MstpFrame.BroadcastAddress, holder, new Npdu { Payload = iam.Encode() }.Encode()));
                continue;
            }

            if (_random.NextDouble() >= _o.RequestProbability)
            {
                continue;
            }

            var targets = _masters.Concat(_o.Slaves).Where(m => m != holder).ToArray();
            if (targets.Length == 0)
            {
                return;
            }

            var target = targets[_random.Next(targets.Length)];
            var invoke = _invokeId++;
            var obj = new ObjectIdentifier(ObjectType.AnalogInput, (uint)_random.Next(1, 40));
            var request = new ConfirmedRequestPdu(false, false, false, 0, 3, invoke, null, null, ConfirmedService.ReadProperty)
            {
                ServiceData = ServiceCodec.Encode(new ReadPropertyRequest(obj, PropertyIdentifier.PresentValue)),
            };
            Send(new MstpFrame(MstpFrameType.BacnetDataExpectingReply, target, holder, new Npdu { ExpectingReply = true, Payload = request.Encode() }.Encode()));

            _now += target == _o.SlowReplier ? Ms(_o.SlowReplyDelay.TotalMilliseconds) : Ms(1 + (_random.NextDouble() * 8));
            var ack = new ComplexAckPdu(false, false, invoke, null, null, ConfirmedService.ReadProperty)
            {
                ServiceData = ServiceCodec.Encode(new ReadPropertyAck(obj, PropertyIdentifier.PresentValue, null, [BacnetValue.Real((float)(_random.NextDouble() * 100))])),
            };
            Send(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, holder, target, new Npdu { Payload = ack.Encode() }.Encode()));
        }
    }

    private byte PassToken(byte holder)
    {
        _tokenCount[holder]++;
        if (_tokenCount[holder] % _o.NPoll == 0 && PollGap(holder) is { } found)
        {
            _next[holder] = found;
        }

        var next = _next[holder];
        Send(new MstpFrame(MstpFrameType.Token, next, holder, ReadOnlyMemory<byte>.Empty));
        if (_twinPending && holder == _o.DuplicateMac)
        {
            // The other device with this MAC believes in a different successor and passes the token too.
            _twinPending = false;
            var others = _masters.Where(m => m != holder && m != next).ToArray();
            if (others.Length > 0)
            {
                _now += Ms(0.3);
                Send(new MstpFrame(MstpFrameType.Token, others[_random.Next(others.Length)], holder, ReadOnlyMemory<byte>.Empty));
            }
        }

        if (next == _o.FlakyNode && _random.NextDouble() < _o.MissProbability)
        {
            // Missed: wait Tusage_timeout, retry once [Nretry_token = 1]; then find a new successor.
            _now += Ms(TusageTimeoutMs);
            Send(new MstpFrame(MstpFrameType.Token, next, holder, ReadOnlyMemory<byte>.Empty));
            if (_random.NextDouble() < _o.MissProbability)
            {
                _now += Ms(TusageTimeoutMs);
                next = FindNewSuccessor(holder, next);
                _next[holder] = next;
                Send(new MstpFrame(MstpFrameType.Token, next, holder, ReadOnlyMemory<byte>.Empty));
            }
        }

        if (next == _o.DuplicateMac && _random.NextDouble() < _o.DuplicateProbability)
        {
            _twinPending = true;
        }

        return next;
    }

    /// <summary>Poll the next address in the gap between <paramref name="holder"/> and its successor.</summary>
    private byte? PollGap(byte holder)
    {
        var next = _next[holder];
        var modulus = _o.MaxMaster + 1;
        var station = (byte)((_pollStation[holder] + 1) % modulus);
        if (station == next || station == holder)
        {
            station = (byte)((holder + 1) % modulus);
            if (station == next)
            {
                return null; // no gap to poll
            }
        }

        _pollStation[holder] = station;
        Send(new MstpFrame(MstpFrameType.PollForMaster, station, holder, ReadOnlyMemory<byte>.Empty));
        if (_masters.Contains(station))
        {
            _now += Ms(0.5 + _random.NextDouble());
            Send(new MstpFrame(MstpFrameType.ReplyToPollForMaster, holder, station, ReadOnlyMemory<byte>.Empty));
            _pollStation[holder] = holder;
            return station;
        }

        _now += Ms(TusageTimeoutMs);
        return null;
    }

    /// <summary>Poll addresses after the lost successor until a master answers.</summary>
    private byte FindNewSuccessor(byte holder, byte lost)
    {
        var modulus = _o.MaxMaster + 1;
        for (var a = (lost + 1) % modulus; a != holder; a = (a + 1) % modulus)
        {
            var station = (byte)a;
            Send(new MstpFrame(MstpFrameType.PollForMaster, station, holder, ReadOnlyMemory<byte>.Empty));
            if (_masters.Contains(station) && station != lost)
            {
                _now += Ms(0.5 + _random.NextDouble());
                Send(new MstpFrame(MstpFrameType.ReplyToPollForMaster, holder, station, ReadOnlyMemory<byte>.Empty));
                _pollStation[holder] = (byte)((lost + _o.MaxMaster) % (_o.MaxMaster + 1)); // next poll is the lost node itself
                return station;
            }

            _now += Ms(TusageTimeoutMs);
        }

        return holder;
    }

    /// <summary>
    /// The holder stopped. After Tno_token + Tslot × TS the lowest master claims the token, polls upward
    /// until a master answers, and passes the token to it [135 §9.5.6, NO_TOKEN].
    /// </summary>
    private byte RegenerateToken()
    {
        var lowest = _masters.Min;
        _now += Ms(TnoTokenMs + (TslotMs * lowest));
        var modulus = _o.MaxMaster + 1;
        for (var a = (lowest + 1) % modulus; a != lowest; a = (a + 1) % modulus)
        {
            var station = (byte)a;
            Send(new MstpFrame(MstpFrameType.PollForMaster, station, lowest, ReadOnlyMemory<byte>.Empty));
            if (_masters.Contains(station))
            {
                _now += Ms(0.5 + _random.NextDouble());
                Send(new MstpFrame(MstpFrameType.ReplyToPollForMaster, lowest, station, ReadOnlyMemory<byte>.Empty));
                _next[lowest] = station;
                Send(new MstpFrame(MstpFrameType.Token, station, lowest, ReadOnlyMemory<byte>.Empty));
                return station;
            }

            _now += Ms(TusageTimeoutMs);
        }

        return lowest;
    }

    private void Send(MstpFrame frame)
    {
        var octets = frame.Encode();
        var corrupted = false;
        if (frame.Source == _o.NoisyNode && _random.NextDouble() < _o.NoiseProbability)
        {
            // Flip one bit after the preamble, as a reflection or ground shift would.
            var at = 2 + _random.Next(octets.Length - 2);
            octets[at] ^= (byte)(1 << _random.Next(8));
            corrupted = true;
        }

        var start = _now + _turnaround + Ms(_random.NextDouble() * 0.3);
        var end = start + (octets.Length * _octet);
        _frames.Add(new GeneratedFrame(octets, start, end, frame.Source, corrupted));
        _now = end;
    }
}
