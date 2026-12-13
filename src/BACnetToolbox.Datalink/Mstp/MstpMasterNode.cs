namespace BACnetToolbox.Datalink.Mstp;

/// <summary>Settings of an MS/TP master node. Times are the [135 §9.5.3] parameters.</summary>
public sealed record MstpNodeOptions
{
    /// <summary>This station's MAC address (TS): 0–127 for a master, 0–254 for a slave.</summary>
    public byte Mac { get; init; } = 3;

    /// <summary>Highest master address polled (Nmax_master), up to 127.</summary>
    public byte MaxMaster { get; init; } = 127;

    /// <summary>Frames sent per token (Nmax_info_frames).</summary>
    public byte MaxInfoFrames { get; init; } = 1;

    /// <summary>Used to work out how long our own frames take on the wire.</summary>
    public int BaudRate { get; init; } = 38400;

    /// <summary>Tusage_timeout: how long to wait for the next station to use the token or answer a poll (20–100 ms).</summary>
    public TimeSpan UsageTimeout { get; init; } = TimeSpan.FromMilliseconds(50);

    /// <summary>
    /// Treply_timeout: how long to wait for a reply to Data-Expecting-Reply or Test-Request (255–300 ms).
    /// The maximum, because slow nodes (e.g. YABE's) answer after ~265 ms.
    /// </summary>
    public TimeSpan ReplyTimeout { get; init; } = TimeSpan.FromMilliseconds(300);

    /// <summary>Tno_token: silence after which the token is considered lost.</summary>
    public TimeSpan NoToken { get; init; } = TimeSpan.FromMilliseconds(500);

    /// <summary>Tslot: per-address delay before generating a new token.</summary>
    public TimeSpan Slot { get; init; } = TimeSpan.FromMilliseconds(10);

    /// <summary>
    /// How long to wait for the layer above to queue the reply to a Data-Expecting-Reply before answering
    /// Reply-Postponed instead (must stay under Treply_delay, 250 ms). Zero postpones at once, as a router does.
    /// </summary>
    public TimeSpan ReplyDelay { get; init; } = TimeSpan.FromMilliseconds(200);

    /// <summary>
    /// Slave node [135 §9.5.7]: never holds the token and never sends unless answering a Data-Expecting-Reply or
    /// Test-Request addressed to it, within <see cref="ReplyDelay"/> (a slave cannot postpone). Anything else
    /// queued is dropped.
    /// </summary>
    public bool Slave { get; init; }

    /// <summary>
    /// Low-impact master: stays out of the token ring while it has nothing to send (ignores tokens and polls to
    /// its address, never regenerates a lost token), joins when it has frames queued (answering the next poll, or
    /// generating the token if the line is silent), and leaves again after <see cref="LeaveAfter"/> with nothing
    /// queued. Requests addressed to it are still answered at any time.
    /// </summary>
    public bool LowImpact { get; init; }

    /// <summary>With <see cref="LowImpact"/>: how long the queue must stay empty before leaving the ring.</summary>
    public TimeSpan LeaveAfter { get; init; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// What joining the line costs the other stations, in plain words (for a warning before starting).
    /// </summary>
    public string DescribeImpact()
    {
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        var bit = 1000.0 / BaudRate;

        // A token is 8 octets of 10 bits, plus the 40-bit turnaround before the next station may send.
        var tokenMs = ((MstpFrame.HeaderLength * 10) + 40) * bit;
        if (Slave)
        {
            return string.Create(inv, $"Slave at MAC {Mac}: never holds the token and only speaks when asked; adds nothing to the token loop. Unsolicited frames (Who-Is, I-Am, reads of other devices) cannot be sent.");
        }

        var leave = UsageTimeout * 2;
        if (LowImpact)
        {
            return string.Create(inv, $"Low-impact master at MAC {Mac}: out of the ring while idle. While in it, each token loop grows by about {tokenMs:0.0} ms (one token at {BaudRate} bit/s) plus our own frames. Joining waits for a poll of MAC {Mac} (maintenance polls visit one free address every {MstpMasterNode.Npoll} tokens). Leaving after {LeaveAfter.TotalSeconds:0.#} s idle costs our predecessor one token retry (about {leave.TotalMilliseconds:0} ms) and a poll for its new successor.");
        }

        return string.Create(inv, $"Master at MAC {Mac}: joins the token ring for as long as it runs. Each token loop grows by about {tokenMs:0.0} ms (one token at {BaudRate} bit/s) plus our own frames and our maintenance polls of free addresses up to {MaxMaster}.");
    }

    public void Validate()
    {
        if (Slave && LowImpact)
        {
            throw new ArgumentException("A node is either a slave or a low-impact master, not both.");
        }

        if (Slave)
        {
            if (Mac > 254)
            {
                throw new ArgumentException($"A slave's MAC ({Mac}) must be 0–254.");
            }

            return;
        }

        if (MaxMaster > 127 || Mac > MaxMaster)
        {
            throw new ArgumentException($"A master's MAC ({Mac}) must be 0–{MaxMaster} and Max_Master at most 127.");
        }

        if (MaxInfoFrames == 0)
        {
            throw new ArgumentException("Max_Info_Frames must be at least 1.");
        }
    }
}

/// <summary>
/// Faults an MS/TP node can be told to commit (fault injection). Token faults act in the node; the
/// frame faults are applied by the port to the NPDU-carrying frames it sends, every Nth one (0: never).
/// </summary>
public sealed record MstpFaults
{
    /// <summary>Keep the token after using it and fall silent: the others must regenerate it after Tno_token.</summary>
    public bool DropToken { get; init; }

    /// <summary>Pass the token to this station instead of the real next station.</summary>
    public byte? PassTokenTo { get; init; }

    /// <summary>Sit on a received token this long before using it (over 50 ms breaks Tusage_timeout).</summary>
    public TimeSpan HoldToken { get; init; }

    /// <summary>Answer every Data-Expecting-Reply with Reply-Postponed, and send the reply on our token.</summary>
    public bool AlwaysPostpone { get; init; }

    /// <summary>Corrupt the header CRC of every Nth data frame we send.</summary>
    public int BadHeaderCrcEvery { get; init; }

    /// <summary>Corrupt the data CRC of every Nth data frame we send.</summary>
    public int BadDataCrcEvery { get; init; }

    /// <summary>Cut every Nth data frame short.</summary>
    public int TruncateEvery { get; init; }

    public bool Any => DropToken || PassTokenTo is not null || HoldToken > TimeSpan.Zero || AlwaysPostpone
        || BadHeaderCrcEvery > 0 || BadDataCrcEvery > 0 || TruncateEvery > 0;

    public override string ToString()
    {
        var parts = new List<string>();
        if (DropToken)
        {
            parts.Add("drop-token");
        }

        if (PassTokenTo is { } to)
        {
            parts.Add($"pass-token={to}");
        }

        if (HoldToken > TimeSpan.Zero)
        {
            parts.Add($"hold-token={HoldToken.TotalMilliseconds:0}");
        }

        if (AlwaysPostpone)
        {
            parts.Add("postpone");
        }

        if (BadHeaderCrcEvery > 0)
        {
            parts.Add($"bad-header-crc={BadHeaderCrcEvery}");
        }

        if (BadDataCrcEvery > 0)
        {
            parts.Add($"bad-data-crc={BadDataCrcEvery}");
        }

        if (TruncateEvery > 0)
        {
            parts.Add($"truncate={TruncateEvery}");
        }

        return parts.Count == 0 ? "none" : string.Join(' ', parts);
    }

    /// <summary>Parse words like <c>drop-token</c>, <c>pass-token=5</c>, <c>hold-token=120</c>, <c>postpone</c>, <c>bad-header-crc=10</c>, <c>bad-data-crc=10</c>, <c>truncate=10</c>.</summary>
    public static MstpFaults Parse(IEnumerable<string> words)
    {
        var f = new MstpFaults();
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        foreach (var word in words.SelectMany(w => w.Split([' ', ','], StringSplitOptions.RemoveEmptyEntries)))
        {
            var eq = word.IndexOf('=', StringComparison.Ordinal);
            var key = (eq < 0 ? word : word[..eq]).ToLowerInvariant();
            var value = eq < 0 ? "" : word[(eq + 1)..];
            f = key switch
            {
                "drop-token" => f with { DropToken = true },
                "pass-token" => f with { PassTokenTo = byte.Parse(value, inv) },
                "hold-token" => f with { HoldToken = TimeSpan.FromMilliseconds(double.Parse(value, inv)) },
                "postpone" => f with { AlwaysPostpone = true },
                "bad-header-crc" => f with { BadHeaderCrcEvery = int.Parse(value.Length == 0 ? "1" : value, inv) },
                "bad-data-crc" => f with { BadDataCrcEvery = int.Parse(value.Length == 0 ? "1" : value, inv) },
                "truncate" => f with { TruncateEvery = int.Parse(value.Length == 0 ? "1" : value, inv) },
                _ => throw new FormatException($"Unknown MS/TP fault '{word}'. Use drop-token, pass-token=MAC, hold-token=MS, postpone, bad-header-crc=N, bad-data-crc=N, truncate=N."),
            };
        }

        return f;
    }
}

public enum MstpMasterState
{
    Initialize,
    Idle,
    UseToken,
    WaitForReply,
    DoneWithToken,
    PassToken,
    NoToken,
    PollForMaster,
    AnswerDataRequest,

    /// <summary>Not in [135 §9]: sitting on the token because of <see cref="MstpFaults.HoldToken"/>.</summary>
    HoldingToken,
}

/// <summary>
/// The master node state machine of [135 §9.5.6], without I/O: the owner feeds it received frames, line
/// activity and the time, and sends whatever it raises on <see cref="Transmit"/>. Not thread-safe: call it
/// from one thread. Times are any monotonic clock as <see cref="TimeSpan"/>.
/// </summary>
public sealed class MstpMasterNode
{
    public const int Npoll = 50;
    public const int NretryToken = 1;
    public const int NminOctets = 4;

    private readonly MstpNodeOptions _o;
    private readonly LinkedList<MstpFrame> _queue = new();
    private TimeSpan _silenceStart;
    private int _eventCount;
    private int _frameCount;
    private int _retryCount;
    private int _tokenCount;
    private byte _replyFrom;
    private byte _answerTo;
    private MstpFrameType _answerType;
    private ReadOnlyMemory<byte> _answerData;
    private TimeSpan _answerSince;
    private TimeSpan _holdSince;
    private TimeSpan _lastBusy;

    public MstpMasterNode(MstpNodeOptions options)
    {
        options.Validate();
        _o = options;
        Ts = options.Mac;
    }

    /// <summary>This station.</summary>
    public byte Ts { get; }

    /// <summary>Next station: who we pass the token to (equals <see cref="Ts"/> while unknown).</summary>
    public byte NextStation { get; private set; }

    /// <summary>Poll station: the last address polled for a master.</summary>
    public byte PollStation { get; private set; }

    public bool SoleMaster { get; private set; }

    public MstpMasterState State { get; private set; } = MstpMasterState.Initialize;

    public int QueueLength => _queue.Count;

    public long TokensReceived { get; private set; }

    public long FramesSent { get; private set; }

    public long ReplyTimeouts { get; private set; }

    public long RepliesPostponed { get; private set; }

    /// <summary>Slave: requests we could not answer within the reply delay.</summary>
    public long RepliesMissed { get; private set; }

    /// <summary>Slave: frames the layer above queued that a slave may not send (dropped).</summary>
    public long FramesDropped { get; private set; }

    /// <summary>Low-impact: tokens and polls to our address we let pass because we had nothing to send.</summary>
    public long TokensDeclined { get; private set; }

    /// <summary>Whether this node takes part in the token ring (always for a plain master, never for a slave).</summary>
    public bool InRing { get; private set; }

    public bool IsSlave => _o.Slave;

    public bool IsLowImpact => _o.LowImpact;

    /// <summary>Faults to commit (fault injection). Can be changed while running.</summary>
    public MstpFaults Faults { get; set; } = new();

    /// <summary>A frame to put on the line now.</summary>
    public event Action<MstpFrame>? Transmit;

    /// <summary>An NPDU-carrying frame for us (or broadcast). Reply to a Data-Expecting-Reply by <see cref="Enqueue"/>.</summary>
    public event Action<MstpFrame>? Received;

    /// <summary>The answer to a Test-Request we sent.</summary>
    public event Action<MstpFrame>? TestResponse;

    /// <summary>Notable events in plain words (token lost, new successor, sole master, …).</summary>
    public event Action<string>? Log;

    public TimeSpan Silence(TimeSpan now) => now > _silenceStart ? now - _silenceStart : TimeSpan.Zero;

    public void Start(TimeSpan now)
    {
        NextStation = Ts;
        PollStation = Ts;
        _tokenCount = Npoll;
        SoleMaster = false;
        _eventCount = 0;
        _silenceStart = now;
        _lastBusy = now;
        InRing = !_o.Slave && !_o.LowImpact;
        State = MstpMasterState.Idle;
    }

    /// <summary>Queue a frame to send when we hold the token (its source is set to this station).</summary>
    public void Enqueue(MstpFrame frame)
    {
        if (_o.Slave && !(State == MstpMasterState.AnswerDataRequest && _answerType != MstpFrameType.TestRequest
            && frame.Destination == _answerTo
            && frame.FrameType is MstpFrameType.BacnetDataNotExpectingReply or MstpFrameType.BacnetExtendedDataNotExpectingReply))
        {
            // A slave only speaks to answer the request in hand.
            FramesDropped++;
            Log?.Invoke($"Slave: dropped {frame.FrameType} to {frame.Destination} (a slave cannot initiate)");
            return;
        }

        _queue.AddLast(frame with { Source = Ts });
    }

    /// <summary>Slave or low-impact master out of the ring with nothing to send: never generates a token.</summary>
    private bool StaysQuiet => _o.Slave || (_o.LowImpact && !InRing && _queue.Count == 0);

    /// <summary>Octets are arriving (part of a frame or not): restarts the silence timer.</summary>
    public void LineActivity(TimeSpan now)
    {
        if (now > _silenceStart)
        {
            _silenceStart = now;
        }
    }

    /// <summary>Octets that formed no valid frame (noise, bad CRC, truncated frame).</summary>
    public void InvalidOctets(int count, TimeSpan now, bool wasFrame)
    {
        LineActivity(now);
        _eventCount += count;
        if (!wasFrame)
        {
            return;
        }

        switch (State)
        {
            case MstpMasterState.WaitForReply:
                State = MstpMasterState.DoneWithToken;
                Advance(now);
                break;
            case MstpMasterState.PollForMaster:
                PollTimedOut(now);
                break;
            case MstpMasterState.PassToken or MstpMasterState.NoToken when _eventCount > NminOctets:
                State = MstpMasterState.Idle;
                break;
        }
    }

    /// <summary>A valid frame from another station.</summary>
    public void FrameReceived(MstpFrame frame, int octets, TimeSpan now)
    {
        LineActivity(now);
        _eventCount += octets;
        switch (State)
        {
            case MstpMasterState.Idle:
                Idle(frame, now);
                break;

            case MstpMasterState.WaitForReply:
                if (frame.Destination == Ts && frame.Source == _replyFrom
                    && frame.FrameType is MstpFrameType.BacnetDataNotExpectingReply or MstpFrameType.BacnetExtendedDataNotExpectingReply or MstpFrameType.TestResponse)
                {
                    Deliver(frame);
                    State = MstpMasterState.DoneWithToken;
                }
                else if (frame.Destination == Ts && frame.FrameType == MstpFrameType.ReplyPostponed)
                {
                    State = MstpMasterState.DoneWithToken;
                }
                else
                {
                    Log?.Invoke($"Unexpected {frame} while waiting for a reply from {_replyFrom}");
                    State = MstpMasterState.Idle;
                    Idle(frame, now);
                    return;
                }

                Advance(now);
                break;

            case MstpMasterState.PollForMaster:
                if (frame.Destination == Ts && frame.FrameType == MstpFrameType.ReplyToPollForMaster)
                {
                    SoleMaster = false;
                    if (NextStation != frame.Source)
                    {
                        Log?.Invoke($"Next station is now {frame.Source}");
                    }

                    NextStation = frame.Source;
                    _eventCount = 0;
                    Send(MstpFrameType.Token, NextStation, now);
                    PollStation = Ts;
                    _tokenCount = 0;
                    _retryCount = 0;
                    State = MstpMasterState.PassToken;
                }
                else
                {
                    State = MstpMasterState.Idle;
                    Idle(frame, now);
                }

                break;

            case MstpMasterState.PassToken:
            case MstpMasterState.NoToken:
                // A valid frame (8+ octets) means another station is active: listen, and handle the frame there.
                State = MstpMasterState.Idle;
                Idle(frame, now);
                break;

            case MstpMasterState.AnswerDataRequest:
                // The requester gave up on us (or a frame crossed): stop answering.
                State = MstpMasterState.Idle;
                Idle(frame, now);
                break;
        }
    }

    /// <summary>Run the timers. Call often (every millisecond or two) and after queueing frames.</summary>
    public void Tick(TimeSpan now)
    {
        var silence = Silence(now);
        switch (State)
        {
            case MstpMasterState.Idle:
                if (silence >= _o.NoToken && !StaysQuiet)
                {
                    _eventCount = 0;
                    State = MstpMasterState.NoToken;
                    Tick(now);
                }

                break;

            case MstpMasterState.NoToken:
                if (silence >= _o.NoToken + (_o.Slot * Ts))
                {
                    Log?.Invoke(InRing ? "Token lost: generating a new one" : "Line silent: generating a token to send our frames");
                    InRing = true;
                    _lastBusy = now;
                    PollStation = Next(Ts);
                    Send(MstpFrameType.PollForMaster, PollStation, now);
                    NextStation = Ts;
                    _tokenCount = 0;
                    _retryCount = 0;
                    _eventCount = 0;
                    State = MstpMasterState.PollForMaster;
                }

                break;

            case MstpMasterState.WaitForReply:
                if (silence >= _o.ReplyTimeout)
                {
                    ReplyTimeouts++;
                    Log?.Invoke($"No reply from {_replyFrom} within {_o.ReplyTimeout.TotalMilliseconds:0} ms");
                    _frameCount = _o.MaxInfoFrames;
                    State = MstpMasterState.DoneWithToken;
                    Advance(now);
                }

                break;

            case MstpMasterState.PassToken:
                if (silence <= _o.UsageTimeout)
                {
                    if (_eventCount > NminOctets)
                    {
                        State = MstpMasterState.Idle;
                    }
                }
                else if (_retryCount < NretryToken)
                {
                    _retryCount++;
                    Send(MstpFrameType.Token, NextStation, now);
                    _eventCount = 0;
                }
                else
                {
                    Log?.Invoke($"Station {NextStation} did not take the token: looking for a new successor");
                    PollStation = Next(NextStation);
                    Send(MstpFrameType.PollForMaster, PollStation, now);
                    NextStation = Ts;
                    _retryCount = 0;
                    _tokenCount = 0;
                    _eventCount = 0;
                    State = MstpMasterState.PollForMaster;
                }

                break;

            case MstpMasterState.PollForMaster:
                if (silence >= _o.UsageTimeout)
                {
                    PollTimedOut(now);
                }

                break;

            case MstpMasterState.AnswerDataRequest:
                Answer(now);
                break;

            case MstpMasterState.HoldingToken:
                if (now - _holdSince >= Faults.HoldToken)
                {
                    State = MstpMasterState.UseToken;
                    Advance(now);
                }

                break;
        }
    }

    private void Idle(MstpFrame f, TimeSpan now)
    {
        var forUs = f.Destination == Ts;
        if (!forUs && !f.IsBroadcast)
        {
            return;
        }

        switch (f.FrameType)
        {
            case MstpFrameType.Token or MstpFrameType.PollForMaster when forUs && _o.Slave:
                break;

            case MstpFrameType.Token or MstpFrameType.PollForMaster when forUs && _o.LowImpact && !InRing && _queue.Count == 0:
                TokensDeclined++;
                break;

            case MstpFrameType.Token when forUs:
                if (!InRing)
                {
                    Log?.Invoke($"Joining the token ring ({_queue.Count} frame(s) to send)");
                    InRing = true;
                    _lastBusy = now;
                }

                TokensReceived++;
                _frameCount = 0;
                SoleMaster = false;
                if (Faults.HoldToken > TimeSpan.Zero)
                {
                    _holdSince = now;
                    State = MstpMasterState.HoldingToken;
                    break;
                }

                State = MstpMasterState.UseToken;
                Advance(now);
                break;

            case MstpFrameType.PollForMaster when forUs:
                Send(MstpFrameType.ReplyToPollForMaster, f.Source, now);
                break;

            case MstpFrameType.BacnetDataNotExpectingReply or MstpFrameType.BacnetExtendedDataNotExpectingReply:
                Deliver(f);
                break;

            case MstpFrameType.TestResponse when forUs:
                Deliver(f);
                break;

            case MstpFrameType.BacnetDataExpectingReply or MstpFrameType.BacnetExtendedDataExpectingReply or MstpFrameType.TestRequest when forUs:
                State = MstpMasterState.AnswerDataRequest;
                _answerTo = f.Source;
                _answerType = f.FrameType;
                _answerData = f.Data;
                _answerSince = now;
                if (f.FrameType != MstpFrameType.TestRequest)
                {
                    Deliver(f);
                }

                Answer(now);
                break;
        }
    }

    private void Answer(TimeSpan now)
    {
        if (State != MstpMasterState.AnswerDataRequest)
        {
            return;
        }

        if (_answerType == MstpFrameType.TestRequest)
        {
            Transmit1(new MstpFrame(MstpFrameType.TestResponse, _answerTo, Ts, _answerData), now);
            State = MstpMasterState.Idle;
            return;
        }

        for (var n = Faults.AlwaysPostpone ? null : _queue.First; n is not null; n = n.Next)
        {
            if (n.Value.Destination == _answerTo && n.Value.FrameType is MstpFrameType.BacnetDataNotExpectingReply or MstpFrameType.BacnetExtendedDataNotExpectingReply)
            {
                _queue.Remove(n);
                Transmit1(n.Value, now);
                State = MstpMasterState.Idle;
                return;
            }
        }

        if (_o.Slave)
        {
            if (now - _answerSince >= _o.ReplyDelay)
            {
                // A slave cannot postpone: the requester times out and retries.
                RepliesMissed++;
                Log?.Invoke($"Slave: no reply ready for {_answerTo} within {_o.ReplyDelay.TotalMilliseconds:0} ms");
                State = MstpMasterState.Idle;
            }

            return;
        }

        if (now - _answerSince >= _o.ReplyDelay || Faults.AlwaysPostpone)
        {
            RepliesPostponed++;
            Send(MstpFrameType.ReplyPostponed, _answerTo, now);
            State = MstpMasterState.Idle;
        }
    }

    /// <summary>Run the states that decide at once (USE_TOKEN, DONE_WITH_TOKEN).</summary>
    private void Advance(TimeSpan now)
    {
        while (true)
        {
            switch (State)
            {
                case MstpMasterState.UseToken:
                    if (_queue.First is not { } first)
                    {
                        _frameCount = _o.MaxInfoFrames;
                        State = MstpMasterState.DoneWithToken;
                        continue;
                    }

                    _queue.RemoveFirst();
                    _lastBusy = now;
                    var frame = first.Value;
                    Transmit1(frame, now);
                    _frameCount++;
                    if (MstpFrame.ExpectsReply(frame.FrameType) && !frame.IsBroadcast)
                    {
                        _replyFrom = frame.Destination;
                        State = MstpMasterState.WaitForReply;
                        return;
                    }

                    State = MstpMasterState.DoneWithToken;
                    continue;

                case MstpMasterState.DoneWithToken:
                    DoneWithToken(now);
                    if (State is MstpMasterState.UseToken)
                    {
                        continue;
                    }

                    return;

                default:
                    return;
            }
        }
    }

    private void DoneWithToken(TimeSpan now)
    {
        if (_frameCount < _o.MaxInfoFrames)
        {
            State = MstpMasterState.UseToken;
        }
        else if (Faults.DropToken)
        {
            // Fault: keep the token and say nothing; the ring must recover by Tno_token.
            Log?.Invoke("Fault: dropping the token");
            _silenceStart = now;
            State = MstpMasterState.Idle;
        }
        else if (_o.LowImpact && _queue.Count == 0 && !SoleMaster && NextStation != Ts && now - _lastBusy >= _o.LeaveAfter)
        {
            // Nothing sent for a while: hand the token on one last time and stay out of the ring.
            Log?.Invoke($"Leaving the token ring after {_o.LeaveAfter.TotalSeconds:0.#} s with nothing to send");
            InRing = false;
            Send(MstpFrameType.Token, NextStation, now);
            _retryCount = 0;
            _eventCount = 0;
            State = MstpMasterState.PassToken;
        }
        else if (!SoleMaster && NextStation == Ts)
        {
            // Next station unknown: poll for one.
            PollStation = Next(Ts);
            Send(MstpFrameType.PollForMaster, PollStation, now);
            _retryCount = 0;
            State = MstpMasterState.PollForMaster;
        }
        else if (_tokenCount < Npoll - 1)
        {
            if (SoleMaster && NextStation != Next(Ts))
            {
                _frameCount = 0;
                _tokenCount++;
                State = MstpMasterState.UseToken;
            }
            else
            {
                _tokenCount++;
                Send(MstpFrameType.Token, NextStation, now);
                _retryCount = 0;
                _eventCount = 0;
                State = MstpMasterState.PassToken;
            }
        }
        else if (Next(PollStation) == NextStation)
        {
            if (!SoleMaster)
            {
                // Maintenance polling reached the next station: start over from TS next time.
                PollStation = Ts;
                Send(MstpFrameType.Token, NextStation, now);
                _retryCount = 0;
                _tokenCount = 1;
                _eventCount = 0;
                State = MstpMasterState.PassToken;
            }
            else
            {
                PollStation = Next(NextStation);
                Send(MstpFrameType.PollForMaster, PollStation, now);
                NextStation = Ts;
                _retryCount = 0;
                _tokenCount = 1;
                _eventCount = 0;
                State = MstpMasterState.PollForMaster;
            }
        }
        else
        {
            // Maintenance poll of the next address in the gap between us and the next station.
            PollStation = Next(PollStation);
            Send(MstpFrameType.PollForMaster, PollStation, now);
            _retryCount = 0;
            State = MstpMasterState.PollForMaster;
        }
    }

    private void PollTimedOut(TimeSpan now)
    {
        if (SoleMaster)
        {
            _frameCount = 0;
            State = MstpMasterState.UseToken;
            Advance(now);
        }
        else if (NextStation != Ts)
        {
            _eventCount = 0;
            Send(MstpFrameType.Token, NextStation, now);
            _retryCount = 0;
            State = MstpMasterState.PassToken;
        }
        else if (Next(PollStation) != Ts)
        {
            PollStation = Next(PollStation);
            Send(MstpFrameType.PollForMaster, PollStation, now);
            _retryCount = 0;
        }
        else
        {
            Log?.Invoke("No other master answered: sole master");
            SoleMaster = true;
            InRing = true;
            _frameCount = 0;
            State = MstpMasterState.UseToken;
            Advance(now);
        }
    }

    private void Deliver(MstpFrame f)
    {
        if (f.FrameType == MstpFrameType.TestResponse)
        {
            TestResponse?.Invoke(f);
        }
        else
        {
            Received?.Invoke(f);
        }
    }

    private byte Next(byte station) => (byte)((station + 1) % (_o.MaxMaster + 1));

    private void Send(MstpFrameType type, byte destination, TimeSpan now)
    {
        if (type == MstpFrameType.Token && Faults.PassTokenTo is { } wrong)
        {
            destination = wrong;
        }

        Transmit1(new MstpFrame(type, destination, Ts, ReadOnlyMemory<byte>.Empty), now);
    }

    private void Transmit1(MstpFrame frame, TimeSpan now)
    {
        FramesSent++;
        Transmit?.Invoke(frame);

        // The silence timer starts when our last octet has left: 10 bits per octet.
        var octets = MstpFrame.HeaderLength + (frame.Data.IsEmpty ? 0 : frame.Data.Length + 2);
        _silenceStart = now + TimeSpan.FromSeconds(octets * 10.0 / _o.BaudRate);
    }
}
