using BACnetToolbox.Datalink.Mstp;

namespace BACnetToolbox.Datalink.Tests;

/// <summary>
/// Several <see cref="MstpMasterNode"/>s on a simulated bus: a frame reaches the other nodes when its last
/// octet has crossed the wire, and the clock advances 1 ms at a time, so every run is deterministic.
/// </summary>
public sealed class MstpMasterNodeTests
{
    private sealed class Bus
    {
        private const int Baud = 38400;
        private readonly List<(TimeSpan At, MstpFrame Frame)> _inFlight = [];
        private TimeSpan _busyUntil;

        public Dictionary<byte, MstpMasterNode> Nodes { get; } = [];

        public List<(TimeSpan At, MstpFrame Frame)> Log { get; } = [];

        public HashSet<byte> Unplugged { get; } = [];

        public TimeSpan Now { get; private set; }

        public MstpMasterNode Add(byte mac, byte maxMaster = 10, byte maxInfoFrames = 1) =>
            Add(new MstpNodeOptions { Mac = mac, MaxMaster = maxMaster, MaxInfoFrames = maxInfoFrames });

        public MstpMasterNode Add(MstpNodeOptions options)
        {
            var mac = options.Mac;
            var node = new MstpMasterNode(options with { BaudRate = Baud });
            node.Transmit += f =>
            {
                if (Unplugged.Contains(mac))
                {
                    return;
                }

                var start = Now > _busyUntil ? Now : _busyUntil;
                _busyUntil = start + Wire(f);
                _inFlight.Add((_busyUntil, f));
                Log.Add((start, f));
            };
            Nodes[mac] = node;
            node.Start(Now);
            return node;
        }

        private static TimeSpan Wire(MstpFrame f) => TimeSpan.FromSeconds(f.Encode().Length * 10.0 / Baud);

        public void Run(TimeSpan duration)
        {
            var end = Now + duration;
            while (Now < end)
            {
                Now += TimeSpan.FromMilliseconds(1);
                var due = _inFlight.Where(x => x.At <= Now).ToList();
                foreach (var d in due)
                {
                    _inFlight.Remove(d);
                    foreach (var (mac, node) in Nodes)
                    {
                        if (mac != d.Frame.Source && !Unplugged.Contains(mac))
                        {
                            node.FrameReceived(d.Frame, d.Frame.Encode().Length, Now);
                        }
                    }
                }

                foreach (var (mac, node) in Nodes)
                {
                    if (!Unplugged.Contains(mac))
                    {
                        node.Tick(Now);
                    }
                }
            }
        }

        public IEnumerable<MstpFrame> TokensSince(TimeSpan t) => Log.Where(x => x.At >= t && x.Frame.FrameType == MstpFrameType.Token).Select(x => x.Frame);
    }

    private static MstpFrame Data(MstpFrameType type, byte to, params byte[] data) => new(type, to, 0, data);

    [Fact]
    public void Slave_never_takes_the_token_and_speaks_only_to_answer()
    {
        var bus = new Bus();
        var m1 = bus.Add(1);
        bus.Add(4);
        var slave = bus.Add(new MstpNodeOptions { Mac = 6, Slave = true });
        var answer = true;
        slave.Received += f =>
        {
            if (answer && f.FrameType == MstpFrameType.BacnetDataExpectingReply)
            {
                slave.Enqueue(Data(MstpFrameType.BacnetDataNotExpectingReply, f.Source, [0x30, .. f.Data.ToArray()]));
            }
        };
        var got = new List<MstpFrame>();
        m1.Received += got.Add;

        bus.Run(TimeSpan.FromSeconds(3));
        Assert.DoesNotContain(bus.Log, x => x.Frame.Source == 6);
        Assert.DoesNotContain(bus.TokensSince(TimeSpan.Zero), t => t.Destination == 6);
        Assert.False(slave.InRing);
        Assert.Contains(bus.Log, x => x.Frame.FrameType == MstpFrameType.PollForMaster && x.Frame.Destination == 6);

        // Asked, it answers at once on the requester's token.
        m1.Enqueue(Data(MstpFrameType.BacnetDataExpectingReply, 6, 1, 2, 3));
        bus.Run(TimeSpan.FromSeconds(1));
        var reply = Assert.Single(got);
        Assert.Equal(6, reply.Source);
        Assert.Equal(new byte[] { 0x30, 1, 2, 3 }, reply.Data.ToArray());

        // With no reply ready it stays silent (a slave cannot postpone) and the requester times out.
        answer = false;
        var before = bus.Log.Count;
        m1.Enqueue(Data(MstpFrameType.BacnetDataExpectingReply, 6, 4));
        bus.Run(TimeSpan.FromSeconds(1));
        Assert.DoesNotContain(bus.Log.Skip(before), x => x.Frame.Source == 6);
        Assert.Equal(1, slave.RepliesMissed);
        Assert.Equal(1, m1.ReplyTimeouts);
        Assert.Equal(0, slave.RepliesPostponed);

        // Anything unsolicited is dropped, not sent.
        slave.Enqueue(Data(MstpFrameType.BacnetDataNotExpectingReply, 255, 9));
        bus.Run(TimeSpan.FromSeconds(1));
        Assert.Equal(1, slave.FramesDropped);
        Assert.DoesNotContain(bus.Log.Skip(before), x => x.Frame.Source == 6);

        // Test-Request is answered too.
        m1.Enqueue(new MstpFrame(MstpFrameType.TestRequest, 6, 0, new byte[] { 7, 7 }));
        bus.Run(TimeSpan.FromSeconds(1));
        Assert.Contains(bus.Log, x => x.Frame.Source == 6 && x.Frame.FrameType == MstpFrameType.TestResponse);
    }

    [Fact]
    public void Slave_options_are_checked()
    {
        Assert.Null(Record.Exception(() => new MstpNodeOptions { Mac = 200, Slave = true }.Validate()));
        Assert.Throws<ArgumentException>(() => new MstpNodeOptions { Mac = 200 }.Validate());
        Assert.Throws<ArgumentException>(() => new MstpNodeOptions { Mac = 255, Slave = true }.Validate());
        Assert.Throws<ArgumentException>(() => new MstpNodeOptions { Mac = 3, Slave = true, LowImpact = true }.Validate());
        Assert.Contains("ms", new MstpNodeOptions { LowImpact = true }.DescribeImpact(), StringComparison.Ordinal);
    }

    [Fact]
    public void Low_impact_master_joins_to_send_and_leaves_when_idle()
    {
        var bus = new Bus();
        var m4 = bus.Add(4);
        var m7 = bus.Add(7);
        var low = bus.Add(new MstpNodeOptions { Mac = 2, MaxMaster = 10, LowImpact = true, LeaveAfter = TimeSpan.FromSeconds(1) });
        m4.Received += f =>
        {
            if (f.FrameType == MstpFrameType.BacnetDataExpectingReply)
            {
                m4.Enqueue(Data(MstpFrameType.BacnetDataNotExpectingReply, f.Source, f.Data.ToArray()));
            }
        };
        var got = new List<MstpFrame>();
        low.Received += got.Add;

        // Idle: polls to MAC 2 go unanswered, so the ring stays 4 and 7.
        bus.Run(TimeSpan.FromSeconds(4));
        Assert.DoesNotContain(bus.Log, x => x.Frame.Source == 2);
        Assert.False(low.InRing);
        Assert.True(low.TokensDeclined > 0);

        // With a request queued it answers the next poll, takes the token, and gets its reply.
        low.Enqueue(Data(MstpFrameType.BacnetDataExpectingReply, 4, 42));
        var joinedAt = bus.Now;
        bus.Run(TimeSpan.FromSeconds(4));
        Assert.Equal(new byte[] { 42 }, Assert.Single(got).Data.ToArray());
        Assert.True(low.TokensReceived > 0);
        Assert.Contains(bus.TokensSince(joinedAt), t => t.Destination == 2);

        // After LeaveAfter with nothing to send it passes the token on and leaves; the ring heals around it.
        bus.Run(TimeSpan.FromSeconds(3));
        Assert.False(low.InRing);
        var lastSecond = bus.Now - TimeSpan.FromSeconds(1);
        Assert.NotEmpty(bus.TokensSince(lastSecond));
        Assert.All(bus.TokensSince(lastSecond), t => Assert.Contains(t.Destination, new byte[] { 4, 7 }));
        Assert.DoesNotContain(bus.Log, x => x.At >= lastSecond && x.Frame.Source == 2);
        Assert.Equal(0, m4.ReplyTimeouts + m7.ReplyTimeouts);
    }

    [Fact]
    public void Low_impact_master_generates_the_token_on_a_silent_line_only_when_it_has_frames()
    {
        var bus = new Bus();
        var low = bus.Add(new MstpNodeOptions { Mac = 2, MaxMaster = 10, LowImpact = true, LeaveAfter = TimeSpan.FromSeconds(1) });
        var slave = bus.Add(new MstpNodeOptions { Mac = 20, Slave = true });
        slave.Received += f => slave.Enqueue(Data(MstpFrameType.BacnetDataNotExpectingReply, f.Source, 1));
        var got = new List<MstpFrame>();
        low.Received += got.Add;

        bus.Run(TimeSpan.FromSeconds(2));
        Assert.Empty(bus.Log);

        low.Enqueue(Data(MstpFrameType.BacnetDataExpectingReply, 20, 5));
        bus.Run(TimeSpan.FromSeconds(4));
        Assert.Single(got);
        Assert.True(low.SoleMaster);
    }

    [Fact]
    public void Three_masters_form_a_ring()
    {
        var bus = new Bus();
        bus.Add(0);
        bus.Add(3);
        bus.Add(7);
        bus.Run(TimeSpan.FromSeconds(3));

        Assert.Equal(3, bus.Nodes[0].NextStation);
        Assert.Equal(7, bus.Nodes[3].NextStation);
        Assert.Equal(0, bus.Nodes[7].NextStation);
        var tokens = bus.TokensSince(TimeSpan.FromSeconds(2)).ToList();
        Assert.Contains(tokens, t => t is { Source: 0, Destination: 3 });
        Assert.Contains(tokens, t => t is { Source: 3, Destination: 7 });
        Assert.Contains(tokens, t => t is { Source: 7, Destination: 0 });
        Assert.All(bus.Nodes.Values, n => Assert.False(n.SoleMaster));

        // Maintenance polling covers the gaps (1–2, 4–6, 8–10) without breaking the ring.
        var polled = bus.Log.Where(x => x.Frame.FrameType == MstpFrameType.PollForMaster).Select(x => x.Frame.Destination).ToHashSet();
        Assert.Superset(new HashSet<byte> { 1, 2, 4, 5, 6, 8, 9, 10 }, polled.Where(p => p is not (0 or 3 or 7)).ToHashSet());
    }

    [Fact]
    public void Fault_always_postpone_answers_reply_postponed_even_with_the_reply_queued()
    {
        var bus = new Bus();
        var client = bus.Add(1);
        var server = bus.Add(4);
        server.Faults = new MstpFaults { AlwaysPostpone = true };
        server.Received += f => server.Enqueue(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, f.Source, 4, new byte[] { 1, 0, 0x30, 9 }));
        var replies = new List<MstpFrame>();
        client.Received += replies.Add;
        bus.Run(TimeSpan.FromSeconds(1));

        client.Enqueue(new MstpFrame(MstpFrameType.BacnetDataExpectingReply, 4, 1, new byte[] { 1, 4, 0x00, 0x05, 9, 0x0C }));
        bus.Run(TimeSpan.FromMilliseconds(500));
        Assert.Equal(1, server.RepliesPostponed);
        Assert.Single(replies);
        var request = bus.Log.FindIndex(x => x.Frame.FrameType == MstpFrameType.BacnetDataExpectingReply);
        Assert.Equal(MstpFrameType.ReplyPostponed, bus.Log[request + 1].Frame.FrameType);
    }

    [Fact]
    public void Fault_pass_token_to_the_wrong_station_and_hold_token()
    {
        var bus = new Bus();
        bus.Add(0);
        var faulty = bus.Add(3);
        bus.Run(TimeSpan.FromSeconds(2));
        faulty.Faults = new MstpFaults { PassTokenTo = 9 };
        var from = TimeSpan.FromSeconds(2);
        bus.Run(TimeSpan.FromSeconds(1));
        Assert.Contains(bus.TokensSince(from), t => t is { Source: 3, Destination: 9 });
        Assert.DoesNotContain(bus.TokensSince(from), t => t is { Source: 3, Destination: 0 });

        faulty.Faults = new MstpFaults { HoldToken = TimeSpan.FromMilliseconds(80) };
        bus.Run(TimeSpan.FromSeconds(2));
        var since = TimeSpan.FromSeconds(4);
        var gaps = bus.Log.Where(x => x.At >= since).Zip(bus.Log.Where(x => x.At >= since).Skip(1))
            .Where(p => p.First.Frame is { FrameType: MstpFrameType.Token, Destination: 3 })
            .Select(p => (p.Second.At - p.First.At).TotalMilliseconds).ToList();
        Assert.NotEmpty(gaps);
        Assert.True(gaps.Max() >= 50, $"longest gap after a token to 3: {gaps.Max()} ms");
    }

    [Fact]
    public void Mstp_faults_parse_and_print()
    {
        var f = MstpFaults.Parse(["drop-token pass-token=5", "hold-token=120,postpone", "bad-header-crc=3 bad-data-crc truncate=10"]);
        Assert.Equal(new MstpFaults { DropToken = true, PassTokenTo = 5, HoldToken = TimeSpan.FromMilliseconds(120), AlwaysPostpone = true, BadHeaderCrcEvery = 3, BadDataCrcEvery = 1, TruncateEvery = 10 }, f);
        Assert.Equal("drop-token pass-token=5 hold-token=120 postpone bad-header-crc=3 bad-data-crc=1 truncate=10", f.ToString());
        Assert.False(new MstpFaults().Any);
        Assert.Throws<FormatException>(() => MstpFaults.Parse(["explode"]));
    }

    [Fact]
    public void A_lone_master_becomes_sole_master_and_still_sends()
    {
        var bus = new Bus();
        var node = bus.Add(5);
        bus.Run(TimeSpan.FromSeconds(2));
        Assert.True(node.SoleMaster);

        node.Enqueue(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, MstpFrame.BroadcastAddress, 5, new byte[] { 1, 0, 0x10, 8 }));
        bus.Run(TimeSpan.FromMilliseconds(200));
        Assert.Contains(bus.Log, x => x.Frame.FrameType == MstpFrameType.BacnetDataNotExpectingReply);
        Assert.Equal(0, node.QueueLength);
    }

    [Fact]
    public void Data_expecting_reply_is_answered_within_the_token_hold()
    {
        var bus = new Bus();
        var client = bus.Add(1);
        var server = bus.Add(4);
        server.Received += f => server.Enqueue(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, f.Source, 4, new byte[] { 1, 0, 0x30, 9 }));
        var replies = new List<MstpFrame>();
        client.Received += replies.Add;
        bus.Run(TimeSpan.FromSeconds(1));

        client.Enqueue(new MstpFrame(MstpFrameType.BacnetDataExpectingReply, 4, 1, new byte[] { 1, 4, 0x00, 0x05, 9, 0x0C }));
        bus.Run(TimeSpan.FromMilliseconds(500));
        var reply = Assert.Single(replies);
        Assert.Equal(4, reply.Source);
        Assert.Equal(0, server.RepliesPostponed);

        // The reply follows the request directly, not on the server's next token.
        var request = bus.Log.FindIndex(x => x.Frame.FrameType == MstpFrameType.BacnetDataExpectingReply);
        Assert.Equal(MstpFrameType.BacnetDataNotExpectingReply, bus.Log[request + 1].Frame.FrameType);
    }

    [Fact]
    public void No_reply_in_time_means_reply_postponed_then_the_reply_on_the_next_token()
    {
        var bus = new Bus();
        var client = bus.Add(1);
        var server = bus.Add(4);
        var replies = new List<MstpFrame>();
        client.Received += replies.Add;
        bus.Run(TimeSpan.FromSeconds(1));

        client.Enqueue(new MstpFrame(MstpFrameType.BacnetDataExpectingReply, 4, 1, new byte[] { 1, 4, 0x00, 0x05, 9, 0x0C }));
        bus.Run(TimeSpan.FromMilliseconds(400));
        Assert.Equal(1, server.RepliesPostponed);
        Assert.Contains(bus.Log, x => x.Frame is { FrameType: MstpFrameType.ReplyPostponed, Source: 4, Destination: 1 });

        server.Enqueue(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, 1, 4, new byte[] { 1, 0, 0x30, 9 }));
        bus.Run(TimeSpan.FromMilliseconds(300));
        Assert.Single(replies);
    }

    [Fact]
    public void Test_request_is_echoed()
    {
        var bus = new Bus();
        var a = bus.Add(2);
        bus.Add(9);
        var responses = new List<MstpFrame>();
        a.TestResponse += responses.Add;
        bus.Run(TimeSpan.FromSeconds(1));

        byte[] pattern = [0x55, 0xAA, 0x00, 0xFF, 1, 2, 3];
        a.Enqueue(new MstpFrame(MstpFrameType.TestRequest, 9, 2, pattern));
        bus.Run(TimeSpan.FromMilliseconds(300));
        var response = Assert.Single(responses);
        Assert.Equal(pattern, response.Data.ToArray());
    }

    [Fact]
    public void Ring_heals_when_a_master_drops_out_and_rejoins()
    {
        var bus = new Bus();
        bus.Add(0);
        bus.Add(3);
        bus.Add(7);
        bus.Run(TimeSpan.FromSeconds(2));

        bus.Unplugged.Add(3);
        bus.Run(TimeSpan.FromSeconds(2));
        Assert.Equal(7, bus.Nodes[0].NextStation);
        var t = bus.Now;
        bus.Run(TimeSpan.FromMilliseconds(500));
        Assert.Contains(bus.TokensSince(t), x => x is { Source: 0, Destination: 7 });

        bus.Unplugged.Remove(3);
        bus.Run(TimeSpan.FromSeconds(3));
        Assert.Equal(3, bus.Nodes[0].NextStation);
        Assert.Equal(7, bus.Nodes[3].NextStation);
    }

    [Fact]
    public void A_lost_token_is_regenerated_by_the_lowest_address()
    {
        var bus = new Bus();
        bus.Add(2);
        bus.Add(6);
        bus.Run(TimeSpan.FromSeconds(1));

        // Everyone stops hearing anything for a while: both time out, 2 regenerates first (Tslot × MAC).
        bus.Unplugged.UnionWith([2, 6]);
        bus.Run(TimeSpan.FromSeconds(1));
        bus.Unplugged.Clear();
        var t = bus.Now;
        bus.Run(TimeSpan.FromSeconds(2));
        var firstPfm = bus.Log.First(x => x.At >= t && x.Frame.FrameType == MstpFrameType.PollForMaster);
        Assert.Equal(2, firstPfm.Frame.Source);
        Assert.Equal(6, bus.Nodes[2].NextStation);
        Assert.Equal(2, bus.Nodes[6].NextStation);
    }

    [Fact]
    public void Max_info_frames_limits_frames_per_token()
    {
        var bus = new Bus();
        var a = bus.Add(1, maxInfoFrames: 2);
        bus.Add(2);
        bus.Run(TimeSpan.FromSeconds(1));
        for (var i = 0; i < 5; i++)
        {
            a.Enqueue(new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, MstpFrame.BroadcastAddress, 1, new byte[] { 1, 0, 0x10, (byte)i }));
        }

        var t = bus.Now;
        bus.Run(TimeSpan.FromMilliseconds(500));
        var frames = bus.Log.Where(x => x.At >= t && x.Frame.Source == 1).Select(x => x.Frame.FrameType).ToList();
        var maxRun = 0;
        var run = 0;
        foreach (var f in frames)
        {
            run = f == MstpFrameType.BacnetDataNotExpectingReply ? run + 1 : 0;
            maxRun = Math.Max(maxRun, run);
        }

        Assert.Equal(2, maxRun);
        Assert.Equal(0, a.QueueLength);
    }
}
