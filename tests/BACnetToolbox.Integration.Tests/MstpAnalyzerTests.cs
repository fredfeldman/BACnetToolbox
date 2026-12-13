using System.Diagnostics;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

public class MstpAnalyzerTests
{
    private static MstpBusReport Analyze(MstpTrafficOptions options, int chunkSize = 16, TimeSpan latency = default)
    {
        var frames = MstpTrafficGenerator.Generate(options);
        var session = new MstpCaptureSession(options.BaudRate, latency == default ? TimestampSource.Exact : TimestampSource.SerialDriver);
        foreach (var (octets, timestamp) in MstpTrafficGenerator.ToChunks(frames, options.BaudRate, chunkSize, latency))
        {
            session.Feed(octets, timestamp);
        }

        session.Complete();
        return session.Analyzer.Report();
    }

    [Fact]
    public void Healthy_ring_is_mapped_without_false_alarms()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2, 3, 5], Slaves = [10], MaxMaster = 5, Duration = TimeSpan.FromSeconds(20) });
        Assert.Equal([1, 2, 3, 5], r.Ring);
        Assert.Equal(0, r.RingChanges);
        Assert.Equal(0, r.HeaderCrcErrors + r.DataCrcErrors + r.TruncatedFrames + r.LineErrors);
        Assert.Equal(0, r.NoiseOctets);
        Assert.Equal(0, r.LostTokens);
        Assert.Null(r.SuggestedMaxMaster);
        Assert.Empty(r.Hints);
        Assert.All(r.Nodes, n => Assert.Equal(0, n.MissedTokens));
        Assert.Equal(MstpNodeRole.Slave, r.Nodes.Single(n => n.Mac == 10).Role);
        Assert.True(r.TokenLoop.Count > 100);
        Assert.InRange(r.TokenLoop.Mean, 5, 200);
        Assert.All(r.Nodes.Where(n => n.Role == MstpNodeRole.Master), n => Assert.InRange(n.UsageDelay.Max, 0.4, MstpTiming.TusageDelayMs));
    }

    [Fact]
    public void Max_master_too_high_is_measured_and_a_value_suggested()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2, 3], MaxMaster = 127, NPoll = 5, Duration = TimeSpan.FromSeconds(30) });
        Assert.Equal((byte)3, r.HighestMaster);
        Assert.True(r.HighestPolled > 20);
        Assert.Equal((byte)3, r.SuggestedMaxMaster);
        Assert.True(r.PollOverhead > 0.05);
        Assert.Contains(r.Hints, h => h.Contains("Max_Master to 3", StringComparison.Ordinal));
    }

    [Fact]
    public void Errors_are_pinned_on_the_noisy_node()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2, 3, 5, 9], NoisyNode = 3, NoiseProbability = 0.2, Duration = TimeSpan.FromSeconds(20) });
        Assert.True(r.HeaderCrcErrors + r.DataCrcErrors > 10);
        var worst = r.Nodes.MaxBy(n => n.ErrorsOnItsTurn)!;
        Assert.Equal(3, worst.Mac);
        Assert.Contains(r.Hints, h => h.Contains("node 3's turn", StringComparison.Ordinal));
        Assert.All(r.Nodes.Where(n => n.Mac != 3), n => Assert.True(n.ErrorsOnItsTurn * 10 < worst.ErrorsOnItsTurn));
    }

    [Fact]
    public void Duplicate_mac_is_suspected_without_blaming_other_nodes()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2, 3, 5, 9], DuplicateMac = 5, DuplicateProbability = 0.3, Duration = TimeSpan.FromSeconds(20) });
        Assert.Contains(r.Events, e => e.Kind == "duplicate-mac" && e.Node == 5);
        Assert.DoesNotContain(r.Events, e => e.Kind == "duplicate-mac" && e.Node != 5);
        Assert.Contains(r.Hints, h => h.Contains("share MAC 5", StringComparison.Ordinal));
        Assert.All(r.Nodes, n => Assert.Equal(0, n.MissedTokens));
        Assert.Equal([1, 2, 3, 5, 9], r.Ring);
    }

    [Fact]
    public void Flaky_node_drops_out_and_rejoins()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2, 3, 5, 9], FlakyNode = 9, MissProbability = 0.5, NPoll = 10, Duration = TimeSpan.FromSeconds(60) });
        var flaky = r.Nodes.Single(n => n.Mac == 9);
        Assert.True(flaky.MissedTokens > 3);
        Assert.True(flaky.DropOuts >= 1);
        Assert.True(flaky.PollReplies >= 1);
        Assert.Contains(r.Events, e => e.Kind == "ring-change" && e.Text.Contains("joined", StringComparison.Ordinal) && e.Node == 9);
        Assert.Contains(r.Hints, h => h.StartsWith("Node 9 missed", StringComparison.Ordinal));
        Assert.All(r.Nodes.Where(n => n.Mac != 9), n => Assert.Equal(0, n.MissedTokens));
    }

    [Fact]
    public void Lost_tokens_are_counted_and_the_ring_recovers()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [2, 4, 6], LostTokenAt = [TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(7)], Duration = TimeSpan.FromSeconds(10) });
        Assert.Equal(2, r.LostTokens);
        Assert.Equal([2, 4, 6], r.Ring);
        Assert.Equal(2, r.Events.Count(e => e.Kind == "lost-token"));
    }

    [Fact]
    public void Late_replies_are_flagged_by_service()
    {
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2], Slaves = [30], SlowReplier = 30, RequestProbability = 0.6, Duration = TimeSpan.FromSeconds(20) });
        var slow = r.Nodes.Single(n => n.Mac == 30);
        Assert.True(slow.LateReplies > 0);
        Assert.Equal(slow.RepliesSent, slow.LateReplies);
        Assert.True(slow.ServiceLatency["read-property-request"].Mean > MstpTiming.TreplyDelayMs);
        Assert.All(r.Nodes.Where(n => n.Mac != 30), n => Assert.Equal(0, n.LateReplies));
    }

    [Fact]
    public void Usb_style_delivery_still_maps_the_ring()
    {
        // 64-octet chunks stamped up to 16 ms late, as a USB adapter delivers them.
        var r = Analyze(new MstpTrafficOptions { Masters = [1, 2, 3, 5], MaxMaster = 5, Duration = TimeSpan.FromSeconds(20) }, chunkSize: 64, latency: TimeSpan.FromMilliseconds(16));
        Assert.Equal([1, 2, 3, 5], r.Ring);
        Assert.Equal(0, r.HeaderCrcErrors + r.DataCrcErrors + r.TruncatedFrames);
        Assert.False(r.FineTiming);
        Assert.Contains(r.Hints, h => h.Contains("approximate", StringComparison.Ordinal));
    }

    [Fact]
    public void Baud_detection_picks_the_rate_that_decodes()
    {
        // Octets captured at 38400 look like valid frames only at 38400; other rates see garbage.
        var frames = MstpTrafficGenerator.Generate(new MstpTrafficOptions { Duration = TimeSpan.FromSeconds(2) });
        var octets = frames.SelectMany(f => f.Octets).ToArray();
        var right = MstpBaudDetector.Score(38400, octets);
        Assert.True(right.LooksRight);

        var garbage = new byte[octets.Length];
        new Random(1).NextBytes(garbage);
        Assert.False(MstpBaudDetector.Score(9600, garbage).LooksRight);
    }
}

public class CaptureFileTests
{
    [Theory]
    [InlineData("68656C6C6F20776F726C64")]                                  // text, not a capture
    [InlineData("0A0D0D0A080000004D3C2B1A")]                                // SHB shorter than its fixed part
    [InlineData("0A0D0D0A1C0000004D3C2B1A01000000FFFFFFFFFFFFFFFF1C000000" // valid SHB, then a block claiming 4 GB
                + "06000000F0FFFFFF")]
    [InlineData("0A0D0D0A1C0000004D3C2B1A01000000FFFFFFFFFFFFFFFF1C000000" // valid SHB + IDB, then an EPB whose
                + "0100000014000000A50000000000000014000000"                  // captured length exceeds its block
                + "060000002000000000000000000000000000000000FF00000000000020000000")]
    public void Corrupt_capture_files_fail_with_a_format_error(string hex)
    {
        using var stream = new MemoryStream(Convert.FromHexString(hex));
        Assert.Throws<InvalidDataException>(() => CaptureReader.Read(stream).ToList());
    }

    [Fact]
    public void Streamed_traffic_matches_the_generated_list_and_can_run_forever()
    {
        var options = new MstpTrafficOptions { Duration = TimeSpan.FromSeconds(3), Seed = 9 };
        var listed = MstpTrafficGenerator.Generate(options);
        var endless = MstpTrafficGenerator.Stream(options with { Duration = Timeout.InfiniteTimeSpan }).Take(listed.Count + 100).ToList();
        Assert.Equal(listed.Count + 100, endless.Count);
        for (var i = 0; i < listed.Count; i++)
        {
            Assert.Equal(listed[i].Octets, endless[i].Octets);
            Assert.Equal(listed[i].Start, endless[i].Start);
        }
    }

    private static string TempFile(string extension) => Path.Combine(Path.GetTempPath(), $"bactb-{Guid.NewGuid():N}{extension}");

    [Fact]
    public void Pcapng_round_trips_packets_flags_and_comments()
    {
        var path = TempFile(".pcapng");
        try
        {
            var t0 = new DateTime(2026, 12, 3, 12, 0, 0, DateTimeKind.Utc);
            using (var w = PcapNgWriter.Create(path, LinkTypes.BacnetMsTp, "COM7", "test", 38400))
            {
                w.WritePacket(t0, [0x55, 0xFF, 0, 2, 1, 0, 0, 0x73]);
                w.WritePacket(t0.AddTicks(12345), [0x55, 0xFF, 0, 2, 1, 0, 0, 0x00], PacketMarks.Inbound | PacketMarks.CrcError, "BadHeaderCrc");
            }

            var packets = CaptureReader.Read(path).ToList();
            Assert.Equal(2, packets.Count);
            Assert.All(packets, p => Assert.Equal(LinkTypes.BacnetMsTp, p.LinkType));
            Assert.Equal(t0, packets[0].TimestampUtc);
            Assert.Equal(t0.AddTicks(12345), packets[1].TimestampUtc);
            Assert.Equal("BadHeaderCrc", packets[1].Comment);
            Assert.True(packets[1].Flags.HasFlag(PacketMarks.CrcError));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task Raw_octet_log_replays_chunks_and_errors()
    {
        var path = TempFile(".bactbraw");
        try
        {
            var clock = new CaptureClock(new DateTime(2026, 12, 3, 0, 0, 0, DateTimeKind.Utc), 1000);
            await using (var w = new OctetLogWriter(path, 76800, TimestampSource.SerialDriver, clock))
            {
                w.Write(new SerialChunk([1, 2, 3], 1000 + Stopwatch.Frequency, SerialLineErrors.None));
                w.Write(new SerialChunk([4], 1000 + (2 * Stopwatch.Frequency), SerialLineErrors.Framing));
            }

            Assert.True(OctetLogSource.IsOctetLog(path));
            await using var source = OctetLogSource.Open(path);
            Assert.Equal(76800, source.BaudRate);
            Assert.Equal(TimestampSource.SerialDriver, source.TimestampSource);
            var chunks = new List<SerialChunk>();
            await foreach (var c in source.ReadAsync(CancellationToken.None))
            {
                chunks.Add(c);
            }

            Assert.Equal([1, 2, 3], chunks[0].Octets);
            Assert.Equal(SerialLineErrors.Framing, chunks[1].Errors);
            Assert.Equal(1.0, (double)(chunks[1].Timestamp - chunks[0].Timestamp) / Stopwatch.Frequency, 3);
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static string? FindTshark()
    {
        var candidates = new[] { @"C:\Program Files\Wireshark\tshark.exe", "/usr/bin/tshark", "/usr/local/bin/tshark" };
        return candidates.FirstOrDefault(File.Exists);
    }

    /// <summary>
    /// Wireshark independently checks our framing: header CRC-8, data CRC-16, COBS + CRC-32K for extended
    /// frames, and the PCAPNG container. Passes without checking when tshark is not installed.
    /// </summary>
    [Fact]
    public async Task Wireshark_accepts_our_frames_and_checksums()
    {
        if (FindTshark() is not { } tshark)
        {
            return;
        }

        var path = TempFile(".pcapng");
        try
        {
            var data = Enumerable.Range(0, 900).Select(i => (byte)(i % 11 == 0 ? 0 : i)).ToArray();
            var npdu = new byte[] { 0x01, 0x00 }.Concat(data).ToArray();
            var frames = new[]
            {
                new MstpFrame(MstpFrameType.Token, 2, 1, ReadOnlyMemory<byte>.Empty),
                new MstpFrame(MstpFrameType.PollForMaster, 9, 1, ReadOnlyMemory<byte>.Empty),
                new MstpFrame(MstpFrameType.TestRequest, 2, 1, new byte[] { 1, 2, 3, 0x55, 0xFF }),
                new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, 2, 1, npdu.AsMemory(0, 300)),
                new MstpFrame(MstpFrameType.BacnetExtendedDataNotExpectingReply, 2, 1, npdu),
                new MstpFrame(MstpFrameType.BacnetExtendedDataExpectingReply, 3, 1, npdu.AsMemory(0, 520)),
            };
            var t0 = DateTime.UtcNow;
            using (var w = PcapNgWriter.Create(path, LinkTypes.BacnetMsTp, "test", null, 38400))
            {
                for (var i = 0; i < frames.Length; i++)
                {
                    w.WritePacket(t0.AddMilliseconds(i), frames[i].Encode());
                }
            }

            var psi = new ProcessStartInfo(tshark) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            foreach (var a in new[] { "--enable-protocol", "mstp", "-r", path, "-T", "fields", "-e", "mstp.frame_type", "-e", "mstp.checksum.status", "-e", "_ws.expert.message" })
            {
                psi.ArgumentList.Add(a);
            }

            using var process = Process.Start(psi)!;
            var output = await process.StandardOutput.ReadToEndAsync();
            await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
            var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            Assert.Equal(frames.Length, lines.Length);
            for (var i = 0; i < frames.Length; i++)
            {
                var fields = lines[i].Split('\t');
                Assert.Equal(((byte)frames[i].FrameType).ToString(System.Globalization.CultureInfo.InvariantCulture), fields[0]);
                Assert.True(fields[1].Split(',').All(s => s == "1"), $"frame {i} ({frames[i]}): checksum status '{fields[1]}' ({(fields.Length > 2 ? fields[2] : "")})");
            }
        }
        finally
        {
            File.Delete(path);
        }
    }
}
