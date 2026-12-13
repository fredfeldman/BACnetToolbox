using System.Buffers.Binary;
using BACnetToolbox.Datalink.Mstp;

namespace BACnetToolbox.Datalink.Tests;

public class MstpCrcAndCobsTests
{
    private static byte[] Hex(string s) => Convert.FromHexString(s.Replace(" ", "", StringComparison.Ordinal));

    // Frames whose CRCs Wireshark 4.6 reports as correct.
    public static TheoryData<string, MstpFrameType, byte, byte, string> WiresharkVerified => new()
    {
        { "55 FF 00 02 01 00 00 73", MstpFrameType.Token, 2, 1, "" },
        { "55 FF 00 03 02 00 00 51", MstpFrameType.Token, 3, 2, "" },
        { "55 FF 05 01 03 00 0D BA 01 04 00 03 00 0C 0C 00 00 00 0D 19 55 7F 89", MstpFrameType.BacnetDataExpectingReply, 1, 3, "01040003000C0C0000000D1955" },
        { "55 FF 06 03 01 00 13 1B 01 00 30 00 0C 0C 00 00 00 0D 19 55 3E 44 42 82 FA 43 3F 00 DC", MstpFrameType.BacnetDataNotExpectingReply, 3, 1, "010030000C0C0000000D19553E444282FA433F" },
    };

    [Theory]
    [MemberData(nameof(WiresharkVerified))]
    public void Encodes_and_decodes_reference_frames(string hex, MstpFrameType type, byte dst, byte src, string data)
    {
        var bytes = Hex(hex);
        var frame = new MstpFrame(type, dst, src, Hex(data));
        Assert.Equal(bytes, frame.Encode());

        var got = MstpReceiverTests.Receive([bytes]).Frames.Single();
        Assert.Equal(MstpFrameStatus.Ok, got.Status);
        Assert.Equal(type, got.Frame!.FrameType);
        Assert.Equal(dst, got.Frame.Destination);
        Assert.Equal(src, got.Frame.Source);
        Assert.Equal(data, Convert.ToHexString(got.Frame.Data.Span));
    }

    [Fact]
    public void Checksums_leave_the_residues_of_the_standard()
    {
        var random = new Random(7);
        for (var n = 0; n < 200; n++)
        {
            var header = new byte[5];
            random.NextBytes(header);
            byte h = 0xFF;
            foreach (var b in header.Append(MstpCrc.Header(header)))
            {
                h = MstpCrc.HeaderStep(h, b);
            }

            Assert.Equal(MstpCrc.HeaderResidue, h);

            var data = new byte[random.Next(1, 600)];
            random.NextBytes(data);
            var crc16 = MstpCrc.Data(data);
            ushort d = 0xFFFF;
            foreach (var b in data.Append((byte)crc16).Append((byte)(crc16 >> 8)))
            {
                d = MstpCrc.DataStep(d, b);
            }

            Assert.Equal(MstpCrc.DataResidue, d);

            var crc32 = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(crc32, MstpCrc.Crc32K(data));
            var k = 0xFFFFFFFFu;
            foreach (var b in data.Concat(crc32))
            {
                k = MstpCrc.Crc32KStep(k, b);
            }

            Assert.Equal(MstpCrc.Crc32KResidue, k);
        }
    }

    [Theory]
    [InlineData("00", "01 01")]
    [InlineData("00 00", "01 01 01")]
    [InlineData("11 22 00 33", "03 11 22 02 33")]
    [InlineData("11 22 33 44", "05 11 22 33 44")]
    [InlineData("11 00 00 00", "02 11 01 01 01")]
    public void Cobs_matches_the_published_examples_before_masking(string data, string cobs)
    {
        var masked = Hex(cobs).Select(b => (byte)(b ^ MstpCobs.Mask)).ToArray();
        Assert.Equal(masked, MstpCobs.Encode(Hex(data)));
        Assert.Equal(Hex(data), MstpCobs.Decode(masked));
    }

    [Fact]
    public void Cobs_handles_254_octet_blocks()
    {
        var run = Enumerable.Range(1, 254).Select(i => (byte)i).ToArray();
        var encoded = MstpCobs.Encode(run).Select(b => (byte)(b ^ MstpCobs.Mask)).ToArray();
        Assert.Equal(new byte[] { 0xFF }.Concat(run).ToArray(), encoded); // a full block ends the data: no trailing code octet

        var withZero = new byte[] { 0 }.Concat(run).ToArray();
        Assert.Equal(new byte[] { 0x01, 0xFF }.Concat(run).ToArray(), MstpCobs.Encode(withZero).Select(b => (byte)(b ^ MstpCobs.Mask)).ToArray());
    }

    [Fact]
    public void Cobs_round_trips_and_never_emits_the_preamble()
    {
        var random = new Random(3);
        for (var n = 0; n < 300; n++)
        {
            var data = new byte[random.Next(0, 1600)];
            random.NextBytes(data);
            for (var i = 0; i < data.Length; i += random.Next(1, 40))
            {
                data[i] = 0; // plenty of zeros
            }

            var encoded = MstpCobs.Encode(data);
            Assert.DoesNotContain(MstpFrame.Preamble1, encoded);
            Assert.Equal(data, MstpCobs.Decode(encoded));
        }
    }

    [Fact]
    public void Cobs_rejects_bad_codes()
    {
        Assert.Null(MstpCobs.Decode([MstpCobs.Mask])); // code 0
        Assert.Null(MstpCobs.Decode([(byte)(5 ^ MstpCobs.Mask), 1, 2])); // points past the end
    }

    [Fact]
    public void Extended_frames_carry_cobs_data_and_crc32k()
    {
        var data = Enumerable.Range(0, 1200).Select(i => (byte)(i % 7 == 0 ? 0 : i)).ToArray();
        var frame = new MstpFrame(MstpFrameType.BacnetExtendedDataNotExpectingReply, 9, 4, data);
        var bytes = frame.Encode();
        var length = (bytes[5] << 8) | bytes[6];
        Assert.Equal(bytes.Length - MstpFrame.HeaderLength - 2, length); // encoded length − 2
        Assert.DoesNotContain(MstpFrame.Preamble1, bytes.Skip(MstpFrame.HeaderLength));

        var got = MstpReceiverTests.Receive([bytes]).Frames.Single();
        Assert.Equal(MstpFrameStatus.Ok, got.Status);
        Assert.Equal(data, got.Frame!.Data.ToArray());

        bytes[^1] ^= 0x01;
        Assert.Equal(MstpFrameStatus.BadDataCrc, MstpReceiverTests.Receive([bytes]).Frames.Single().Status);
    }
}

public class MstpReceiverTests
{
    private const int Baud = 38400;

    public sealed record Result(List<MstpCapturedFrame> Frames, List<MstpNoise> Noise);

    /// <summary>Feed chunks back to back (one octet time apart) and collect what comes out.</summary>
    public static Result Receive(IEnumerable<byte[]> chunks, MstpReceiverOptions? options = null)
    {
        var receiver = new MstpReceiver(options ?? new MstpReceiverOptions { BaudRate = Baud });
        var result = new Result([], []);
        receiver.FrameReceived += result.Frames.Add;
        receiver.NoiseReceived += result.Noise.Add;
        long t = 0;
        foreach (var c in chunks)
        {
            t += c.Length * receiver.OctetTicks;
            receiver.Feed(c, t);
        }

        receiver.Flush();
        return result;
    }

    private static List<byte[]> RandomFrames(Random random, int count)
    {
        var frames = new List<byte[]>();
        for (var i = 0; i < count; i++)
        {
            var type = random.Next(10) switch
            {
                < 4 => MstpFrameType.Token,
                4 => MstpFrameType.PollForMaster,
                5 => MstpFrameType.ReplyToPollForMaster,
                6 => MstpFrameType.BacnetDataExpectingReply,
                7 => MstpFrameType.BacnetDataNotExpectingReply,
                8 => MstpFrameType.BacnetExtendedDataNotExpectingReply,
                _ => MstpFrameType.TestRequest,
            };
            var data = new byte[type is MstpFrameType.Token or MstpFrameType.PollForMaster or MstpFrameType.ReplyToPollForMaster ? 0 : random.Next(1, type == MstpFrameType.BacnetExtendedDataNotExpectingReply ? 1400 : 480)];
            random.NextBytes(data);
            frames.Add(new MstpFrame(type, (byte)random.Next(128), (byte)random.Next(128), data).Encode());
        }

        return frames;
    }

    private static IEnumerable<byte[]> Chunk(byte[] stream, Random random, int maxChunk)
    {
        for (var i = 0; i < stream.Length;)
        {
            var n = Math.Min(stream.Length - i, random.Next(1, maxChunk + 1));
            yield return stream.AsSpan(i, n).ToArray();
            i += n;
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(64)]
    [InlineData(4096)]
    public void Frames_split_and_merged_across_chunks_all_decode(int maxChunk)
    {
        var random = new Random(maxChunk);
        var frames = RandomFrames(random, 400);
        var stream = frames.SelectMany(f => f).ToArray();
        var result = Receive(Chunk(stream, random, maxChunk));
        Assert.Empty(result.Noise);
        Assert.Equal(frames.Count, result.Frames.Count);
        Assert.All(result.Frames, f => Assert.Equal(MstpFrameStatus.Ok, f.Status));
        Assert.Equal(frames, result.Frames.Select(f => f.Raw));
    }

    [Fact]
    public void Noise_between_frames_is_reported_and_every_frame_survives()
    {
        var random = new Random(11);
        var frames = RandomFrames(random, 300);
        var stream = new List<byte>();
        foreach (var f in frames)
        {
            var noise = new byte[random.Next(0, 12)];
            random.NextBytes(noise);
            stream.AddRange(noise);
            stream.AddRange(f);
        }

        var result = Receive(Chunk(stream.ToArray(), random, 50));
        var good = result.Frames.Where(f => f.IsValid).Select(f => Convert.ToHexString(f.Raw)).ToList();

        // Every real frame comes out intact, in order (random noise can very rarely fake a short frame too).
        var expected = frames.Select(Convert.ToHexString).ToList();
        var at = 0;
        foreach (var g in good)
        {
            if (at < expected.Count && g == expected[at])
            {
                at++;
            }
        }

        Assert.Equal(expected.Count, at);
        Assert.True(good.Count - expected.Count <= 3, $"{good.Count - expected.Count} false frames");
        Assert.NotEmpty(result.Noise);
    }

    [Fact]
    public void Bit_errors_are_reported_and_do_not_lose_the_next_frame()
    {
        var random = new Random(5);
        var frames = RandomFrames(random, 300);
        var corrupted = new HashSet<int>();
        for (var i = 0; i < frames.Count; i += 3)
        {
            var copy = frames[i].ToArray();
            copy[2 + random.Next(copy.Length - 2)] ^= (byte)(1 << random.Next(8));
            frames[i] = copy;
            corrupted.Add(i);
        }

        var result = Receive(Chunk(frames.SelectMany(f => f).ToArray(), random, 32));
        var good = result.Frames.Where(f => f.IsValid).Select(f => Convert.ToHexString(f.Raw)).ToHashSet();
        for (var i = 0; i < frames.Count; i++)
        {
            if (!corrupted.Contains(i))
            {
                Assert.Contains(Convert.ToHexString(frames[i]), good);
            }
        }

        Assert.True(result.Frames.Count(f => f.Status is MstpFrameStatus.BadHeaderCrc or MstpFrameStatus.BadDataCrc or MstpFrameStatus.Truncated or MstpFrameStatus.TooLong) >= corrupted.Count / 2);
    }

    [Fact]
    public void Lost_octets_cut_the_frame_and_the_next_frame_is_still_found()
    {
        var a = new MstpFrame(MstpFrameType.BacnetDataNotExpectingReply, 5, 1, Enumerable.Range(0, 100).Select(i => (byte)i).ToArray()).Encode();
        var b = new MstpFrame(MstpFrameType.Token, 2, 5, ReadOnlyMemory<byte>.Empty).Encode();
        var c = new MstpFrame(MstpFrameType.Token, 3, 2, ReadOnlyMemory<byte>.Empty).Encode();
        var damaged = a.Take(40).Concat(a.Skip(70)).ToArray(); // UART overrun dropped 30 octets
        var result = Receive([damaged, b, c]);
        Assert.Equal(MstpFrameStatus.Truncated, result.Frames[0].Status);
        Assert.Equal(5, result.Frames[0].Frame!.Destination);
        Assert.Equal([b, c], result.Frames.Where(f => f.IsValid).Select(f => f.Raw));
    }

    [Fact]
    public void Silence_inside_a_frame_abandons_it()
    {
        var receiver = new MstpReceiver(new MstpReceiverOptions { BaudRate = Baud, FrameAbort = TimeSpan.FromMilliseconds(2) });
        var frames = new List<MstpCapturedFrame>();
        receiver.FrameReceived += frames.Add;
        var a = new MstpFrame(MstpFrameType.BacnetDataExpectingReply, 5, 1, new byte[50]).Encode();
        var b = new MstpFrame(MstpFrameType.Token, 2, 5, ReadOnlyMemory<byte>.Empty).Encode();
        var tick = receiver.OctetTicks;
        receiver.Feed(a.AsSpan(0, 20), 20 * tick);
        receiver.Feed(b, (20 * tick) + System.Diagnostics.Stopwatch.Frequency); // a second later
        receiver.Flush();
        Assert.Equal(2, frames.Count);
        Assert.Equal(MstpFrameStatus.Truncated, frames[0].Status);
        Assert.Equal(MstpFrameStatus.Ok, frames[1].Status);
        Assert.Equal(b, frames[1].Raw);
    }

    [Fact]
    public void Bad_header_is_rescanned_for_a_hidden_preamble()
    {
        var token = new MstpFrame(MstpFrameType.Token, 7, 6, ReadOnlyMemory<byte>.Empty).Encode();
        var stream = new byte[] { 0x55, 0xFF, 0x00, 0x12 }.Concat(token).ToArray(); // a header cut short by a real frame
        var result = Receive([stream]);
        Assert.Equal(MstpFrameStatus.BadHeaderCrc, result.Frames[0].Status);
        Assert.Equal(token, result.Frames.Single(f => f.IsValid).Raw);
    }

    [Fact]
    public void Repeated_preamble_octets_and_too_long_lengths()
    {
        var token = new MstpFrame(MstpFrameType.Token, 7, 6, ReadOnlyMemory<byte>.Empty).Encode();
        var result = Receive(new[] { new byte[] { 0x55, 0x55, 0x55 }.Concat(token).ToArray() });
        Assert.Equal(token, result.Frames.Single().Raw);
        Assert.Equal(3, result.Noise.Sum(n => n.Octets.Length)); // the extra 0x55 octets before the real preamble

        var huge = new byte[] { 0x55, 0xFF, 0x06, 0x01, 0x02, 0xFF, 0xF0, 0 };
        huge[7] = MstpCrc.Header(huge.AsSpan(2, 5));
        var tooLong = Receive(new[] { huge, token });
        Assert.Equal(MstpFrameStatus.TooLong, tooLong.Frames[0].Status);
        Assert.Equal(token, tooLong.Frames[1].Raw);
    }

    [Fact]
    public void Timestamps_mark_the_first_and_last_octet()
    {
        var receiver = new MstpReceiver(new MstpReceiverOptions { BaudRate = 9600 });
        MstpCapturedFrame? got = null;
        receiver.FrameReceived += f => got = f;
        var token = new MstpFrame(MstpFrameType.Token, 7, 6, ReadOnlyMemory<byte>.Empty).Encode();
        var end = 1_000_000L;
        receiver.Feed(token, end);
        Assert.NotNull(got);
        Assert.Equal(end, got.End);
        Assert.Equal(end - (8 * receiver.OctetTicks), got.Start);
    }
}
