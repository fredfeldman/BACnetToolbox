using System.Diagnostics;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Tools;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The calculators, the MS/TP timing estimate and the field guides [PLAN §3.10, §3.12], and bactb calc/guide.</summary>
public sealed class ToolsTests
{
    // A ReadProperty av:3 Present_Value from MAC 3 to MAC 10; its CRCs agree with the frame encoder and the decoder.
    private const string GoodFrame = "55 FF 05 0A 03 00 0D 66 01 04 00 05 01 0C 0C 00 80 00 03 19 55 1E B6";

    [Fact]
    public void Header_crc_matches_annex_g1_and_checks_a_given_crc()
    {
        // Annex G.1: Token from 5 to 16; the register ends at 0x73, so 0x8C is sent.
        var r = Calculators.HeaderCrc("00 10 05 00 00");
        Assert.True(r.Ok);
        Assert.Contains("Header CRC-8 to send: 8C", r.Text, StringComparison.Ordinal);

        Assert.True(Calculators.HeaderCrc("55 FF 00 10 05 00 00 8C").Ok);
        var wrong = Calculators.HeaderCrc("00 10 05 00 00 74");
        Assert.False(wrong.Ok);
        Assert.Contains("should be 8C", wrong.Text, StringComparison.Ordinal);
        Assert.False(Calculators.HeaderCrc("00 10 05").Ok);
        Assert.False(Calculators.HeaderCrc("zz").Ok);
    }

    [Fact]
    public void Data_crc_agrees_with_the_datalink()
    {
        byte[] data = [0x01, 0x22, 0x30];
        var crc = MstpCrc.Data(data);
        var r = Calculators.DataCrc("01 22 30");
        Assert.True(r.Ok);
        Assert.Contains($"sent as {(byte)crc:X2} {(byte)(crc >> 8):X2}", r.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Frame_check_finds_each_wrong_checksum()
    {
        var frame = new MstpFrame(MstpFrameType.BacnetDataExpectingReply, 10, 3, Convert.FromHexString("01040005010C0C0080000319 55".Replace(" ", "", StringComparison.Ordinal))).Encode();
        Assert.Equal(GoodFrame.Replace(" ", "", StringComparison.Ordinal), Convert.ToHexString(frame));

        var good = Calculators.CheckFrame(GoodFrame);
        Assert.True(good.Ok, good.Text);

        var badData = Calculators.CheckFrame(GoodFrame[..^5] + "00 00");
        Assert.False(badData.Ok);
        Assert.Contains("should be 1E B6", badData.Text, StringComparison.Ordinal);

        var badHeader = Calculators.CheckFrame(GoodFrame.Replace("0D 66", "0D 67", StringComparison.Ordinal));
        Assert.False(badHeader.Ok);
        Assert.Contains("should be 66", badHeader.Text, StringComparison.Ordinal);

        var truncated = Calculators.CheckFrame(GoodFrame[..^9]);
        Assert.False(truncated.Ok);
        Assert.Contains("Truncated", truncated.Text, StringComparison.Ordinal);

        Assert.False(Calculators.CheckFrame("01 02 03").Ok);
    }

    [Fact]
    public void Frame_check_handles_extended_cobs_frames()
    {
        var data = Enumerable.Range(0, 600).Select(i => (byte)(i % 7)).ToArray(); // zeros every 7 octets
        var frame = new MstpFrame(MstpFrameType.BacnetExtendedDataNotExpectingReply, 255, 4, data).Encode();
        var r = Calculators.CheckFrame(Convert.ToHexString(frame));
        Assert.True(r.Ok, r.Text);
        Assert.Contains("→ 600 data octets", r.Text, StringComparison.Ordinal);

        frame[20] ^= 0x01; // inside the encoded data: the CRC-32K no longer matches
        var bad = Calculators.CheckFrame(Convert.ToHexString(frame));
        Assert.False(bad.Ok);
    }

    [Fact]
    public void Cobs_round_trips()
    {
        var e = Calculators.Cobs("01 00 02", encode: true);
        Assert.Contains("57 54 57 57", e.Text, StringComparison.Ordinal);
        var d = Calculators.Cobs("57 54 57 57", encode: false);
        Assert.Contains("01 00 02", d.Text, StringComparison.Ordinal);
        Assert.False(Calculators.Cobs("55", encode: false).Ok); // code octet 0 after the XOR
    }

    [Theory]
    [InlineData("real", "21.5", null, "44 41 AC 00 00")]
    [InlineData("unsigned", "5", 3, "39 05")]
    [InlineData("boolean", "true", null, "11")]
    [InlineData("enumerated", "active", 1, "19 01")]
    [InlineData("object", "av:3", null, "C4 00 80 00 03")]
    [InlineData("date", "*-*-last/*", null, "A4 FF FF 20 FF")]
    [InlineData("date", "2026-12-07", null, "A4 7E 0C 07 01")]
    [InlineData("time", "14:30", null, "B4 0E 1E 00 00")]
    [InlineData("string", "AB", null, "73 00 41 42")]
    public void Encode_tag(string type, string value, int? context, string expected)
    {
        var r = Calculators.EncodeTag(type, value, context);
        Assert.True(r.Ok, r.Text);
        Assert.StartsWith(expected + Environment.NewLine, r.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Encode_tag_refuses_bad_input()
    {
        Assert.False(Calculators.EncodeTag("unsigned", "-1").Ok);
        Assert.False(Calculators.EncodeTag("real", "abc").Ok);
        Assert.False(Calculators.EncodeTag("nonsense", "1").Ok);
        Assert.False(Calculators.EncodeTag("unsigned", "1", 255).Ok);
    }

    [Fact]
    public void Decode_tags_shows_the_tree_and_where_it_breaks()
    {
        var r = Calculators.DecodeTags("0C 00 80 00 03 19 55 3E 44 41 AC 00 00 3F");
        Assert.True(r.Ok, r.Text);
        Assert.Contains("as object analog-value:3", r.Text, StringComparison.Ordinal);
        Assert.Contains("opening tag [3]", r.Text, StringComparison.Ordinal);
        Assert.Contains("= 21.5", r.Text, StringComparison.Ordinal);
        Assert.Contains("closing tag [3]", r.Text, StringComparison.Ordinal);

        var broken = Calculators.DecodeTags("3E 44");
        Assert.False(broken.Ok);
        Assert.Contains("no closing tag [3]", broken.Text, StringComparison.Ordinal);
        Assert.Contains("Decoding stopped at offset 1", broken.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Object_identifier_both_ways()
    {
        foreach (var text in new[] { "av:3", "analog-value:3", "2:3", "0x00800003", "8388611" })
        {
            var r = Calculators.ObjectId(text);
            Assert.True(r.Ok, text);
            Assert.Contains("analog-value:3", r.Text, StringComparison.Ordinal);
            Assert.Contains("0x00800003 = 8388611", r.Text, StringComparison.Ordinal);
        }

        Assert.Contains("wildcard", Calculators.ObjectId("device:4194303").Text, StringComparison.Ordinal);
        Assert.False(Calculators.ObjectId("av:4194304").Ok);
        Assert.False(Calculators.ObjectId("nothing").Ok);
    }

    [Fact]
    public void Dates_and_times_with_wildcards()
    {
        var d = Calculators.Date("2026-12-07");
        Assert.True(d.Ok);
        Assert.Contains("Monday 7 December 2026", d.Text, StringComparison.Ordinal);
        Assert.Contains("7E 0C 07 01", d.Text, StringComparison.Ordinal);

        Assert.Contains("the last day of every month in every year, any day of week", Calculators.Date("*-*-last/*").Text, StringComparison.Ordinal);
        Assert.Contains("even days of odd months in 2027, only on Saturdays", Calculators.Date("2027-odd-even/sat").Text, StringComparison.Ordinal);
        Assert.Contains("2026-12-07/1", Calculators.Date("A4 7E 0C 07 01").Text, StringComparison.Ordinal);

        var mismatch = Calculators.Date("7E 0C 07 02");
        Assert.False(mismatch.Ok);
        Assert.Contains("does not match", mismatch.Text, StringComparison.Ordinal);
        Assert.False(Calculators.Date("2026-02-30/*").Ok);
        Assert.False(Calculators.Date("2026-15-01/*").Ok);

        var t = Calculators.Time("*:30:00.00");
        Assert.True(t.Ok);
        Assert.Contains("FF 1E 00 00", t.Text, StringComparison.Ordinal);
        Assert.Contains("14:30:00.00", Calculators.Time("0E 1E 00 00").Text, StringComparison.Ordinal);
        Assert.False(Calculators.Time("18 00 00 00").Ok); // hour 24
    }

    [Fact]
    public void Timing_estimate()
    {
        // 38400 baud: bit 26.04 µs, an 8-octet token 2.083 ms; 10 masters packed into Max_Master 9 never poll.
        var r = MstpTimingCalculator.Calculate(new MstpTimingInput(38400, 10, 9, ReplyGapMs: 2));
        Assert.Equal(26.0417, r.BitTimeUs, 3);
        Assert.Equal(1.0417, r.TurnaroundMs, 3);
        Assert.Equal(2.0833, r.TokenFrameMs, 3);
        Assert.Equal(0, r.PollCostPerLoopMs);
        Assert.Equal(10 * (2.0833 + 2), r.LoopMs, 2);
        Assert.Equal(0, r.NewStationWorstSeconds);
        Assert.Empty(r.Warnings);

        // Max_Master 127 adds the polls of 118 empty addresses; a gap under Tturnaround is raised to it.
        var polls = MstpTimingCalculator.Calculate(new MstpTimingInput(38400, 10, 127, ReplyGapMs: 0.1));
        Assert.Equal(r.TurnaroundMs, polls.GapMs);
        Assert.Equal(10 / 50.0 * (2.0833 + 20), polls.PollCostPerLoopMs, 2);
        Assert.Equal(118 * 50 * polls.LoopMs / 1000, polls.NewStationWorstSeconds, 3);
        Assert.Contains(polls.Warnings, w => w.Contains("Tturnaround", StringComparison.Ordinal));

        var slow = MstpTimingCalculator.Calculate(new MstpTimingInput(9600, 40, 127, 12, 6, 120));
        Assert.True(slow.LoopMs > 500);
        Assert.Contains(slow.Warnings, w => w.Contains("Tno_token", StringComparison.Ordinal));
        Assert.Contains(slow.Warnings, w => w.Contains("32 unit loads", StringComparison.Ordinal));
        Assert.Contains(slow.Warnings, w => w.Contains("Tslot", StringComparison.Ordinal));
        Assert.Contains("= loop", slow.Text, StringComparison.Ordinal);

        Assert.Throws<ArgumentOutOfRangeException>(() => MstpTimingCalculator.Calculate(new MstpTimingInput(0)));
        Assert.Throws<ArgumentOutOfRangeException>(() => MstpTimingCalculator.Calculate(new MstpTimingInput(Masters: 0)));
        Assert.Throws<ArgumentOutOfRangeException>(() => MstpTimingCalculator.Calculate(new MstpTimingInput(DataLength: 502)));
    }

    [Fact]
    public void Guides_are_complete()
    {
        Assert.True(FieldGuides.MstpWiring.Count >= 10);
        Assert.All(FieldGuides.MstpWiring, c =>
        {
            Assert.False(string.IsNullOrWhiteSpace(c.Detail));
            Assert.False(string.IsNullOrWhiteSpace(c.HowToCheck));
            Assert.False(string.IsNullOrWhiteSpace(c.Reference));
        });
        Assert.All(FieldGuides.Symptoms, s =>
        {
            Assert.NotEmpty(s.Causes);
            Assert.NotEmpty(s.Confirm);
        });
        Assert.Contains(FieldGuides.Symptoms, s => s.Area == "MS/TP");
        Assert.Contains(FieldGuides.Symptoms, s => s.Area == "BACnet/IP");
    }

    [Fact]
    public async Task Cli_calc_and_guide()
    {
        var (exit, output, _) = await RunAsync("calc", "frame", GoodFrame);
        Assert.Equal(0, exit);
        Assert.Contains("Data CRC 1E B6: correct.", output, StringComparison.Ordinal);

        (exit, output, _) = await RunAsync("calc", "header-crc", "00", "10", "05", "00", "00", "74");
        Assert.Equal(1, exit);
        Assert.Contains("should be 8C", output, StringComparison.Ordinal);

        (exit, output, _) = await RunAsync("calc", "tag", "unsigned", "5", "--context", "3");
        Assert.Equal(0, exit);
        Assert.StartsWith("39 05", output, StringComparison.Ordinal);

        (exit, output, _) = await RunAsync("calc", "timing", "--baud", "76800", "--masters", "20");
        Assert.Equal(0, exit);
        Assert.Contains("76800 baud, 20 masters", output, StringComparison.Ordinal);

        (exit, _, var err) = await RunAsync("calc", "timing", "--masters", "0");
        Assert.Equal(3, exit);
        Assert.Contains("Masters must be 1–128", err, StringComparison.Ordinal);

        (exit, output, _) = await RunAsync("guide", "wiring");
        Assert.Equal(0, exit);
        Assert.Contains("Termination at both ends only", output, StringComparison.Ordinal);

        (exit, output, _) = await RunAsync("guide", "symptoms", "--area", "bacnet/ip");
        Assert.Equal(0, exit);
        Assert.Contains("[BACnet/IP]", output, StringComparison.Ordinal);
        Assert.DoesNotContain("[MS/TP]", output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Bad_input_gives_one_message_and_the_usage_exit_code()
    {
        var dir = Directory.CreateTempSubdirectory("bactb-exit-");
        try
        {
            var bad = Path.Combine(dir.FullName, "bad.bacdev.json");
            await File.WriteAllTextAsync(bad, "{ \"instance\": 5, oops");

            // Exit code 1 means "they differ" for diff, so a broken file must not look like a difference.
            var (exit, _, err) = await RunAsync("diff", bad, bad);
            Assert.Equal(3, exit);
            Assert.Contains("not valid JSON", err, StringComparison.Ordinal);
            Assert.DoesNotContain("   at ", err, StringComparison.Ordinal);

            (exit, _, err) = await RunAsync("sim", "-i", "127.0.0.1", "--duration", "5x");
            Assert.Equal(3, exit);
            Assert.Contains("'5x' is not a length of time", err, StringComparison.Ordinal);
            Assert.Contains("See 'bactb sim --help'.", err, StringComparison.Ordinal);

            (exit, _, err) = await RunAsync("read", "1", "av:1", "pv", "--bogus");
            Assert.Equal(3, exit);
            Assert.Contains("--bogus", err, StringComparison.Ordinal);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    private static async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
        psi.StandardErrorEncoding = System.Text.Encoding.UTF8;
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return (process.ExitCode, await stdout, await stderr);
    }
}
