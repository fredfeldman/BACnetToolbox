using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

/// <summary>The printable reports [PLAN §3.11]: the hand-written PDF, the HTML page, and the three report builders.</summary>
public sealed partial class ReportTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bactb-report-" + Guid.NewGuid().ToString("N"));

    public ReportTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    /// <summary>What a reader needs from the file: objects where the cross-reference table says, pages, and the text drawn on each.</summary>
    private sealed record ParsedPdf(int PageCount, List<string> PageText, string Raw);

    private static ParsedPdf Parse(byte[] pdf)
    {
        var raw = Encoding.Latin1.GetString(pdf);
        Assert.StartsWith("%PDF-1.4\n", raw, StringComparison.Ordinal);
        Assert.EndsWith("%%EOF\n", raw, StringComparison.Ordinal);

        // startxref points at the table, and every entry points at "n 0 obj".
        var startxref = int.Parse(XrefStart().Match(raw).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        Assert.StartsWith("xref\n", raw[startxref..], StringComparison.Ordinal);
        var header = XrefHeader().Match(raw, startxref);
        var count = int.Parse(header.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        var entries = raw.Substring(header.Index + header.Length, 20 * count);
        for (var n = 1; n < count; n++)
        {
            var offset = int.Parse(entries.AsSpan(20 * n, 10), System.Globalization.CultureInfo.InvariantCulture);
            Assert.StartsWith($"{n} 0 obj\n", raw[offset..], StringComparison.Ordinal);
        }

        var pages = int.Parse(PageCount().Match(raw).Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
        var texts = new List<string>();
        foreach (Match m in Streams().Matches(raw))
        {
            var length = int.Parse(m.Groups[1].Value, System.Globalization.CultureInfo.InvariantCulture);
            var start = m.Index + m.Length;
            Assert.Equal("\nendstream", raw.Substring(start + length, 10));
            using var z = new ZLibStream(new MemoryStream(pdf, start, length), CompressionMode.Decompress);
            using var r = new StreamReader(z, Encoding.Latin1);
            var ops = r.ReadToEnd();
            texts.Add(string.Join("\n", TextRuns().Matches(ops).Select(t => Unescape(t.Groups[1].Value))));
        }

        Assert.Equal(pages, texts.Count);
        return new ParsedPdf(pages, texts, raw);
    }

    private static string Unescape(string s) => OctalEscape().Replace(s.Replace("\\(", "(", StringComparison.Ordinal).Replace("\\)", ")", StringComparison.Ordinal),
        m => ((char)Convert.ToInt32(m.Groups[1].Value, 8)).ToString()).Replace("\\\\", "\\", StringComparison.Ordinal);

    private static byte[] Pdf(ReportDocument doc)
    {
        using var ms = new MemoryStream();
        ReportPdf.Write(doc, ms);
        return ms.ToArray();
    }

    [Fact]
    public void Pdf_is_well_formed_and_a_long_table_repeats_its_header_on_every_page()
    {
        var doc = new ReportDocument("Long report (test)") { Subtitle = "subtitle" };
        doc.Heading("Rows");
        doc.Table(["Number", "Text"], Enumerable.Range(1, 200).Select(i => (IReadOnlyList<ReportCell>)[i.ToString(System.Globalization.CultureInfo.InvariantCulture), $"row {i} (with brackets) and a back\\slash"]),
            null, new HashSet<int> { 0 });
        var pdf = Parse(Pdf(doc));

        Assert.True(pdf.PageCount >= 4, $"{pdf.PageCount} pages");
        Assert.All(pdf.PageText, t => Assert.Contains("Number", t, StringComparison.Ordinal));
        Assert.All(pdf.PageText.Select((t, i) => (t, i)), x => Assert.Contains($"page {x.i + 1} of {pdf.PageCount}", x.t, StringComparison.Ordinal));
        var all = string.Join("\n", pdf.PageText);
        Assert.Contains("row 1 (with brackets) and a back\\slash", all, StringComparison.Ordinal);
        Assert.Contains("row 200 (with brackets)", all, StringComparison.Ordinal);
        Assert.Contains("/BaseFont /Helvetica", pdf.Raw, StringComparison.Ordinal);
        Assert.Contains("/Title <FEFF", pdf.Raw, StringComparison.Ordinal);
    }

    [Fact]
    public void Pdf_text_is_WinAnsi_long_words_are_split_and_lines_fit()
    {
        var doc = new ReportDocument("Symbols");
        doc.Text("Ring 1 → 2 — 120 Ω, 5 µs, ±50, “quoted”, naïve");
        doc.Table(["A", "B"], [["x", new string('W', 300)]], [10, 90]);
        var pdf = Parse(Pdf(doc));
        var text = pdf.PageText[0];

        Assert.Contains("Ring 1 -> 2 \u0097 120 ohm, 5 µs, ±50, \u0093quoted\u0094, naïve", text, StringComparison.Ordinal);

        // 300 W at 8 pt (944/1000 em) is about 2,270 pt: the word is broken over several lines of the cell, none longer than the page.
        var pieces = text.Split('\n').Where(l => l.Length > 0 && l.All(c => c == 'W')).ToList();
        Assert.True(pieces.Count >= 4, $"{pieces.Count} pieces");
        Assert.Equal(300, pieces.Sum(p => p.Length));
        Assert.All(pieces, p => Assert.True(p.Length * 944 * 8 / 1000.0 <= 595.28 - 84, $"{p.Length} W"));
    }

    [Fact]
    public void Html_is_escaped_and_marks_numbers_and_tones()
    {
        var doc = new ReportDocument("<script>alert(1)</script>");
        doc.Table(["Name", "Count"], [[new ReportCell("bad & <b>", ReportTone.Bad), "3"]], null, new HashSet<int> { 1 });
        var path = Path.Combine(_dir, "r.html");
        doc.Save(path);
        var html = File.ReadAllText(path);

        Assert.DoesNotContain("<script>", html, StringComparison.Ordinal);
        Assert.Contains("&lt;script&gt;", html, StringComparison.Ordinal);
        Assert.Contains("<td class=\"Bad\">bad &amp; &lt;b&gt;</td>", html, StringComparison.Ordinal);
        Assert.Contains("<th class=\"n\">Count</th>", html, StringComparison.Ordinal);
        Assert.Contains("<td class=\"n\">3</td>", html, StringComparison.Ordinal);
        Assert.False(File.Exists(path + ".tmp"));

        // The extension picks the format.
        doc.Save(Path.Combine(_dir, "r.PDF"));
        Assert.StartsWith("%PDF", File.ReadAllText(Path.Combine(_dir, "r.PDF")), StringComparison.Ordinal);
    }

    [Fact]
    public void Ip_report_lists_findings_worst_first_and_failed_transactions()
    {
        var t0 = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        var dev = new IpDeviceStats("192.168.1.20:47808") { Instance = 1234, RequestsReceived = 10, Replies = 8, Timeouts = 2 };
        dev.LatencyMs.AddRange([5, 7, 30]);
        var report = new IpAnalysisReport(100, 90, 1, t0, t0.AddMinutes(5),
            [
                new IpFinding(FindingSeverity.Info, "who-is-rate", "Who-Is now and then", "192.168.1.5:47808", t0),
                new IpFinding(FindingSeverity.Problem, "duplicate-instance", "Device 1234 answers from two addresses", "1234", t0, 3),
            ],
            [dev],
            [("192.168.1.5:47808", 12, 2.4)],
            [
                new IpTransaction(t0, "192.168.1.5:47808", "192.168.1.20:47808", 7, Protocol.ConfirmedService.ReadProperty, "ok", 5, 0, 0),
                new IpTransaction(t0.AddSeconds(1), "192.168.1.5:47808", "192.168.1.20:47808", 8, Protocol.ConfirmedService.ReadProperty, "timeout", null, 0, 2),
            ],
            new Dictionary<string, long> { ["read-property"] = 2 });
        var doc = HealthReports.Ip(report, "site.pcapng");
        var text = string.Join("\n", Parse(Pdf(doc)).PageText);

        Assert.Contains("1 problem", text, StringComparison.Ordinal);
        Assert.True(text.IndexOf("Device 1234 answers from two addresses", StringComparison.Ordinal) < text.IndexOf("Who-Is now and then", StringComparison.Ordinal));
        Assert.Contains("Transactions that did not succeed (1)", text, StringComparison.Ordinal);
        Assert.Contains("timeout", text, StringComparison.Ordinal);
        Assert.Contains("site.pcapng", text, StringComparison.Ordinal);
        var table = doc.Blocks.OfType<ReportTable>().First(t => t.Columns.Contains("Timeouts"));
        Assert.Equal(ReportTone.Bad, table.Rows[0][table.Columns.ToList().IndexOf("Timeouts")].Tone);
    }

    [Fact]
    public void Mstp_report_groups_repeated_events()
    {
        var options = new MstpTrafficOptions { Masters = [1, 2, 3, 5, 9], DuplicateMac = 5, DuplicateProbability = 0.3, Duration = TimeSpan.FromSeconds(20) };
        var session = new MstpCaptureSession(options.BaudRate, TimestampSource.Exact);
        foreach (var (octets, timestamp) in MstpTrafficGenerator.ToChunks(MstpTrafficGenerator.Generate(options), options.BaudRate, 16, default))
        {
            session.Feed(octets, timestamp);
        }

        session.Complete();
        var report = session.Analyzer.Report();
        var duplicates = report.Events.Count(e => e.Kind == "duplicate-mac");
        Assert.True(duplicates > 1);

        var doc = HealthReports.Mstp(report, "simulated bus");
        var events = doc.Blocks.OfType<ReportTable>().Single(t => t.Columns[0] == "Event");
        var row = Assert.Single(events.Rows, r => r[0].Text == "duplicate-mac");
        Assert.Equal("5", row[1].Text);
        Assert.Equal(duplicates.ToString("N0", System.Globalization.CultureInfo.InvariantCulture), row[2].Text);
        var text = string.Join("\n", Parse(Pdf(doc)).PageText);
        Assert.Contains("share MAC 5", text, StringComparison.Ordinal);
        Assert.Contains("1 -> 2 -> 3 -> 5 -> 9 -> 1", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Compliance_report_has_counts_and_every_check()
    {
        var results = new List<CheckResult>
        {
            new("device.required", "Device", "Required properties", "135 §12.11", CheckStatus.Pass, "", TimeSpan.FromMilliseconds(12)),
            new("errors.unknown-object", "Errors", "Unknown object", "135 §15.5", CheckStatus.Fail, "answered with a reject", TimeSpan.FromMilliseconds(3)),
            new("dcc", "DCC", "DeviceCommunicationControl", "135 §16.1", CheckStatus.Skip, "needs --dcc-test", TimeSpan.Zero),
        };
        var doc = HealthReports.Compliance("BACnet compliance: dev", [new ComplianceReport("dev", "127.0.0.1:47808", DateTime.UtcNow, TimeSpan.FromSeconds(2), results)]);
        var text = string.Join("\n", Parse(Pdf(doc)).PageText);

        Assert.Contains("1 pass", text, StringComparison.Ordinal);
        Assert.Contains("1 fail", text, StringComparison.Ordinal);
        Assert.Contains("1 skip", text, StringComparison.Ordinal);
        Assert.Contains("answered with a reject", text, StringComparison.Ordinal);
        Assert.Contains("135 §15.5", text, StringComparison.Ordinal);
        Assert.Equal(3, doc.Blocks.OfType<ReportHeading>().Count());
    }

    [Fact]
    public void Bbmd_report_shows_tables_findings_and_reach()
    {
        var a = System.Net.IPEndPoint.Parse("192.168.1.10:47808");
        var b = System.Net.IPEndPoint.Parse("192.168.2.10:47808");
        var report = new BbmdAuditReport(
            [
                new BbmdState(a, [new(Datalink.Bip.BipAddress.Parse("192.168.1.10:47808"), uint.MaxValue), new(Datalink.Bip.BipAddress.Parse("192.168.2.10:47808"), 0xFFFFFF00)],
                    [new(Datalink.Bip.BipAddress.Parse("10.0.0.5:47808"), 300, 290)], null, null),
                new BbmdState(b, null, null, "no answer (timeout)", "no answer (timeout)"),
            ],
            [new IpFinding(FindingSeverity.Problem, "bdt-one-sided", "192.168.1.10 lists 192.168.2.10, which does not list it back", "192.168.2.10:47808")],
            [new BroadcastReach(a, null, [(1234u, "192.168.1.20:47808"), (5u, "192.168.1.21:47808")])]);
        var doc = HealthReports.Bbmd(report);
        var text = string.Join("\n", Parse(Pdf(doc)).PageText);

        Assert.Contains("1 problem", text, StringComparison.Ordinal);
        Assert.Contains("1 of 2 answered", text, StringComparison.Ordinal);
        Assert.Contains("does not list it back", text, StringComparison.Ordinal);
        Assert.Contains("255.255.255.0", text, StringComparison.Ordinal);
        Assert.Contains("two-hop", text, StringComparison.Ordinal);
        Assert.Contains("10.0.0.5:47808", text, StringComparison.Ordinal);
        Assert.Contains("BDT: no answer (timeout)", text, StringComparison.Ordinal);
        Assert.Contains("5 (192.168.1.21:47808), 1234 (192.168.1.20:47808)", text, StringComparison.Ordinal);
    }

    [Fact]
    public void Soak_report_has_verdict_and_minutes()
    {
        var minutes = new List<Engine.Testing.SoakMinute>
        {
            new(0, 300, 300, 0, 0, 0, 0, 4.1, 6.0, 8.0, 12.5, 0, 48.2),
            new(1, 300, 297, 1, 0, 0, 2, 4.3, 6.4, 9.0, 3001, 0, 51.0),
        };
        var result = new Engine.Testing.SoakResult(TimeSpan.FromMinutes(2), 600, 597, 1, 0, 0, 2, 4.2, 5.5, 6.2, 8.8, 3001, 0, 0,
            new Dictionary<string, int> { ["property: unknown-property"] = 1, ["timeout"] = 2 }, minutes);
        var doc = HealthReports.Soak(result, "device 4711", "127.0.0.1:47808", ["analog-input:1 present-value"], 0.999, DateTime.UtcNow.AddMinutes(-2));
        var text = string.Join("\n", Parse(Pdf(doc)).PageText);

        Assert.Contains("FAIL", text, StringComparison.Ordinal);
        Assert.Contains("99.500% answered (minimum 99.9%)", text, StringComparison.Ordinal);
        Assert.Contains("Token ms", text, StringComparison.Ordinal);
        Assert.Contains("51.0", text, StringComparison.Ordinal);
        Assert.Contains("first minute 48.2 ms, last 51.0 ms", text, StringComparison.Ordinal);
        Assert.True(text.IndexOf("timeout", StringComparison.Ordinal) < text.IndexOf("property: unknown-property", StringComparison.Ordinal));
        var perMinute = doc.Blocks.OfType<ReportTable>().Last();
        Assert.DoesNotContain("COV", perMinute.Columns);
        Assert.Equal(ReportTone.Bad, perMinute.Rows[1][6].Tone);
    }

    [Fact]
    public async Task Cli_writes_reports()
    {
        var pdf = Path.Combine(_dir, "bus.pdf");
        var html = Path.Combine(_dir, "bus.html");
        var (exit, _, err) = await RunAsync("mstp", "simulate", "--seconds", "5", "--duplicate", "3", "--no-report", "--report", pdf);
        Assert.True(exit == 0, err);
        Assert.Contains("MS/TP bus report", string.Join("\n", Parse(File.ReadAllBytes(pdf)).PageText), StringComparison.Ordinal);

        (exit, _, err) = await RunAsync("mstp", "simulate", "--seconds", "5", "--no-report", "--report", html);
        Assert.True(exit == 0, err);
        Assert.Contains("<h1>MS/TP bus report</h1>", await File.ReadAllTextAsync(html), StringComparison.Ordinal);
    }

    private static async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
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

    [GeneratedRegex(@"startxref\n(\d+)\n%%EOF\n$")]
    private static partial Regex XrefStart();

    [GeneratedRegex(@"\Gxref\n0 (\d+)\n")]
    private static partial Regex XrefHeader();

    [GeneratedRegex(@"/Type /Pages /Kids \[[^\]]*\] /Count (\d+)")]
    private static partial Regex PageCount();

    [GeneratedRegex(@"<< /Length (\d+) /Filter /FlateDecode >>\nstream\n")]
    private static partial Regex Streams();

    [GeneratedRegex(@"\(((?:\\.|[^\\)])*)\) Tj")]
    private static partial Regex TextRuns();

    [GeneratedRegex(@"\\([0-7]{3})")]
    private static partial Regex OctalEscape();
}
