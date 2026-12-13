using System.Globalization;
using System.Net;
using System.Text;
using System.Xml;

namespace BACnetToolbox.Engine.Compliance;

/// <summary>
/// JUnit XML (for CI) and a self-contained HTML page (for people) from a compliance run or a test sequence run.
/// Each group becomes a JUnit testsuite; Warn is a passing test with system-out, Skip is skipped.
/// </summary>
public static class ReportWriter
{
    public static void WriteJUnit(Stream output, string name, IEnumerable<ComplianceReport> reports)
    {
        var settings = new XmlWriterSettings { Indent = true, Encoding = new UTF8Encoding(false) };
        using var w = XmlWriter.Create(output, settings);
        var all = reports.ToList();
        var results = all.SelectMany(r => r.Results).ToList();
        w.WriteStartDocument();
        w.WriteStartElement("testsuites");
        w.WriteAttributeString("name", name);
        w.WriteAttributeString("tests", Num(results.Count));
        w.WriteAttributeString("failures", Num(results.Count(r => r.Status == CheckStatus.Fail)));
        w.WriteAttributeString("skipped", Num(results.Count(r => r.Status == CheckStatus.Skip)));
        w.WriteAttributeString("time", Seconds(TimeSpan.FromTicks(all.Sum(r => r.Duration.Ticks))));
        foreach (var report in all)
        {
            foreach (var group in report.Results.GroupBy(r => r.Group))
            {
                var list = group.ToList();
                w.WriteStartElement("testsuite");
                w.WriteAttributeString("name", $"{report.Device} {group.Key}".Trim());
                w.WriteAttributeString("hostname", report.Address);
                w.WriteAttributeString("timestamp", report.StartedUtc.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture));
                w.WriteAttributeString("tests", Num(list.Count));
                w.WriteAttributeString("failures", Num(list.Count(r => r.Status == CheckStatus.Fail)));
                w.WriteAttributeString("errors", "0");
                w.WriteAttributeString("skipped", Num(list.Count(r => r.Status == CheckStatus.Skip)));
                w.WriteAttributeString("time", Seconds(TimeSpan.FromTicks(list.Sum(r => r.Duration.Ticks))));
                foreach (var r in list)
                {
                    w.WriteStartElement("testcase");
                    w.WriteAttributeString("classname", $"{Safe(report.Device)}.{Safe(group.Key)}");
                    w.WriteAttributeString("name", r.Id);
                    w.WriteAttributeString("time", Seconds(r.Duration));
                    switch (r.Status)
                    {
                        case CheckStatus.Fail:
                            w.WriteStartElement("failure");
                            w.WriteAttributeString("message", Clip(r.Detail, 500));
                            w.WriteAttributeString("type", r.Reference);
                            w.WriteString($"{r.Title}\n{r.Reference}\n{r.Detail}");
                            w.WriteEndElement();
                            break;
                        case CheckStatus.Skip:
                            w.WriteStartElement("skipped");
                            w.WriteAttributeString("message", r.Detail);
                            w.WriteEndElement();
                            break;
                        case CheckStatus.Warn:
                            w.WriteElementString("system-out", $"WARNING: {r.Detail}");
                            break;
                        default:
                            if (r.Detail.Length > 0)
                            {
                                w.WriteElementString("system-out", r.Detail);
                            }

                            break;
                    }

                    w.WriteEndElement();
                }

                w.WriteEndElement();
            }
        }

        w.WriteEndElement();
        w.WriteEndDocument();
    }

    public static void WriteHtml(TextWriter w, string title, IEnumerable<ComplianceReport> reports)
    {
        static string H(string s) => WebUtility.HtmlEncode(s);
        var all = reports.ToList();
        w.WriteLine("<!DOCTYPE html>");
        w.WriteLine("<html lang=\"en\"><head><meta charset=\"utf-8\">");
        w.WriteLine($"<title>{H(title)}</title>");
        w.WriteLine("""
            <style>
            body{font:14px/1.45 system-ui,Segoe UI,sans-serif;margin:24px;color:#1b1f24;background:#fff}
            h1{font-size:20px;margin:0 0 4px} h2{font-size:16px;margin:28px 0 6px} h3{font-size:14px;margin:18px 0 4px;color:#57606a}
            .meta{color:#57606a;margin-bottom:12px}
            .sum span{display:inline-block;padding:2px 10px;border-radius:10px;margin-right:6px;font-weight:600}
            table{border-collapse:collapse;width:100%;margin-bottom:8px} td,th{border-bottom:1px solid #d0d7de;padding:5px 8px;text-align:left;vertical-align:top}
            th{background:#f6f8fa;font-weight:600} td.s{white-space:nowrap;font-weight:600;width:56px} td.id{font-family:Consolas,monospace;font-size:12px;white-space:nowrap}
            td.ref{white-space:nowrap;color:#57606a;font-size:12px} td.t{white-space:nowrap;color:#57606a;font-size:12px;text-align:right}
            .Pass{color:#1a7f37} .Fail{color:#cf222e} .Warn{color:#9a6700} .Skip{color:#6e7781}
            span.Pass{background:#dafbe1} span.Fail{background:#ffebe9} span.Warn{background:#fff8c5} span.Skip{background:#eaeef2}
            @media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3} th{background:#161b22} td,th{border-color:#30363d}
            span.Pass{background:#12361f} span.Fail{background:#4a1418} span.Warn{background:#3b2e0a} span.Skip{background:#21262d}}
            </style></head><body>
            """);
        w.WriteLine($"<h1>{H(title)}</h1>");
        foreach (var report in all)
        {
            w.WriteLine($"<h2>{H(report.Device)}</h2>");
            w.WriteLine($"<div class=\"meta\">{H(report.Address)} · {report.StartedUtc:yyyy-MM-dd HH:mm:ss} UTC · {report.Duration.TotalSeconds:0.0} s</div>");
            w.Write("<div class=\"sum\">");
            foreach (var s in Enum.GetValues<CheckStatus>())
            {
                w.Write($"<span class=\"{s}\">{report.Count(s)} {s.ToString().ToLowerInvariant()}</span>");
            }

            w.WriteLine("</div>");
            foreach (var group in report.Results.GroupBy(r => r.Group))
            {
                w.WriteLine($"<h3>{H(group.Key)}</h3>");
                w.WriteLine("<table><tr><th>Result</th><th>Check</th><th>Title</th><th>Detail</th><th>Reference</th><th>Time</th></tr>");
                foreach (var r in group)
                {
                    w.WriteLine($"<tr><td class=\"s {r.Status}\">{r.Status.ToString().ToUpperInvariant()}</td><td class=\"id\">{H(r.Id)}</td><td>{H(r.Title)}</td>" +
                        $"<td>{H(r.Detail)}</td><td class=\"ref\">{H(r.Reference)}</td><td class=\"t\">{r.Duration.TotalMilliseconds:0} ms</td></tr>");
                }

                w.WriteLine("</table>");
            }
        }

        w.WriteLine($"<p class=\"meta\">BACnet Tool Box · {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC</p>");
        w.WriteLine("</body></html>");
    }

    private static string Num(int n) => n.ToString(CultureInfo.InvariantCulture);

    private static string Seconds(TimeSpan t) => t.TotalSeconds.ToString("0.000", CultureInfo.InvariantCulture);

    private static string Clip(string s, int max) => s.Length <= max ? s : s[..max] + "…";

    private static string Safe(string s) => new([.. s.Select(c => char.IsLetterOrDigit(c) || c is '-' or '_' ? c : '_')]);
}
