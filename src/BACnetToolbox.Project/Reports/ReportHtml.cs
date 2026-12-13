using System.Globalization;
using System.Net;

namespace BACnetToolbox.Project.Reports;

/// <summary>A report as one self-contained HTML page (no scripts, no outside files; prints cleanly).</summary>
public static class ReportHtml
{
    public static void Write(ReportDocument doc, TextWriter w)
    {
        w.WriteLine("<!DOCTYPE html>");
        w.WriteLine("<html lang=\"en\"><head><meta charset=\"utf-8\">");
        w.WriteLine($"<title>{H(doc.Title)}</title>");
        w.WriteLine("""
            <style>
            body{font:14px/1.45 system-ui,Segoe UI,sans-serif;margin:24px;color:#1b1f24;background:#fff}
            h1{font-size:20px;margin:0 0 4px} h2{font-size:16px;margin:26px 0 6px} h3{font-size:14px;margin:16px 0 4px;color:#57606a}
            .meta{color:#57606a;margin-bottom:12px} p{margin:4px 0}
            dl{display:grid;grid-template-columns:max-content auto;gap:2px 14px;margin:6px 0} dt{color:#57606a} dd{margin:0}
            .badges span{display:inline-block;padding:2px 10px;border-radius:10px;margin-right:6px;font-weight:600;background:#eaeef2}
            table{border-collapse:collapse;width:100%;margin:4px 0 8px} td,th{border-bottom:1px solid #d0d7de;padding:4px 8px;text-align:left;vertical-align:top}
            th{background:#f6f8fa;font-weight:600} td.n,th.n{text-align:right} td.n{white-space:nowrap}
            .Good{color:#1a7f37} .Warn{color:#9a6700} .Bad{color:#cf222e} .Muted{color:#6e7781}
            .badges .Good{background:#dafbe1} .badges .Warn{background:#fff8c5} .badges .Bad{background:#ffebe9}
            td.Good,td.Warn,td.Bad{font-weight:600}
            @media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3} th{background:#161b22} td,th{border-color:#30363d}
            .badges span{background:#21262d} .badges .Good{background:#12361f} .badges .Warn{background:#3b2e0a} .badges .Bad{background:#4a1418}}
            @media print{body{margin:0} h2{break-after:avoid} tr{break-inside:avoid}}
            </style></head><body>
            """);
        w.WriteLine($"<h1>{H(doc.Title)}</h1>");
        if (doc.Subtitle.Length > 0)
        {
            w.WriteLine($"<div class=\"meta\">{H(doc.Subtitle)}</div>");
        }

        foreach (var block in doc.Blocks)
        {
            switch (block)
            {
                case ReportHeading h:
                    var tag = h.Level <= 1 ? "h2" : "h3";
                    w.WriteLine($"<{tag}>{H(h.Text)}</{tag}>");
                    break;
                case ReportParagraph p:
                    w.WriteLine($"<p{Cls(p.Tone)}>{H(p.Text)}</p>");
                    break;
                case ReportFacts f:
                    w.Write("<dl>");
                    foreach (var (name, value) in f.Items)
                    {
                        w.Write($"<dt>{H(name)}</dt><dd>{H(value)}</dd>");
                    }

                    w.WriteLine("</dl>");
                    break;
                case ReportBadges b:
                    w.Write("<div class=\"badges\">");
                    foreach (var c in b.Items)
                    {
                        w.Write($"<span{Cls(c.Tone)}>{H(c.Text)}</span>");
                    }

                    w.WriteLine("</div>");
                    break;
                case ReportTable t:
                    WriteTable(w, t);
                    break;
            }
        }

        w.WriteLine(string.Create(CultureInfo.InvariantCulture, $"<p class=\"meta\">BACnet Tool Box · {doc.CreatedUtc:yyyy-MM-dd HH:mm} UTC</p>"));
        w.WriteLine("</body></html>");
    }

    private static void WriteTable(TextWriter w, ReportTable t)
    {
        w.Write("<table><tr>");
        for (var i = 0; i < t.Columns.Count; i++)
        {
            w.Write(t.Numeric?.Contains(i) == true ? $"<th class=\"n\">{H(t.Columns[i])}</th>" : $"<th>{H(t.Columns[i])}</th>");
        }

        w.WriteLine("</tr>");
        foreach (var row in t.Rows)
        {
            w.Write("<tr>");
            for (var i = 0; i < t.Columns.Count; i++)
            {
                var cell = i < row.Count ? row[i] : new ReportCell("");
                var classes = new List<string>(2);
                if (t.Numeric?.Contains(i) == true)
                {
                    classes.Add("n");
                }

                if (cell.Tone != ReportTone.Normal)
                {
                    classes.Add(cell.Tone.ToString());
                }

                w.Write(classes.Count == 0 ? $"<td>{H(cell.Text)}</td>" : $"<td class=\"{string.Join(' ', classes)}\">{H(cell.Text)}</td>");
            }

            w.WriteLine("</tr>");
        }

        w.WriteLine("</table>");
    }

    private static string Cls(ReportTone tone) => tone == ReportTone.Normal ? "" : $" class=\"{tone}\"";

    private static string H(string s) => WebUtility.HtmlEncode(s);
}
