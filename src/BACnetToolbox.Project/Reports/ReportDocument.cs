namespace BACnetToolbox.Project.Reports;

/// <summary>How a cell or line is coloured: ok, warning, problem, or greyed out.</summary>
public enum ReportTone
{
    Normal,
    Good,
    Warn,
    Bad,
    Muted,
}

public sealed record ReportCell(string Text, ReportTone Tone = ReportTone.Normal)
{
    public static implicit operator ReportCell(string text) => new(text);
}

/// <summary>One part of a report, drawn in order.</summary>
public abstract record ReportBlock;

/// <summary>A section heading (level 1) or a sub-heading (level 2).</summary>
public sealed record ReportHeading(string Text, int Level = 1) : ReportBlock;

public sealed record ReportParagraph(string Text, ReportTone Tone = ReportTone.Normal) : ReportBlock;

/// <summary>Name/value lines, e.g. "Duration: 60 s".</summary>
public sealed record ReportFacts(IReadOnlyList<(string Name, string Value)> Items) : ReportBlock;

/// <summary>Coloured counts, e.g. "12 pass · 1 fail".</summary>
public sealed record ReportBadges(IReadOnlyList<ReportCell> Items) : ReportBlock;

/// <summary>
/// A table. <paramref name="Weights"/> gives the relative column widths in the PDF (default: from the longest text in
/// each column); <paramref name="Numeric"/> marks right-aligned columns.
/// </summary>
public sealed record ReportTable(
    IReadOnlyList<string> Columns,
    IReadOnlyList<IReadOnlyList<ReportCell>> Rows,
    IReadOnlyList<double>? Weights = null,
    IReadOnlySet<int>? Numeric = null) : ReportBlock;

/// <summary>
/// A report independent of its output: the health reports of the IP and MS/TP analyzers and the compliance report
/// are built as one of these and written as HTML (<see cref="ReportHtml"/>) or PDF (<see cref="ReportPdf"/>).
/// </summary>
public sealed class ReportDocument(string title)
{
    public string Title { get; } = title;

    /// <summary>A line under the title: what was analyzed, and when.</summary>
    public string Subtitle { get; set; } = "";

    public DateTime CreatedUtc { get; init; } = DateTime.UtcNow;

    public List<ReportBlock> Blocks { get; } = [];

    public ReportDocument Heading(string text, int level = 1)
    {
        Blocks.Add(new ReportHeading(text, level));
        return this;
    }

    public ReportDocument Text(string text, ReportTone tone = ReportTone.Normal)
    {
        Blocks.Add(new ReportParagraph(text, tone));
        return this;
    }

    public ReportDocument Facts(params (string Name, string Value)[] items)
    {
        Blocks.Add(new ReportFacts(items));
        return this;
    }

    public ReportDocument Table(IReadOnlyList<string> columns, IEnumerable<IReadOnlyList<ReportCell>> rows, IReadOnlyList<double>? weights = null, IReadOnlySet<int>? numeric = null)
    {
        Blocks.Add(new ReportTable(columns, [.. rows], weights, numeric));
        return this;
    }

    /// <summary>Write as PDF when the path ends in .pdf, otherwise as HTML.</summary>
    public void Save(string path)
    {
        var tmp = path + ".tmp";
        using (var f = File.Create(tmp))
        {
            if (Path.GetExtension(path).Equals(".pdf", StringComparison.OrdinalIgnoreCase))
            {
                ReportPdf.Write(this, f);
            }
            else
            {
                using var w = new StreamWriter(f, new System.Text.UTF8Encoding(false));
                ReportHtml.Write(this, w);
            }
        }

        File.Move(tmp, path, overwrite: true);
    }
}
