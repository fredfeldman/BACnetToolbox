using System.Globalization;
using System.IO.Compression;
using System.Text;

namespace BACnetToolbox.Project.Reports;

/// <summary>
/// A report as a PDF (A4 portrait), written directly: the two standard Helvetica fonts (nothing embedded, so any
/// PDF reader has them), WinAnsi text, compressed page contents, wrapped table cells with the header repeated on each
/// page, and "page n of N" at the foot. No PDF library [MIT: dependencies stay permissive, and this needs none].
/// Characters outside WinAnsi are replaced (arrows by "->", other symbols by "?").
/// </summary>
public static class ReportPdf
{
    private const double PageWidth = 595.28;
    private const double PageHeight = 841.89;
    private const double Margin = 42;
    private const double FooterSpace = 22;
    private const double CellPad = 3;
    private const int MaxCellLines = 40;

    public static void Write(ReportDocument doc, Stream output)
    {
        var layout = new Layout();
        layout.Lay(doc);
        WriteFile(doc, layout.Pages, output);
    }

    // ---- layout --------------------------------------------------------------------------------

    internal enum Font
    {
        Regular,
        Bold,
    }

    private sealed class Page
    {
        public StringBuilder Ops { get; } = new();
    }

    private sealed class Layout
    {
        private const double Width = PageWidth - (2 * Margin);
        private double _y;

        public List<Page> Pages { get; } = [];

        private Page Current => Pages[^1];

        public void Lay(ReportDocument doc)
        {
            NewPage();
            foreach (var line in Wrap(doc.Title, Font.Bold, 16, Width))
            {
                TextLine(line, Font.Bold, 16, ReportTone.Normal, Margin);
            }

            if (doc.Subtitle.Length > 0)
            {
                _y -= 2;
                foreach (var line in Wrap(doc.Subtitle, Font.Regular, 9, Width))
                {
                    TextLine(line, Font.Regular, 9, ReportTone.Muted, Margin);
                }
            }

            _y -= 6;
            foreach (var block in doc.Blocks)
            {
                switch (block)
                {
                    case ReportHeading h:
                        Heading(h);
                        break;
                    case ReportParagraph p:
                        foreach (var line in Wrap(p.Text, Font.Regular, 9, Width))
                        {
                            TextLine(line, Font.Regular, 9, p.Tone, Margin);
                        }

                        _y -= 3;
                        break;
                    case ReportFacts f:
                        Facts(f);
                        break;
                    case ReportBadges b:
                        Badges(b);
                        break;
                    case ReportTable t:
                        Table(t);
                        break;
                }
            }
        }

        private void NewPage()
        {
            Pages.Add(new Page());
            _y = PageHeight - Margin;
        }

        /// <summary>Start a new page unless <paramref name="height"/> fits above the footer.</summary>
        private void Ensure(double height)
        {
            if (_y - height < Margin + FooterSpace)
            {
                NewPage();
            }
        }

        private void TextLine(string text, Font font, double size, ReportTone tone, double x)
        {
            var lh = size * 1.3;
            Ensure(lh);
            _y -= lh;
            Text(Current, text, font, size, tone, x, _y + (size * 0.25));
        }

        private void Heading(ReportHeading h)
        {
            var size = h.Level <= 1 ? 12.5 : 10.5;
            var lines = Wrap(h.Text, Font.Bold, size, Width);

            // Keep a heading with what follows it (a table's header and a first row of a few lines).
            Ensure((lines.Count * size * 1.3) + 90);
            _y -= h.Level <= 1 ? 10 : 5;
            foreach (var line in lines)
            {
                TextLine(line, Font.Bold, size, h.Level <= 1 ? ReportTone.Normal : ReportTone.Muted, Margin);
            }

            _y -= 2;
        }

        private void Facts(ReportFacts f)
        {
            if (f.Items.Count == 0)
            {
                return;
            }

            const double Size = 9;
            var nameWidth = Math.Min(170, f.Items.Max(i => Measure(i.Name, Font.Regular, Size)) + 12);
            foreach (var (name, value) in f.Items)
            {
                var names = Wrap(name, Font.Regular, Size, nameWidth - 8);
                var values = Wrap(value, Font.Regular, Size, Width - nameWidth);
                var lines = Math.Max(names.Count, values.Count);
                var lh = Size * 1.3;
                Ensure(lines * lh);
                for (var i = 0; i < lines; i++)
                {
                    _y -= lh;
                    var baseline = _y + (Size * 0.25);
                    if (i < names.Count)
                    {
                        Text(Current, names[i], Font.Regular, Size, ReportTone.Muted, Margin, baseline);
                    }

                    if (i < values.Count)
                    {
                        Text(Current, values[i], Font.Regular, Size, ReportTone.Normal, Margin + nameWidth, baseline);
                    }
                }
            }

            _y -= 4;
        }

        private void Badges(ReportBadges b)
        {
            const double Size = 9.5;
            var lh = Size * 1.4;
            Ensure(lh);
            _y -= lh;
            var x = Margin;
            foreach (var item in b.Items)
            {
                var w = Measure(item.Text, Font.Bold, Size);
                if (x + w > Margin + Width && x > Margin)
                {
                    Ensure(lh);
                    _y -= lh;
                    x = Margin;
                }

                Text(Current, item.Text, Font.Bold, Size, item.Tone, x, _y + (Size * 0.25));
                x += w + 16;
            }

            _y -= 4;
        }

        private void Table(ReportTable t)
        {
            const double Size = 8;
            var lh = Size * 1.25;
            var cols = t.Columns.Count;
            if (cols == 0)
            {
                return;
            }

            var widths = ColumnWidths(t, Size);
            var header = t.Columns.Select((c, i) => Wrap(c, Font.Bold, Size, widths[i] - (2 * CellPad))).ToList();
            var headerHeight = (header.Max(l => l.Count) * lh) + (2 * CellPad);

            void DrawHeader()
            {
                Ensure(headerHeight + lh + (2 * CellPad));
                var top = _y;
                Fill(Current, Margin, top - headerHeight, Width, headerHeight, 0.965, 0.973, 0.98);
                var x = Margin;
                for (var i = 0; i < cols; i++)
                {
                    var right = t.Numeric?.Contains(i) == true;
                    for (var k = 0; k < header[i].Count; k++)
                    {
                        var tx = right ? x + widths[i] - CellPad - Measure(header[i][k], Font.Bold, Size) : x + CellPad;
                        Text(Current, header[i][k], Font.Bold, Size, ReportTone.Normal, tx, top - CellPad - ((k + 1) * lh) + (Size * 0.25));
                    }

                    x += widths[i];
                }

                _y = top - headerHeight;
                Rule(Current, Margin, _y, Margin + Width);
            }

            _y -= 2;
            DrawHeader();
            foreach (var row in t.Rows)
            {
                var cells = new List<List<string>>(cols);
                for (var i = 0; i < cols; i++)
                {
                    var text = i < row.Count ? row[i].Text : "";
                    var lines = Wrap(text, Font.Regular, Size, widths[i] - (2 * CellPad));
                    if (lines.Count > MaxCellLines)
                    {
                        lines = [.. lines.Take(MaxCellLines - 1), "…"];
                    }

                    cells.Add(lines);
                }

                var height = (Math.Max(1, cells.Max(c => c.Count)) * lh) + (2 * CellPad);
                if (_y - height < Margin + FooterSpace)
                {
                    NewPage();
                    DrawHeader();
                }

                var top = _y;
                var x = Margin;
                for (var i = 0; i < cols; i++)
                {
                    var tone = i < row.Count ? row[i].Tone : ReportTone.Normal;
                    var font = tone is ReportTone.Good or ReportTone.Warn or ReportTone.Bad ? Font.Bold : Font.Regular;
                    var right = t.Numeric?.Contains(i) == true;
                    for (var k = 0; k < cells[i].Count; k++)
                    {
                        var line = cells[i][k];
                        var tx = right ? x + widths[i] - CellPad - Measure(line, font, Size) : x + CellPad;
                        Text(Current, line, font, Size, tone, tx, top - CellPad - ((k + 1) * lh) + (Size * 0.25));
                    }

                    x += widths[i];
                }

                _y = top - height;
                Rule(Current, Margin, _y, Margin + Width);
            }

            _y -= 6;
        }

        private static double LongestWord(string text, Font font, double size)
        {
            var max = 0.0;
            foreach (var w in text.Split([' ', '\n'], StringSplitOptions.RemoveEmptyEntries))
            {
                max = Math.Max(max, Measure(w, font, size));
            }

            return max;
        }

        /// <summary>Column widths that fill the page: from the weights, or from each column's text, never narrower than its longest header word.</summary>
        private static double[] ColumnWidths(ReportTable t, double size)
        {
            var cols = t.Columns.Count;
            var minimum = new double[cols];
            var natural = new double[cols];
            for (var i = 0; i < cols; i++)
            {
                // At least as wide as the longest word in the header and (up to 130 pt) in the cells, so words are not split.
                var word = LongestWord(t.Columns[i], Font.Bold, size);
                var longest = Measure(t.Columns[i], Font.Bold, size);
                foreach (var row in t.Rows)
                {
                    if (i < row.Count)
                    {
                        var font = row[i].Tone is ReportTone.Good or ReportTone.Warn or ReportTone.Bad ? Font.Bold : Font.Regular;
                        word = Math.Max(word, Math.Min(130, LongestWord(row[i].Text, font, size)));
                        longest = Math.Max(longest, Math.Min(260, Measure(row[i].Text, font, size)));
                    }
                }

                minimum[i] = Math.Max(22, word + (2 * CellPad) + 0.5);

                natural[i] = longest + (2 * CellPad);
            }

            var basis = t.Weights is { } w && w.Count == cols ? [.. w] : natural;
            var widths = new double[cols];
            var fixedCols = new bool[cols];

            // Give each column its share; a column whose share is below its minimum gets the minimum, and the rest share what is left.
            for (var pass = 0; pass < cols; pass++)
            {
                var free = Width - Enumerable.Range(0, cols).Where(i => fixedCols[i]).Sum(i => widths[i]);
                var total = Enumerable.Range(0, cols).Where(i => !fixedCols[i]).Sum(i => basis[i]);
                var changed = false;
                for (var i = 0; i < cols; i++)
                {
                    if (fixedCols[i])
                    {
                        continue;
                    }

                    widths[i] = total <= 0 ? free / cols : free * basis[i] / total;
                    if (widths[i] < minimum[i])
                    {
                        widths[i] = minimum[i];
                        fixedCols[i] = true;
                        changed = true;
                    }
                }

                if (!changed)
                {
                    break;
                }
            }

            // When the minimums alone are wider than the page, shrink everything to fit.
            var sum = widths.Sum();
            if (sum > Width)
            {
                for (var i = 0; i < cols; i++)
                {
                    widths[i] *= Width / sum;
                }
            }

            return widths;
        }
    }

    // ---- drawing -------------------------------------------------------------------------------

    private static void Text(Page page, string text, Font font, double size, ReportTone tone, double x, double y)
    {
        if (text.Length == 0)
        {
            return;
        }

        var (r, g, b) = Colour(tone);
        page.Ops.Append(Inv($"BT /{(font == Font.Bold ? "F2" : "F1")} {size:0.##} Tf {r:0.###} {g:0.###} {b:0.###} rg {x:0.##} {y:0.##} Td ("));
        page.Ops.Append(Escape(text));
        page.Ops.Append(") Tj ET\n");
    }

    private static void Rule(Page page, double x1, double y, double x2) =>
        page.Ops.Append(Inv($"0.816 0.843 0.871 RG 0.5 w {x1:0.##} {y:0.##} m {x2:0.##} {y:0.##} l S\n"));

    private static void Fill(Page page, double x, double y, double w, double h, double r, double g, double b) =>
        page.Ops.Append(Inv($"{r:0.###} {g:0.###} {b:0.###} rg {x:0.##} {y:0.##} {w:0.##} {h:0.##} re f\n"));

    private static (double R, double G, double B) Colour(ReportTone tone) => tone switch
    {
        ReportTone.Good => (0.102, 0.498, 0.216),
        ReportTone.Warn => (0.604, 0.404, 0),
        ReportTone.Bad => (0.812, 0.133, 0.18),
        ReportTone.Muted => (0.42, 0.45, 0.49),
        _ => (0.106, 0.122, 0.141),
    };

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    // ---- text ----------------------------------------------------------------------------------

    /// <summary>Break text into lines no wider than <paramref name="width"/>; words that are too long are split.</summary>
    internal static List<string> Wrap(string text, Font font, double size, double width)
    {
        var lines = new List<string>();
        foreach (var paragraph in text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n'))
        {
            var line = new StringBuilder();
            foreach (var word in paragraph.Split(' '))
            {
                var candidate = line.Length == 0 ? word : line + " " + word;
                if (Measure(candidate, font, size) <= width + 0.01)
                {
                    line.Clear().Append(candidate);
                    continue;
                }

                if (line.Length > 0)
                {
                    lines.Add(line.ToString());
                    line.Clear();
                }

                // A word wider than the column: split it where it fills a line.
                var rest = word;
                while (Measure(rest, font, size) > width + 0.01 && rest.Length > 1)
                {
                    var n = 1;
                    while (n < rest.Length && Measure(rest[..(n + 1)], font, size) <= width + 0.01)
                    {
                        n++;
                    }

                    lines.Add(rest[..n]);
                    rest = rest[n..];
                }

                line.Append(rest);
            }

            lines.Add(line.ToString());
        }

        return lines;
    }

    internal static double Measure(string text, Font font, double size)
    {
        var widths = font == Font.Bold ? BoldWidths : RegularWidths;
        var total = 0;
        foreach (var b in ToWinAnsi(text))
        {
            total += b is >= 32 and <= 126 ? widths[b - 32] : 556;
        }

        return total * size / 1000;
    }

    /// <summary>Text in WinAnsiEncoding (Windows-1252), written out by hand so no code-page provider is needed.</summary>
    internal static byte[] ToWinAnsi(string text)
    {
        var bytes = new List<byte>(text.Length);
        foreach (var c in text)
        {
            switch (c)
            {
                case < '\u0080':
                    bytes.Add(c < ' ' ? (byte)' ' : (byte)c);
                    break;
                case >= ' ' and <= 'ÿ':
                    bytes.Add((byte)c);
                    break;
                default:
                    var mapped = c switch
                    {
                        '€' => 0x80, '‚' => 0x82, 'ƒ' => 0x83, '„' => 0x84, '…' => 0x85, '†' => 0x86, '‡' => 0x87, 'ˆ' => 0x88,
                        '‰' => 0x89, 'Š' => 0x8A, '‹' => 0x8B, 'Œ' => 0x8C, 'Ž' => 0x8E, '‘' => 0x91, '’' => 0x92, '“' => 0x93,
                        '”' => 0x94, '•' => 0x95, '–' => 0x96, '—' => 0x97, '˜' => 0x98, '™' => 0x99, 'š' => 0x9A, '›' => 0x9B,
                        'œ' => 0x9C, 'ž' => 0x9E, 'Ÿ' => 0x9F,
                        _ => -1,
                    };
                    if (mapped >= 0)
                    {
                        bytes.Add((byte)mapped);
                    }
                    else
                    {
                        var replacement = c switch
                        {
                            '→' => "->", '←' => "<-", '↔' => "<->", '≥' => ">=", '≤' => "<=", '≠' => "!=", '≈' => "~", 'Ω' => "ohm", '✓' => "ok", '×' => "x",
                            _ => "?",
                        };
                        bytes.AddRange(replacement.Select(x => (byte)x));
                    }

                    break;
            }
        }

        return [.. bytes];
    }

    private static string Escape(string text)
    {
        var sb = new StringBuilder(text.Length + 8);
        foreach (var b in ToWinAnsi(text))
        {
            switch (b)
            {
                case (byte)'(' or (byte)')' or (byte)'\\':
                    sb.Append('\\').Append((char)b);
                    break;
                case >= 32 and <= 126:
                    sb.Append((char)b);
                    break;
                default:
                    sb.Append('\\').Append(Convert.ToString(b, 8).PadLeft(3, '0'));
                    break;
            }
        }

        return sb.ToString();
    }

    // Advance widths of characters 32–126 in 1/1000 em, from Adobe's Helvetica and Helvetica-Bold AFM files.
    private static readonly int[] RegularWidths =
    [
        278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
        1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
        667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
        333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
        556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
    ];

    private static readonly int[] BoldWidths =
    [
        278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
        556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
        975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
        667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
        333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
        611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
    ];

    // ---- file ----------------------------------------------------------------------------------

    private static void WriteFile(ReportDocument doc, List<Page> pages, Stream output)
    {
        // Object numbers: 1 catalog, 2 page tree, 3 Helvetica, 4 Helvetica-Bold, 5 info, then a page and its contents per page.
        var objects = new List<byte[]>();
        var pageIds = Enumerable.Range(0, pages.Count).Select(i => 6 + (2 * i)).ToList();
        objects.Add(Ascii("<< /Type /Catalog /Pages 2 0 R >>"));
        objects.Add(Ascii($"<< /Type /Pages /Kids [{string.Join(" ", pageIds.Select(id => $"{id} 0 R"))}] /Count {pages.Count} >>"));
        objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"));
        objects.Add(Ascii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"));
        objects.Add(Ascii($"<< /Title {PdfText(doc.Title)} /Producer {PdfText("BACnet Tool Box")} /CreationDate (D:{doc.CreatedUtc:yyyyMMddHHmmss}Z) >>"));
        for (var i = 0; i < pages.Count; i++)
        {
            var footer = new Page();
            var label = $"{doc.Title} · page {i + 1} of {pages.Count}";
            Text(footer, label, Font.Regular, 7.5, ReportTone.Muted, PageWidth - Margin - Measure(label, Font.Regular, 7.5), Margin - 4);
            var content = Encoding.Latin1.GetBytes(pages[i].Ops.ToString() + footer.Ops);
            using var packed = new MemoryStream();
            using (var z = new ZLibStream(packed, CompressionLevel.Optimal, leaveOpen: true))
            {
                z.Write(content);
            }

            objects.Add(Ascii(Inv($"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PageWidth:0.##} {PageHeight:0.##}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {pageIds[i] + 1} 0 R >>")));
            objects.Add([.. Ascii($"<< /Length {packed.Length} /Filter /FlateDecode >>\nstream\n"), .. packed.ToArray(), .. Ascii("\nendstream")]);
        }

        var offsets = new List<long>();
        var start = output.Position;
        void Put(byte[] bytes) => output.Write(bytes);
        Put([.. Ascii("%PDF-1.4\n%"), 0xE2, 0xE3, 0xCF, 0xD3, (byte)'\n']);
        for (var i = 0; i < objects.Count; i++)
        {
            offsets.Add(output.Position - start);
            Put(Ascii($"{i + 1} 0 obj\n"));
            Put(objects[i]);
            Put(Ascii("\nendobj\n"));
        }

        var xref = output.Position - start;
        var sb = new StringBuilder();
        sb.Append(CultureInfo.InvariantCulture, $"xref\n0 {objects.Count + 1}\n0000000000 65535 f \n");
        foreach (var o in offsets)
        {
            sb.Append(CultureInfo.InvariantCulture, $"{o:D10} 00000 n \n");
        }

        sb.Append(CultureInfo.InvariantCulture, $"trailer\n<< /Size {objects.Count + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xref}\n%%EOF\n");
        Put(Ascii(sb.ToString()));
    }

    /// <summary>A text string for the document information: UTF-16BE with a byte-order mark, in hex.</summary>
    private static string PdfText(string s) => "<FEFF" + Convert.ToHexString(Encoding.BigEndianUnicode.GetBytes(s)) + ">";

    private static byte[] Ascii(string s) => Encoding.ASCII.GetBytes(s);
}
