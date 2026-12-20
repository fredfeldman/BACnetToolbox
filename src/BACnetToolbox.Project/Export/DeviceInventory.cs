using System.Globalization;
using System.IO.Compression;
using System.Security;
using System.Text;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Project.Model;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Project.Export;

/// <summary>
/// The device inventory [PLAN §3.11]: for each discovered device, what its Device object says about it
/// (name, vendor, model, firmware, application version, protocol revision, location, description, object count),
/// written as CSV or as an Excel workbook. Reading is read-only: ReadPropertyMultiple, or ReadProperty each.
/// </summary>
public static class DeviceInventory
{
    public static readonly string[] Columns =
    [
        "Instance", "Name", "Address", "Network", "Vendor ID", "Vendor", "Model", "Firmware", "Application",
        "Protocol revision", "Max APDU", "Segmentation", "Objects", "Location", "Description", "Problem",
    ];

    /// <summary>Read one device's details. A device that does not answer comes back with <see cref="SiteDevice.Problem"/> set.</summary>
    public static async Task<SiteDevice> ReadAsync(DeviceExplorer explorer, DiscoveredDevice device, CancellationToken cancellationToken = default)
    {
        var row = SiteDevice.From(device);
        try
        {
            var info = await explorer.ReadDeviceInfoAsync(device, cancellationToken).ConfigureAwait(false);
            row.Name = info.Name ?? "";
            row.VendorName = info.Text(PropertyIdentifier.VendorName) ?? "";
            row.Model = info.Text(PropertyIdentifier.ModelName) ?? "";
            row.Firmware = info.Text(PropertyIdentifier.FirmwareRevision) ?? "";
            row.ApplicationVersion = info.Text(PropertyIdentifier.ApplicationSoftwareVersion) ?? "";
            row.ProtocolRevision = info.Unsigned(PropertyIdentifier.ProtocolRevision)?.ToString(CultureInfo.InvariantCulture) ?? "";
            row.Location = info.Text(PropertyIdentifier.Location) ?? "";
            row.Description = info.Text(PropertyIdentifier.Description) ?? "";
            if (info.Find(PropertyIdentifier.ObjectName) is { Error: { } error })
            {
                row.Problem = $"Object_Name: {BacnetNames.Of(error.Code)}";
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            row.Problem = ex is TimeoutException or OperationCanceledException ? "no answer" : ex.Message;
            return row;
        }

        try
        {
            var size = await explorer.Client.ReadPropertyAsync(device.Address, device.IAm.Device, PropertyIdentifier.ObjectList, 0, cancellationToken).ConfigureAwait(false);
            if (size is [BacnetValue.UnsignedValue n])
            {
                row.ObjectCount = (int)n.Value;
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Some devices refuse index 0 of Object_List; the count stays empty.
        }

        return row;
    }

    /// <summary>Read every device, a few at a time.</summary>
    public static async Task<List<SiteDevice>> ReadAllAsync(DeviceExplorer explorer, IEnumerable<DiscoveredDevice> devices, IProgress<(int Done, int Total)>? progress = null, int parallel = 4, CancellationToken cancellationToken = default)
    {
        var list = devices.OrderBy(d => d.Instance).ToList();
        var rows = new SiteDevice[list.Count];
        var done = 0;
        using var gate = new SemaphoreSlim(Math.Max(1, parallel));
        await Task.WhenAll(list.Select(async (d, i) =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                rows[i] = await ReadAsync(explorer, d, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
                progress?.Report((Interlocked.Increment(ref done), list.Count));
            }
        })).ConfigureAwait(false);
        return [.. rows];
    }

    public static IReadOnlyList<string> Cells(SiteDevice d) =>
    [
        d.Instance.ToString(CultureInfo.InvariantCulture), d.Name, d.Address, d.Network?.ToString(CultureInfo.InvariantCulture) ?? "",
        d.VendorId.ToString(CultureInfo.InvariantCulture), d.VendorName, d.Model, d.Firmware, d.ApplicationVersion, d.ProtocolRevision,
        d.MaxApdu.ToString(CultureInfo.InvariantCulture), Enum.TryParse<Segmentation>(d.Segmentation, true, out var seg) ? BacnetNames.Of(seg) : d.Segmentation, d.ObjectCount?.ToString(CultureInfo.InvariantCulture) ?? "",
        d.Location, d.Description, d.Problem,
    ];

    // ---- CSV -----------------------------------------------------------------------------------

    /// <summary>Comma-separated, UTF-8 with a byte-order mark so Excel reads the accents and symbols.</summary>
    public static void WriteCsv(string path, IEnumerable<SiteDevice> devices)
    {
        using var w = new StreamWriter(path, false, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        WriteCsv(w, devices);
    }

    public static void WriteCsv(TextWriter w, IEnumerable<SiteDevice> devices)
    {
        w.WriteLine(string.Join(",", Columns.Select(Quote)));
        foreach (var d in devices)
        {
            w.WriteLine(string.Join(",", Cells(d).Select(Quote)));
        }
    }

    private static string Quote(string s)
    {
        // Leading = + - @ would make a spreadsheet treat device text as a formula.
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' && !double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out _))
        {
            s = "'" + s;
        }

        return s.IndexOfAny([',', '"', '\n', '\r']) >= 0 ? "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : s;
    }

    // ---- Excel ---------------------------------------------------------------------------------

    /// <summary>
    /// An Excel workbook (.xlsx, Office Open XML) with one sheet, a bold frozen header row, an auto-filter and
    /// numbers stored as numbers. Written directly, without a spreadsheet library.
    /// </summary>
    public static void WriteXlsx(string path, IEnumerable<SiteDevice> devices, string sheetName = "Devices")
    {
        using var file = File.Create(path);
        WriteXlsx(file, devices, sheetName);
    }

    public static void WriteXlsx(Stream stream, IEnumerable<SiteDevice> devices, string sheetName = "Devices")
    {
        var rows = new List<IReadOnlyList<string>> { Columns };
        rows.AddRange(devices.Select(Cells));
        WriteXlsx(stream, rows, sheetName, numericColumns: new HashSet<int> { 0, 3, 4, 9, 10, 12 });
    }

    public static void WriteXlsx(Stream stream, IReadOnlyList<IReadOnlyList<string>> rows, string sheetName, IReadOnlySet<int> numericColumns)
    {
        using var zip = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true);
        void Entry(string name, string content)
        {
            using var w = new StreamWriter(zip.CreateEntry(name, CompressionLevel.Optimal).Open(), new UTF8Encoding(false));
            w.Write(content);
        }

        Entry("[Content_Types].xml", """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
            <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
            <Default Extension="xml" ContentType="application/xml"/>
            <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
            <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
            <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
            </Types>
            """);
        Entry("_rels/.rels", """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
            <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
            </Relationships>
            """);
        Entry("xl/workbook.xml", $"""
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
            <sheets><sheet name="{Xml(sheetName)}" sheetId="1" r:id="rId1"/></sheets>
            <definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">'{Xml(sheetName)}'!$A$1:${Column(rows[0].Count - 1)}${rows.Count}</definedName></definedNames>
            </workbook>
            """);
        Entry("xl/_rels/workbook.xml.rels", """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
            <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
            <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
            </Relationships>
            """);
        Entry("xl/styles.xml", """
            <?xml version="1.0" encoding="UTF-8" standalone="yes"?>
            <styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
            <fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
            <fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
            <borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
            <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
            <cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
            </styleSheet>
            """);

        var widths = Enumerable.Range(0, rows[0].Count).Select(c => Math.Clamp(rows.Max(r => c < r.Count ? r[c].Length : 0) + 2, 8, 60)).ToList();
        var sheet = new StringBuilder();
        sheet.Append("""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>""").Append('\n');
        sheet.Append("""<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">""");
        sheet.Append("""<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>""");
        sheet.Append("<cols>");
        for (var c = 0; c < widths.Count; c++)
        {
            sheet.Append(CultureInfo.InvariantCulture, $"""<col min="{c + 1}" max="{c + 1}" width="{widths[c]}" customWidth="1"/>""");
        }

        sheet.Append("</cols><sheetData>");
        for (var r = 0; r < rows.Count; r++)
        {
            sheet.Append(CultureInfo.InvariantCulture, $"""<row r="{r + 1}">""");
            for (var c = 0; c < rows[r].Count; c++)
            {
                var v = rows[r][c];
                if (v.Length == 0)
                {
                    continue;
                }

                var cell = $"{Column(c)}{r + 1}";
                if (r > 0 && numericColumns.Contains(c) && double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out _))
                {
                    sheet.Append(CultureInfo.InvariantCulture, $"""<c r="{cell}"><v>{v}</v></c>""");
                }
                else
                {
                    sheet.Append(CultureInfo.InvariantCulture, $"""<c r="{cell}" t="inlineStr"{(r == 0 ? " s=\"1\"" : "")}><is><t xml:space="preserve">{Xml(v)}</t></is></c>""");
                }
            }

            sheet.Append("</row>");
        }

        sheet.Append(CultureInfo.InvariantCulture, $"""</sheetData><autoFilter ref="A1:{Column(rows[0].Count - 1)}{rows.Count}"/></worksheet>""");
        Entry("xl/worksheets/sheet1.xml", sheet.ToString());
    }

    /// <summary>Column letters: 0 → A, 25 → Z, 26 → AA.</summary>
    public static string Column(int index)
    {
        var s = "";
        for (index++; index > 0; index = (index - 1) / 26)
        {
            s = (char)('A' + ((index - 1) % 26)) + s;
        }

        return s;
    }

    /// <summary>XML-escape, dropping control characters XML 1.0 does not allow.</summary>
    private static string Xml(string s) =>
        SecurityElement.Escape(new string([.. s.Where(ch => ch is '\t' or '\n' or '\r' || ch >= ' ')])) ?? "";
}
