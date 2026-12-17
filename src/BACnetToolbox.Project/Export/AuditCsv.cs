using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Project.Export;

/// <summary>One audit log record as columns: what the app's Audit tab shows and the CSV holds.</summary>
public sealed record AuditLine(
    ulong Sequence,
    string Time,
    string Operation,
    string TargetDevice,
    string Target,
    string Value,
    string Previous,
    string Source,
    string Result,
    string Comment)
{
    /// <summary>The change was refused or failed (a notification with a Result).</summary>
    public bool Failed { get; init; }

    /// <summary>The whole record as one line, for the details box and copying.</summary>
    public required string Text { get; init; }
}

/// <summary>
/// Audit log records [135-2020 §12.66] as rows and as CSV: one row per record, time stamps as the device recorded
/// them (ISO 8601), text fields guarded against spreadsheet formulas.
/// </summary>
public static class AuditCsv
{
    private const string Header = "sequence,time,operation,target_device,target,value,previous,source,result,comment";

    public static AuditLine Line(AuditLogRecordResult r)
    {
        var record = r.Record;
        var time = TrendCsv.Timestamp(record.Timestamp);
        switch (record.Kind)
        {
            case AuditLogDatumKind.TimeChange:
                var moved = record.TimeChange ?? 0;
                return new AuditLine(r.SequenceNumber, time, "time-change", "", "", $"{(moved >= 0 ? "+" : "")}{moved.ToString("0.##", CultureInfo.InvariantCulture)} s", "", "", "", "The device's clock was changed by this much.")
                {
                    Text = r.ToString(),
                };
            case AuditLogDatumKind.LogStatus:
                return new AuditLine(r.SequenceNumber, time, "log-status", "", "", LogStatus(record.LogStatus), "", "", "", "")
                {
                    Text = r.ToString(),
                };
        }

        var n = record.Notification!;
        var obj = n.TargetObject ?? new ObjectIdentifier(ObjectType.Device, ObjectIdentifier.MaxInstance);
        string Values(IReadOnlyList<BacnetValue>? values) =>
            values is { Count: > 0 } v
                ? string.Join(", ", v.Select(x => n.TargetProperty is { } p ? BacnetText.FormatValue(obj, p.Property, x) : x.ToString()))
                : "";
        var target = new List<string>();
        if (n.TargetObject is { } o)
        {
            target.Add(o.ToString());
        }

        if (n.TargetProperty is { } prop)
        {
            target.Add(BacnetNames.Of(prop.Property) + (prop.ArrayIndex is { } i ? $"[{i}]" : ""));
        }

        if (n.TargetPriority is { } pr)
        {
            target.Add($"@{pr}");
        }

        var source = n.SourceDevice.ToString();
        if (n.SourceObject is { } so)
        {
            source += $" ({so})";
        }

        if (n.SourceUserId is { } user)
        {
            source += $" user {user}{(n.SourceUserRole is { } role ? $" role {role}" : "")}";
        }

        var comment = string.Join(" / ", new[] { n.SourceComment?.Value, n.TargetComment?.Value }.Where(c => !string.IsNullOrEmpty(c)));
        return new AuditLine(r.SequenceNumber, time, BacnetNames.Of(n.Operation), n.TargetDevice.ToString(), string.Join(" ", target),
            Values(n.TargetValue), Values(n.CurrentValue), source, n.Result is { } err ? $"failed {err}" : "ok", comment)
        {
            Failed = n.Result is not null,
            Text = r.ToString(),
        };
    }

    public static void Write(TextWriter output, IEnumerable<AuditLogRecordResult> records)
    {
        output.WriteLine(Header);
        foreach (var l in records.Select(Line))
        {
            output.WriteLine(string.Join(",",
                l.Sequence.ToString(CultureInfo.InvariantCulture),
                l.Time,
                l.Operation,
                Field(l.TargetDevice),
                Field(l.Target),
                Field(l.Value),
                Field(l.Previous),
                Field(l.Source),
                Field(l.Result),
                Field(l.Comment)));
        }
    }

    private static string LogStatus(BacnetBitString? bits)
    {
        if (bits is null)
        {
            return "";
        }

        string[] names = ["log-disabled", "buffer-purged", "log-interrupted"];
        var set = Enumerable.Range(0, Math.Min(bits.Count, names.Length)).Where(i => bits[i]).Select(i => names[i]).ToList();
        return set.Count == 0 ? "normal" : string.Join(", ", set);
    }

    /// <summary>
    /// A CSV field: quoted when needed, and text a spreadsheet would run as a formula (=, +, -, @ first, unless it is a
    /// number) gets a leading apostrophe. Comments and values come from devices, so they are not trusted.
    /// </summary>
    internal static string Field(string s)
    {
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@' or '\t' or '\r'
            && !double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out _))
        {
            s = "'" + s;
        }

        return s.Contains(',', StringComparison.Ordinal) || s.Contains('"', StringComparison.Ordinal) || s.Contains('\n', StringComparison.Ordinal) || s.Contains('\r', StringComparison.Ordinal)
            ? "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""
            : s;
    }
}
