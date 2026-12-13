using System.Globalization;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Project.Reports;

/// <summary>
/// The printable reports [PLAN §3.11]: the BACnet/IP health report (findings, broadcasters, per-device traffic,
/// failed transactions), the MS/TP bus report (ring, timing, errors per node, events, hints) and the compliance
/// report, each as a <see cref="ReportDocument"/> to write as HTML or PDF.
/// </summary>
public static class HealthReports
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static ReportDocument Ip(IpAnalysisReport r, string source, int maxDevices = 200, int maxTransactions = 200)
    {
        var doc = new ReportDocument("BACnet/IP health report")
        {
            Subtitle = source + (r.First is { } f ? string.Create(Inv, $" · {f.ToLocalTime():yyyy-MM-dd HH:mm:ss} for {Duration(r.Duration)}") : ""),
        };
        var problems = r.Findings.Count(x => x.Severity == FindingSeverity.Problem);
        var warnings = r.Findings.Count(x => x.Severity == FindingSeverity.Warning);
        doc.Blocks.Add(new ReportBadges(
        [
            new ReportCell($"{problems} problem{(problems == 1 ? "" : "s")}", problems > 0 ? ReportTone.Bad : ReportTone.Good),
            new ReportCell($"{warnings} warning{(warnings == 1 ? "" : "s")}", warnings > 0 ? ReportTone.Warn : ReportTone.Good),
            new ReportCell($"{r.Findings.Count - problems - warnings} for information", ReportTone.Muted),
        ]));
        doc.Facts(
            ("Frames", string.Create(Inv, $"{r.Packets:N0} ({r.Bacnet:N0} BACnet/IP, {r.Malformed:N0} malformed)")),
            ("Addresses", r.Devices.Count.ToString(Inv)),
            ("Transactions", r.Transactions.Count.ToString("N0", Inv)),
            ("Services", r.Services.Count == 0 ? "—" : string.Join(", ", r.Services.Take(12).Select(s => string.Create(Inv, $"{s.Key} {s.Value:N0}")))));

        doc.Heading("Health checks");
        if (r.Findings.Count == 0)
        {
            doc.Text("Nothing found: no storms, duplicates, routing conflicts, BVLC NAKs or malformed packets.", ReportTone.Good);
        }
        else
        {
            doc.Table(["Severity", "Check", "Finding", "Who", "First seen", "Count"],
                r.Findings.OrderByDescending(x => x.Severity).Select(x => (IReadOnlyList<ReportCell>)
                [
                    new(x.Severity.ToString(), Tone(x.Severity)), x.Kind, x.Text, x.Who ?? "",
                    x.First is { } t ? t.ToLocalTime().ToString("HH:mm:ss", Inv) : "", x.Count.ToString("N0", Inv),
                ]),
                [7, 11, 46, 16, 8, 6], new HashSet<int> { 5 });
        }

        if (r.Broadcasters.Count > 0)
        {
            doc.Heading("Broadcasters");
            doc.Table(["Source", "Broadcasts", "Per minute"],
                r.Broadcasters.Take(30).Select(b => (IReadOnlyList<ReportCell>)[b.Source, b.Count.ToString("N0", Inv), b.PerMinute.ToString("0.0", Inv)]),
                [60, 20, 20], new HashSet<int> { 1, 2 });
        }

        var devices = r.Devices.Where(d => d.RequestsReceived > 0 || d.RequestsSent > 0 || d.Instance is not null).ToList();
        if (devices.Count > 0)
        {
            doc.Heading("Traffic per device");
            doc.Table(["Address", "Device", "Requests in", "Requests out", "Replies", "Timeouts", "Retries", "Rejects", "Aborts", "Errors", "Median ms", "Max ms", "COV"],
                devices.Take(maxDevices).Select(d =>
                {
                    var sorted = d.LatencyMs.Order().ToList();
                    return (IReadOnlyList<ReportCell>)
                    [
                        d.Address, d.Instance?.ToString(Inv) ?? "", N(d.RequestsReceived), N(d.RequestsSent), N(d.Replies),
                        new(N(d.Timeouts), d.Timeouts > 0 ? ReportTone.Bad : ReportTone.Normal), new(N(d.Retries), d.Retries > 0 ? ReportTone.Warn : ReportTone.Normal),
                        new(N(d.Rejects), d.Rejects > 0 ? ReportTone.Warn : ReportTone.Normal), new(N(d.Aborts), d.Aborts > 0 ? ReportTone.Warn : ReportTone.Normal),
                        string.Join("; ", d.Errors.Select(e => $"{e.Key} {e.Value}")),
                        sorted.Count == 0 ? "" : sorted[sorted.Count / 2].ToString("0.0", Inv), sorted.Count == 0 ? "" : sorted[^1].ToString("0.0", Inv), N(d.CovNotifications),
                    ];
                }),
                [17, 8, 7, 7, 7, 7, 6, 6, 6, 14, 7, 6, 5], new HashSet<int> { 2, 3, 4, 5, 6, 7, 8, 10, 11, 12 });
            if (devices.Count > maxDevices)
            {
                doc.Text($"… and {devices.Count - maxDevices} more addresses.", ReportTone.Muted);
            }
        }

        var bad = r.Transactions.Where(t => t.Outcome != "ok").ToList();
        if (bad.Count > 0)
        {
            doc.Heading($"Transactions that did not succeed ({bad.Count:N0})");
            doc.Table(["Time", "Client", "Server", "Invoke", "Service", "Outcome", "ms", "Retries"],
                bad.TakeLast(maxTransactions).Select(t => (IReadOnlyList<ReportCell>)
                [
                    t.Time.ToLocalTime().ToString("HH:mm:ss.fff", Inv), t.Client, t.Server, t.InvokeId.ToString(Inv), Protocol.BacnetNames.Of(t.Service),
                    new(t.Outcome, t.Outcome.StartsWith("timeout", StringComparison.OrdinalIgnoreCase) || t.Outcome.StartsWith("error", StringComparison.OrdinalIgnoreCase) ? ReportTone.Bad : ReportTone.Warn),
                    t.LatencyMs?.ToString("0.0", Inv) ?? "", t.Retries.ToString(Inv),
                ]),
                [11, 16, 16, 6, 17, 22, 6, 6], new HashSet<int> { 3, 6, 7 });
            if (bad.Count > maxTransactions)
            {
                doc.Text($"Showing the last {maxTransactions} of {bad.Count:N0}.", ReportTone.Muted);
            }
        }

        return doc;
    }

    public static ReportDocument Mstp(MstpBusReport r, string source)
    {
        var doc = new ReportDocument("MS/TP bus report")
        {
            Subtitle = string.Create(Inv, $"{source} · {Duration(TimeSpan.FromSeconds(r.DurationSeconds))} at {r.BaudRate} baud"),
        };
        var errors = r.HeaderCrcErrors + r.DataCrcErrors + r.TruncatedFrames + r.TooLongFrames + r.LineErrors;
        doc.Blocks.Add(new ReportBadges(
        [
            new ReportCell($"{r.ValidFrames:N0} good frames", ReportTone.Good),
            new ReportCell($"{errors:N0} errors", errors > 0 ? ReportTone.Bad : ReportTone.Good),
            new ReportCell($"{r.LostTokens} lost token{(r.LostTokens == 1 ? "" : "s")}", r.LostTokens > 0 ? ReportTone.Bad : ReportTone.Good),
            new ReportCell($"{r.Hints.Count} hint{(r.Hints.Count == 1 ? "" : "s")}", r.Hints.Count > 0 ? ReportTone.Warn : ReportTone.Muted),
        ]));

        var facts = new List<(string, string)>
        {
            ("Octets", string.Create(Inv, $"{r.Octets:N0} ({r.NoiseOctets:N0} noise), utilisation {100 * r.Utilisation:0.#}%")),
            ("Frames", string.Join(", ", r.FramesByType.OrderBy(kv => (byte)kv.Key).Select(kv => $"{MstpFrame.Describe(kv.Key)} {kv.Value:N0}"))),
            ("Errors", $"header CRC {r.HeaderCrcErrors}, data CRC {r.DataCrcErrors}, truncated {r.TruncatedFrames}, too long {r.TooLongFrames}, UART {r.LineErrors}"),
            ("Token ring", r.Ring.Count == 0 ? "—" : $"{string.Join(" → ", r.Ring)} → {r.Ring[0]}" + (r.RingChanges > 0 ? $" ({r.RingChanges} changes)" : "")),
            ("Token loop", r.TokenLoop.ToString()),
        };
        if (r.HighestMaster is { } hm)
        {
            facts.Add(("Max_Master", string.Create(Inv, $"highest master {hm}, polled up to {r.HighestPolled?.ToString(Inv) ?? "—"}, {100 * r.PollOverhead:0.#}% of the time on unanswered polls")
                + (r.SuggestedMaxMaster is { } s ? $"; suggest {s}" : "")));
        }

        facts.Add(("Timestamps", r.TimestampSource switch
        {
            TimestampSource.SerialDriver => "from the serial driver (USB adapters smear timing by 1–16 ms; fine timing checks are left out)",
            TimestampSource.RemoteAgent => "from a remote agent's UART",
            _ => "exact (generated or replayed)",
        }));
        doc.Blocks.Add(new ReportFacts(facts));

        if (r.Hints.Count > 0)
        {
            doc.Heading("Hints");
            foreach (var h in r.Hints)
            {
                doc.Text("• " + h, ReportTone.Warn);
            }
        }

        if (r.Nodes.Count > 0)
        {
            doc.Heading("Nodes");
            doc.Table(["MAC", "Role", "Frames", "Tokens", "Missed", "Hold avg ms", "Use max ms", "PFM answered", "Requests", "Replies", "Reply avg/max ms", "Late", "Errors", "Data CRC", "Drop-outs"],
                r.Nodes.Select(n => (IReadOnlyList<ReportCell>)
                [
                    n.Mac.ToString(Inv), n.Role == MstpNodeRole.Unknown ? "?" : n.Role.ToString().ToLowerInvariant(), N(n.FramesSent), N(n.TokensSent),
                    new(N(n.MissedTokens), n.MissedTokens > 0 ? ReportTone.Warn : ReportTone.Normal),
                    n.TokenHold.Count == 0 ? "—" : n.TokenHold.Mean.ToString("0.0", Inv),
                    new(n.UsageDelay.Count == 0 ? "—" : n.UsageDelay.Max.ToString("0.0", Inv), n.UsageDelay.Count > 0 && n.UsageDelay.Max > MstpTiming.TusageTimeoutMs && r.FineTiming ? ReportTone.Bad : ReportTone.Normal),
                    n.TimesPolled == 0 ? "—" : $"{n.PollReplies}/{n.TimesPolled}", N(n.RequestsSent), N(n.RepliesSent),
                    n.ReplyLatency.Count == 0 ? "—" : string.Create(Inv, $"{n.ReplyLatency.Mean:0.0}/{n.ReplyLatency.Max:0.0}"),
                    new(N(n.LateReplies), n.LateReplies > 0 ? ReportTone.Warn : ReportTone.Normal),
                    new(N(n.ErrorsOnItsTurn), n.ErrorsOnItsTurn > 0 ? ReportTone.Bad : ReportTone.Normal),
                    new(N(n.DataCrcErrors), n.DataCrcErrors > 0 ? ReportTone.Bad : ReportTone.Normal),
                    new(N(n.DropOuts), n.DropOuts > 0 ? ReportTone.Warn : ReportTone.Normal),
                ]),
                null, new HashSet<int> { 0, 2, 3, 4, 5, 6, 8, 9, 11, 12, 13, 14 });
        }

        var events = r.Events.Where(e => e.Kind != "line-error").ToList();
        if (events.Count > 0)
        {
            // The same event repeats (a duplicate MAC forks the token every loop): one row per kind and node, with the first and last time.
            var t0 = r.Events[0].Timestamp;
            doc.Heading($"Events ({events.Count:N0})");
            doc.Table(["Event", "Node", "Count", "First s", "Last s", "Example"],
                events.GroupBy(e => (e.Kind, e.Node)).OrderBy(g => g.First().Timestamp).Select(g => (IReadOnlyList<ReportCell>)
                [
                    new(g.Key.Kind, g.Key.Kind is "lost-token" or "duplicate-mac" ? ReportTone.Bad : ReportTone.Normal), g.Key.Node?.ToString(Inv) ?? "", N(g.Count()),
                    (CaptureClock.Milliseconds(g.First().Timestamp - t0) / 1000).ToString("0.000", Inv), (CaptureClock.Milliseconds(g.Last().Timestamp - t0) / 1000).ToString("0.000", Inv),
                    g.First().Text,
                ]),
                [14, 6, 7, 8, 8, 57], new HashSet<int> { 1, 2, 3, 4 });
        }

        return doc;
    }

    public static ReportDocument Compliance(string title, IEnumerable<ComplianceReport> reports)
    {
        var all = reports.ToList();
        var doc = new ReportDocument(title)
        {
            Subtitle = all.Count == 1 ? string.Create(Inv, $"{all[0].Device} · {all[0].Address} · {all[0].StartedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}") : $"{all.Count} runs",
        };
        foreach (var report in all)
        {
            if (all.Count > 1)
            {
                doc.Heading(report.Device);
                doc.Text(string.Create(Inv, $"{report.Address} · {report.StartedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss} · {report.Duration.TotalSeconds:0.0} s"), ReportTone.Muted);
            }

            doc.Blocks.Add(new ReportBadges(
            [
                new ReportCell($"{report.Count(CheckStatus.Pass)} pass", ReportTone.Good),
                new ReportCell($"{report.Count(CheckStatus.Fail)} fail", report.Count(CheckStatus.Fail) > 0 ? ReportTone.Bad : ReportTone.Muted),
                new ReportCell($"{report.Count(CheckStatus.Warn)} warn", report.Count(CheckStatus.Warn) > 0 ? ReportTone.Warn : ReportTone.Muted),
                new ReportCell($"{report.Count(CheckStatus.Skip)} skip", ReportTone.Muted),
            ]));
            foreach (var group in report.Results.GroupBy(x => x.Group))
            {
                doc.Heading(group.Key, all.Count > 1 ? 2 : 1);
                doc.Table(["Result", "Check", "Title", "Detail", "Reference", "ms"],
                    group.Select(x => (IReadOnlyList<ReportCell>)
                    [
                        new(x.Status.ToString().ToUpperInvariant(), x.Status switch
                        {
                            CheckStatus.Pass => ReportTone.Good,
                            CheckStatus.Fail => ReportTone.Bad,
                            CheckStatus.Warn => ReportTone.Warn,
                            _ => ReportTone.Muted,
                        }),
                        x.Id, x.Title, x.Detail, new(x.Reference, ReportTone.Muted), x.Duration.TotalMilliseconds.ToString("0", Inv),
                    ]),
                    [7, 24, 22, 31, 11, 5], new HashSet<int> { 5 });
            }
        }

        return doc;
    }

    /// <summary>BBMD audit: each BBMD's BDT and FDT, the broadcast test, and what the checks found.</summary>
    public static ReportDocument Bbmd(BbmdAuditReport r, DateTime? whenUtc = null)
    {
        var doc = new ReportDocument("BBMD audit")
        {
            Subtitle = string.Create(Inv, $"{r.Bbmds.Count} BBMD(s) · {(whenUtc ?? DateTime.UtcNow).ToLocalTime():yyyy-MM-dd HH:mm}"),
        };
        var problems = r.Findings.Count(x => x.Severity == FindingSeverity.Problem);
        var warnings = r.Findings.Count(x => x.Severity == FindingSeverity.Warning);
        doc.Blocks.Add(new ReportBadges(
        [
            new ReportCell($"{problems} problem{(problems == 1 ? "" : "s")}", problems > 0 ? ReportTone.Bad : ReportTone.Good),
            new ReportCell($"{warnings} warning{(warnings == 1 ? "" : "s")}", warnings > 0 ? ReportTone.Warn : ReportTone.Good),
            new ReportCell($"{r.Bbmds.Count(b => b.Bdt is not null)} of {r.Bbmds.Count} answered", r.Bbmds.All(b => b.Bdt is not null) ? ReportTone.Good : ReportTone.Warn),
        ]));

        doc.Heading("Findings");
        if (r.Findings.Count == 0)
        {
            doc.Text("No problems found: every BDT names the same BBMDs, masks agree, and no subnet has two BBMDs.", ReportTone.Good);
        }
        else
        {
            doc.Table(["Severity", "Check", "Finding", "Who"],
                r.Findings.OrderByDescending(x => x.Severity).Select(x => (IReadOnlyList<ReportCell>)[new(x.Severity.ToString(), Tone(x.Severity)), x.Kind, x.Text, x.Who ?? ""]),
                [8, 14, 60, 18]);
        }

        foreach (var b in r.Bbmds)
        {
            doc.Heading($"BBMD {b.Address}");
            if (b.Bdt is null)
            {
                doc.Text($"BDT: {b.BdtProblem}", ReportTone.Bad);
            }
            else if (b.Bdt.Count == 0)
            {
                doc.Text("BDT: empty.", ReportTone.Muted);
            }
            else
            {
                doc.Table(["BDT entry", "Mask", "Forwarding"],
                    b.Bdt.Select(e =>
                    {
                        var mask = new System.Net.IPAddress(System.Buffers.Binary.BinaryPrimitives.ReverseEndianness(e.Mask));
                        return (IReadOnlyList<ReportCell>)[e.Address.ToString(), mask.ToString(), e.Mask == uint.MaxValue ? "two-hop (unicast to the BBMD)" : "one-hop (directed broadcast)"];
                    }),
                    [40, 25, 35]);
            }

            if (b.Fdt is null)
            {
                doc.Text($"FDT: {b.FdtProblem}", ReportTone.Warn);
            }
            else if (b.Fdt.Count == 0)
            {
                doc.Text("FDT: no foreign devices registered.", ReportTone.Muted);
            }
            else
            {
                doc.Table(["Foreign device", "TTL s", "Seconds left"],
                    b.Fdt.Select(f => (IReadOnlyList<ReportCell>)[f.Address.ToString(), f.TimeToLive.ToString(Inv), f.SecondsRemaining.ToString(Inv)]),
                    [50, 25, 25], new HashSet<int> { 1, 2 });
            }
        }

        if (r.Reach.Count > 0)
        {
            doc.Heading("Broadcast test (Who-Is through each BBMD as a foreign device)");
            doc.Table(["Through", "Devices", "Answered"],
                r.Reach.Select(x => (IReadOnlyList<ReportCell>)
                [
                    x.Bbmd.ToString(),
                    new(x.Problem is null ? x.Devices.Count.ToString(Inv) : "—", x.Problem is null ? ReportTone.Normal : ReportTone.Bad),
                    x.Problem ?? string.Join(", ", x.Devices.OrderBy(d => d.Instance).Select(d => $"{d.Instance} ({d.Address})")),
                ]),
                [22, 10, 68], new HashSet<int> { 1 });
        }

        return doc;
    }

    /// <summary>Soak test: verdict, totals, latency percentiles, errors by kind and the per-minute table.</summary>
    public static ReportDocument Soak(SoakResult r, string device, string address, IReadOnlyList<string> points, double minSuccess, DateTime startedUtc, bool stoppedEarly = false)
    {
        var passed = r.SuccessRate >= minSuccess;
        var doc = new ReportDocument($"Soak test: {device}")
        {
            Subtitle = string.Create(Inv, $"{address} · {startedUtc.ToLocalTime():yyyy-MM-dd HH:mm} for {Duration(r.Elapsed)}") + (stoppedEarly ? " (stopped early)" : ""),
        };
        doc.Blocks.Add(new ReportBadges(
        [
            new ReportCell(passed ? "PASS" : "FAIL", passed ? ReportTone.Good : ReportTone.Bad),
            new ReportCell(string.Create(Inv, $"{100 * r.SuccessRate:0.000}% answered (minimum {100 * minSuccess:0.0##}%)"), passed ? ReportTone.Good : ReportTone.Bad),
            new ReportCell($"{r.Timeouts:N0} no answer", r.Timeouts > 0 ? ReportTone.Warn : ReportTone.Muted),
        ]));
        var facts = new List<(string, string)>
        {
            ("Points", string.Join(", ", points)),
            ("Requests", string.Create(Inv, $"{r.Requests:N0}: {r.Ok:N0} answered, {r.Errors:N0} errors, {r.Rejects:N0} rejects, {r.Aborts:N0} aborts, {r.Timeouts:N0} no answer")),
            ("Latency", string.Create(Inv, $"p50 {r.P50Ms:0.0} ms, p90 {r.P90Ms:0.0}, p95 {r.P95Ms:0.0}, p99 {r.P99Ms:0.0}, max {r.MaxMs:0.0}")),
        };
        if (r.CovNotifications > 0 || r.CovResubscribeFailures > 0)
        {
            facts.Add(("COV", $"{r.CovNotifications:N0} notifications, {r.CovResubscribeFailures} failed (re)subscriptions"));
        }

        if (r.Minutes.Select(m => m.TokenLoopMs).OfType<double>().ToList() is { Count: > 0 } loops)
        {
            facts.Add(("Token rotation", string.Create(Inv, $"first minute {loops[0]:0.0} ms, last {loops[^1]:0.0} ms, worst {loops.Max():0.0} ms")));
        }

        doc.Blocks.Add(new ReportFacts(facts));
        if (r.ErrorCounts.Count > 0)
        {
            doc.Heading("Errors by kind");
            doc.Table(["Kind", "Count"], r.ErrorCounts.OrderByDescending(kv => kv.Value).Select(kv => (IReadOnlyList<ReportCell>)[kv.Key, N(kv.Value)]), [80, 20], new HashSet<int> { 1 });
        }

        if (r.Minutes.Count > 0)
        {
            var hasLoop = r.Minutes.Any(m => m.TokenLoopMs is not null);
            var hasCov = r.Minutes.Any(m => m.CovNotifications > 0);
            List<string> columns = ["Minute", "Requests", "Answered", "Errors", "Rejects", "Aborts", "No answer", "p50 ms", "p95 ms", "p99 ms", "Max ms"];
            if (hasCov)
            {
                columns.Add("COV");
            }

            if (hasLoop)
            {
                columns.Add("Token ms");
            }

            doc.Heading("Per minute");
            doc.Table(columns, r.Minutes.Select(m =>
            {
                var row = new List<ReportCell>
                {
                    (m.Minute + 1).ToString(Inv), N(m.Requests), N(m.Ok), Count(m.Errors, ReportTone.Bad), Count(m.Rejects, ReportTone.Warn), Count(m.Aborts, ReportTone.Warn), Count(m.Timeouts, ReportTone.Bad),
                    m.P50Ms.ToString("0.0", Inv), m.P95Ms.ToString("0.0", Inv), m.P99Ms.ToString("0.0", Inv), m.MaxMs.ToString("0.0", Inv),
                };
                if (hasCov)
                {
                    row.Add(N(m.CovNotifications));
                }

                if (hasLoop)
                {
                    row.Add(m.TokenLoopMs?.ToString("0.0", Inv) ?? "");
                }

                return (IReadOnlyList<ReportCell>)row;
            }), null, new HashSet<int>(Enumerable.Range(0, columns.Count)));
        }

        return doc;
    }

    private static ReportCell Count(int n, ReportTone tone) => new(N(n), n > 0 ? tone : ReportTone.Normal);

    private static ReportTone Tone(FindingSeverity s) => s switch
    {
        FindingSeverity.Problem => ReportTone.Bad,
        FindingSeverity.Warning => ReportTone.Warn,
        _ => ReportTone.Muted,
    };

    private static string N(long n) => n.ToString("N0", Inv);

    private static string Duration(TimeSpan t) => t.TotalSeconds < 120
        ? t.TotalSeconds.ToString("0.0", Inv) + " s"
        : t.TotalMinutes < 120 ? t.TotalMinutes.ToString("0.0", Inv) + " min" : t.TotalHours.ToString("0.0", Inv) + " h";
}
