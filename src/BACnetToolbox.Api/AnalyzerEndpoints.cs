using System.Buffers.Binary;
using System.Text.Json;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;

namespace BACnetToolbox.Api;

/// <summary>
/// The IP and MS/TP analyzers on capture files (M18a, PLAN §3.21): what <c>bactb ip analyze</c> and
/// <c>bactb mstp analyze</c> report, as a job. The capture comes in the request (nothing is read from disk) and
/// nothing is sent to any network, so the read level is enough and no connection is needed.
/// </summary>
internal static class AnalyzerEndpoints
{
    private const string Kind = "analyzer";
    private const int ProgressEvery = 5000;
    private const int DefaultLimit = 1000;

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var analyzers = server.Analyzers;

        api.MapGet("/analyzers", () => analyzers.All().Select(a => a.Summary()));

        api.MapGet("/analyzers/{id}", (string id) => analyzers.Get(id).View());

        api.MapGet("/analyzers/{id}/transactions", (string id, int? offset, int? limit, bool? problems, string? server) =>
            analyzers.Get(id).Transactions(offset ?? 0, limit ?? DefaultLimit, problems == true, server));

        api.MapPost("/analyzers", async (AnalyzerRequest? body, HttpContext ctx) =>
        {
            body ??= new AnalyzerRequest();
            var (kind, file, name) = Check(body);
            var analyzer = new ApiAnalyzer(kind, name, ApiServer.ClientName(ctx));
            var job = await server.ChangeJobAsync(ctx, ApiLevel.Read, Kind, $"analyze {(kind == "ip" ? "BACnet/IP" : "MS/TP")} capture \"{name}\" ({file.Length} octets)", false, async (job, ct) =>
            {
                analyzers.Add(job.Id, analyzer);
                try
                {
                    await (kind == "ip" ? RunIpAsync(analyzer, file, job, ct) : RunMstpAsync(analyzer, file, body.Baud, job, ct));
                    analyzer.Finish("succeeded", null);
                    return analyzer.View();
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    analyzer.Finish("cancelled", null);
                    throw;
                }
                catch (Exception ex)
                {
                    // Damaged part way: the client's file, not a fault here.
                    var told = ex is InvalidDataException ? new FormatException($"{name} is damaged: {ex.Message}") : ex;
                    analyzer.Finish("failed", ApiErrors.Describe(told).Error);
                    if (ReferenceEquals(told, ex))
                    {
                        throw;
                    }

                    throw told;
                }
            });

            // The job may not have run yet; the client may ask for the analyzer at once.
            analyzers.Add(job.Id, analyzer);
            return Results.Accepted($"{ApiServer.BasePath}/jobs/{job.Id}", job);
        }).WithMetadata(new BodyLimit(ApiAnalyzers.MaxFile * 4L / 3 + 1_000_000));

        api.MapDelete("/analyzers/{id}", (string id, HttpContext ctx) =>
        {
            var analyzer = analyzers.Get(id);
            server.Audit(ctx, $"remove {id}");
            server.Jobs.Cancel(id);
            analyzers.Remove(id);
            return analyzer.Summary();
        });
    }

    private sealed class BodyLimit(long octets) : IRequestSizeLimitMetadata
    {
        public long? MaxRequestBodySize => octets;
    }

    private static (string Kind, byte[] File, string Name) Check(AnalyzerRequest body)
    {
        var kind = body.Kind?.Trim().ToLowerInvariant();
        if (kind is not ("ip" or "mstp"))
        {
            throw new ArgumentException("kind is ip (a BACnet/IP capture) or mstp (an MS/TP trunk).");
        }

        if (body.File is not { Length: > 0 } file)
        {
            throw new ArgumentException("file is the capture itself as base64 (pcapng or pcap; for mstp also a .bactbraw log). The API never reads files.");
        }

        if (file.Length > ApiAnalyzers.MaxFile)
        {
            throw new ApiException(StatusCodes.Status413PayloadTooLarge, $"The capture is {file.Length} octets; at most {ApiAnalyzers.MaxFile}. Use bactb {kind} analyze, or split it.");
        }

        if (body.Baud is { } baud)
        {
            if (kind == "ip")
            {
                throw new ArgumentException("baud is for mstp.");
            }

            CheckBaud(baud);
        }

        var raw = OctetLogSource.IsOctetLog(new MemoryStream(file));
        if (raw && kind == "ip")
        {
            throw new ArgumentException("That is a raw serial log: send it as kind mstp.");
        }

        if (!raw && (file.Length < 4 || BinaryPrimitives.ReadUInt32LittleEndian(file) is not (0x0A0D0D0A or 0xA1B2C3D4 or 0xA1B23C4D or 0xD4C3B2A1 or 0x4D3CB2A1)))
        {
            throw new ArgumentException("file is not a pcapng or pcap capture" + (kind == "mstp" ? " or a .bactbraw log." : "."));
        }

        var name = new string([.. (body.Name ?? "").Where(c => !char.IsControl(c)).Take(100)]).Trim();
        return (kind, file, name.Length > 0 ? name : "capture");
    }

    private static void CheckBaud(int baud)
    {
        if (baud is < 1200 or > 1_000_000)
        {
            throw new ArgumentException($"baud {baud}: 1200 to 1000000 (usually 9600, 19200, 38400, 57600, 76800 or 115200).");
        }
    }

    /// <summary>
    /// The capture's packets, with progress. A file cut off in the middle of a packet (a capture that was killed) ends
    /// there, with a note, instead of losing what came before.
    /// </summary>
    private static IEnumerable<CapturedPacket> Read(byte[] file, ApiAnalyzer analyzer, JobManager.Job job, CancellationToken ct)
    {
        using var stream = new MemoryStream(file, writable: false);
        using var packets = CaptureReader.Read(stream).GetEnumerator();
        for (var n = 1; ; n++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                if (!packets.MoveNext())
                {
                    yield break;
                }
            }
            catch (EndOfStreamException)
            {
                analyzer.Note($"The file ends in the middle of a packet: only the {n - 1} packets before it were analyzed.");
                yield break;
            }

            if (n % ProgressEvery == 0)
            {
                job.Report((int)(100 * stream.Position / file.Length), 100, $"{n} packets");
            }

            yield return packets.Current;
        }
    }

    private static Task RunIpAsync(ApiAnalyzer analyzer, byte[] file, JobManager.Job job, CancellationToken ct)
    {
        var reader = new BipPacketReader();
        var ip = new BipAnalyzer();
        var trunk = 0;
        foreach (var f in Read(file, analyzer, job, ct))
        {
            trunk += f.LinkType == LinkTypes.BacnetMsTp ? 1 : 0;
            if (reader.Read(f.TimestampUtc, f.LinkType, f.Data) is { } packet)
            {
                ip.Add(packet);
            }
            else
            {
                ip.CountOther();
            }
        }

        var report = ip.Report();
        if (report.Bacnet == 0)
        {
            analyzer.Note($"No BACnet/IP packets among {report.Packets}." + (trunk > 0 ? $" {trunk} are MS/TP: analyze it as kind mstp." : ""));
        }

        analyzer.Set(report);
        return Task.CompletedTask;
    }

    private static async Task RunMstpAsync(ApiAnalyzer analyzer, byte[] file, int? baud, JobManager.Job job, CancellationToken ct)
    {
        if (OctetLogSource.IsOctetLog(new MemoryStream(file)))
        {
            await using var log = OctetLogSource.Open(file, analyzer.Source);
            var rate = baud ?? log.BaudRate;
            CheckBaud(rate);
            var session = Session(rate, log.TimestampSource, analyzer, log.Clock);
            try
            {
                await foreach (var chunk in log.ReadAsync(ct))
                {
                    session.Feed(chunk);
                }
            }
            catch (EndOfStreamException)
            {
                analyzer.Note("The log ends in the middle of a record: only what came before it was analyzed.");
            }

            session.Complete();
            analyzer.Set(session.Analyzer.Report(), log.Clock);
            return;
        }

        if (baud is null)
        {
            analyzer.Note("Assumed 38400 baud for timing estimates: give baud for the real rate.");
        }

        MstpCaptureSession? trunk = null;
        CaptureClock? clock = null;
        var others = 0;
        foreach (var p in Read(file, analyzer, job, ct))
        {
            if (p.LinkType != LinkTypes.BacnetMsTp)
            {
                others++;
                continue;
            }

            clock ??= new CaptureClock(p.TimestampUtc, 0);
            trunk ??= Session(baud ?? 38400, TimestampSource.SerialDriver, analyzer, clock);

            // Packet timestamps mark the end of the frame.
            trunk.Feed(p.Data, clock.ToTimestamp(p.TimestampUtc));
        }

        if (trunk is null || clock is null)
        {
            analyzer.Note($"No MS/TP packets (link type 165) among {others}.");
            clock = new CaptureClock(DateTime.UnixEpoch, 0);
            trunk = Session(baud ?? 38400, TimestampSource.SerialDriver, analyzer, clock);
        }
        else if (others > 0)
        {
            analyzer.Note($"{others} packets were not MS/TP and were left out.");
        }

        trunk.Complete();
        analyzer.Set(trunk.Analyzer.Report(), clock);
    }

    private static MstpCaptureSession Session(int baud, TimestampSource source, ApiAnalyzer analyzer, CaptureClock clock)
    {
        var session = new MstpCaptureSession(baud, source);
        session.Analyzer.TransactionClosed += t => analyzer.Add(t, clock);
        return session;
    }
}

/// <summary>The API's analyzers, by their job's id (analyzer-1 …). The last <see cref="Kept"/> stay in memory.</summary>
public sealed class ApiAnalyzers
{
    public const int Kept = 8;

    /// <summary>Largest capture accepted, in octets.</summary>
    public const int MaxFile = 64 * 1024 * 1024;

    private readonly Lock _lock = new();
    private readonly List<ApiAnalyzer> _analyzers = [];

    public IReadOnlyList<ApiAnalyzer> All()
    {
        lock (_lock)
        {
            return [.. _analyzers];
        }
    }

    public ApiAnalyzer Get(string id) => All().FirstOrDefault(a => a.Id == id)
        ?? throw new KeyNotFoundException($"No analyzer '{id}' (only the last {Kept} are kept): GET /analyzers lists them.");

    /// <summary>Called by the request and by its job, whichever comes first.</summary>
    internal void Add(string id, ApiAnalyzer analyzer)
    {
        lock (_lock)
        {
            if (analyzer.Id.Length > 0)
            {
                return;
            }

            analyzer.Id = id;
            _analyzers.Add(analyzer);
            while (_analyzers.Count > Kept && _analyzers.Find(a => a.State != "running") is { } old)
            {
                _analyzers.Remove(old);
            }
        }
    }

    internal void Remove(string id)
    {
        lock (_lock)
        {
            _analyzers.RemoveAll(a => a.Id == id);
        }
    }
}

/// <summary>One analysis: its report, notes and transactions.</summary>
public sealed class ApiAnalyzer
{
    private const int MaxDevices = 200;
    private const int MaxBroadcasters = 50;
    private const int MaxEvents = 500;
    private const int MaxTransactions = 200_000;

    private readonly Lock _lock = new();
    private readonly List<string> _notes = [];
    private readonly List<AnalyzerTransactionView> _transactions = [];
    private long _dropped;
    private IpAnalysisReport? _ip;
    private MstpBusReport? _mstp;
    private CaptureClock? _clock;
    private string? _error;

    internal ApiAnalyzer(string kind, string source, string client) => (Kind, Source, StartedBy) = (kind, source, client);

    public string Id { get; internal set; } = "";

    /// <summary>ip or mstp.</summary>
    public string Kind { get; }

    /// <summary>The capture's name, as the client gave it.</summary>
    public string Source { get; }

    public string StartedBy { get; }

    public DateTime StartedUtc { get; } = DateTime.UtcNow;

    public string State { get; private set; } = "running";

    internal void Note(string text)
    {
        lock (_lock)
        {
            _notes.Add(text);
        }
    }

    internal void Finish(string state, string? error)
    {
        lock (_lock)
        {
            (State, _error) = (state, error);
        }
    }

    private void Keep(AnalyzerTransactionView t)
    {
        if (_transactions.Count < MaxTransactions)
        {
            _transactions.Add(t);
        }
        else
        {
            _dropped++;
        }
    }

    internal void Add(MstpTransaction t, CaptureClock clock)
    {
        lock (_lock)
        {
            Keep(new AnalyzerTransactionView(clock.ToUtc(t.Timestamp), $"{t.Client}", $"{t.Server}", null, t.Service, t.Outcome, Round(t.LatencyMs), null, t.Retry ? 1 : 0));
        }
    }

    internal void Set(IpAnalysisReport report)
    {
        lock (_lock)
        {
            foreach (var t in report.Transactions)
            {
                Keep(new AnalyzerTransactionView(t.Time, t.Client, t.Server, t.InvokeId, BacnetNames.Of(t.Service), t.Outcome, Round(t.LatencyMs), t.Segments, t.Retries));
            }

            _ip = report;
            NoteDropped();
        }
    }

    internal void Set(MstpBusReport report, CaptureClock clock)
    {
        lock (_lock)
        {
            (_mstp, _clock) = (report, clock);
            NoteDropped();
        }
    }

    private void NoteDropped()
    {
        if (_dropped > 0)
        {
            _notes.Add($"Only the first {MaxTransactions} transactions are listed; {_dropped} more are in the statistics.");
        }
    }

    /// <summary>The report <c>bactb … analyze --report</c> writes.</summary>
    internal ReportDocument Document()
    {
        lock (_lock)
        {
            return _ip is { } ip ? HealthReports.Ip(ip, Source)
                : _mstp is { } mstp ? HealthReports.Mstp(mstp, Source)
                : throw new InvalidOperationException($"{Id} has no report ({State}).");
        }
    }

    internal AnalyzerView Summary() => View(false);

    internal AnalyzerView View(bool full = true)
    {
        lock (_lock)
        {
            return new AnalyzerView(Id, Kind, Source, State, StartedBy, StartedUtc, _error, [.. _notes], _transactions.Count,
                full && _ip is { } ip ? Ip(ip) : null, full && _mstp is { } mstp ? Mstp(mstp, _clock!) : null);
        }
    }

    internal AnalyzerTransactionsView Transactions(int offset, int limit, bool problems, string? server)
    {
        if (offset < 0 || limit is < 1 or > 10_000)
        {
            throw new ArgumentException("offset is 0 or more; limit is 1 to 10000.");
        }

        lock (_lock)
        {
            var match = _transactions.Where(t => (!problems || t.Retries > 0 || t.Outcome is not ("ok" or "postponed"))
                && (string.IsNullOrWhiteSpace(server) || string.Equals(t.Server, server.Trim(), StringComparison.OrdinalIgnoreCase))).ToList();
            return new AnalyzerTransactionsView(match.Count, offset, [.. match.Skip(offset).Take(limit)]);
        }
    }

    private static double? Round(double? ms) => ms is { } v ? Math.Round(v, 3) : null;

    private static IpAnalysisView Ip(IpAnalysisReport r) => new(
        r.Packets, r.Bacnet, r.Malformed, r.First, r.Last, Math.Round(r.Duration.TotalSeconds, 3),
        [.. r.Findings.Select(f => new AnalyzerFindingView(JsonNamingPolicy.KebabCaseLower.ConvertName(f.Severity.ToString()), f.Kind, f.Text, f.Who, f.First, f.Count))],
        r.Services,
        [.. r.Broadcasters.Take(MaxBroadcasters).Select(b => new IpBroadcasterView(b.Source, b.Count, Math.Round(b.PerMinute, 1)))],
        r.Devices.Count,
        [.. r.Devices.Take(MaxDevices).Select(d => new IpDeviceView(d.Address, d.Instance, d.RequestsReceived, d.RequestsSent, d.Replies, d.Timeouts, d.Retries, d.Rejects, d.Aborts,
            d.Errors, d.CovNotifications, d.Broadcasts, Timing(d.LatencyMs)))]);

    private static TimingView? Timing(List<double> samples)
    {
        var t = new TimingStats();
        samples.ForEach(t.Add);
        return Timing(t);
    }

    private static TimingView? Timing(TimingStats t) => t.Count == 0 ? null
        : new TimingView(t.Count, Math.Round(t.Min, 3), Math.Round(t.Percentile(50), 3), Math.Round(t.Mean, 3), Math.Round(t.Percentile(95), 3), Math.Round(t.Max, 3));

    private static MstpAnalysisView Mstp(MstpBusReport r, CaptureClock clock) => new(
        r.BaudRate, r.FineTiming, Math.Round(r.DurationSeconds, 3), r.ValidFrames,
        r.FramesByType.ToDictionary(f => JsonNamingPolicy.KebabCaseLower.ConvertName(f.Key.ToString()), f => f.Value),
        r.HeaderCrcErrors, r.DataCrcErrors, r.TruncatedFrames, r.TooLongFrames, r.LineErrors, r.Octets, r.NoiseOctets,
        Math.Round(r.Utilisation, 4), Math.Round(r.PollOverhead, 4), [.. r.Ring.Select(m => (int)m)], r.RingChanges, r.LostTokens, Timing(r.TokenLoop),
        r.HighestMaster, r.HighestPolled, r.SuggestedMaxMaster, r.Hints,
        [.. r.Nodes.Select(n => new MstpNodeView(n.Mac, JsonNamingPolicy.KebabCaseLower.ConvertName(n.Role.ToString()), n.FramesSent, n.TokensSent, n.TokensReceived, n.MissedTokens, n.DropOuts,
            n.TimesPolled, n.PollReplies, n.RequestsSent, n.RepliesSent, n.RepliesPostponed, n.RequestsUnanswered, n.LateReplies, n.Retries, n.Broadcasts,
            n.DataCrcErrors, n.ErrorsOnItsTurn, Timing(n.UsageDelay), Timing(n.TokenHold), Timing(n.TokenLoop), Timing(n.ReplyLatency)))],
        r.Events.Count,
        [.. r.Events.Take(MaxEvents).Select(e => new MstpEventView(clock.ToUtc(e.Timestamp), e.Kind, e.Text, e.Node))]);
}
