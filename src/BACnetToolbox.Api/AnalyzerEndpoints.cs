using System.Buffers.Binary;
using System.Diagnostics;
using System.Text.Json;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Engine.Testing;
using BACnetToolbox.Hosting;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Project.Reports;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Transport.Pcap;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Metadata;

namespace BACnetToolbox.Api;

/// <summary>
/// The IP and MS/TP analyzers on capture files and live sources (M18, PLAN §3.21): what <c>bactb ip</c> and
/// <c>bactb mstp</c> analyze and capture report, as a job. A capture file comes in the request (nothing is read from
/// disk); a live source only listens. The read level is enough and no connection is needed.
/// </summary>
internal static class AnalyzerEndpoints
{
    private const string Kind = "analyzer";
    private const int ProgressEvery = 5000;
    private const int DefaultLimit = 1000;
    private const string DefaultDuration = "10m";
    private static readonly TimeSpan MaxDuration = TimeSpan.FromHours(24);
    private static readonly TimeSpan CheckEvery = TimeSpan.FromSeconds(1);
    private const int ProgressChecks = 5;

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var analyzers = server.Analyzers;

        api.MapGet("/analyzers", () => analyzers.All().Select(a => a.Summary()));

        api.MapGet("/analyzers/sources", LiveSource.List);

        api.MapGet("/analyzers/{id}", (string id) => analyzers.Get(id).View());

        api.MapGet("/analyzers/{id}/transactions", (string id, int? offset, int? limit, bool? problems, string? server) =>
            analyzers.Get(id).Transactions(offset ?? 0, limit ?? DefaultLimit, problems == true, server));

        api.MapPost("/analyzers", async (AnalyzerRequest? body, HttpContext ctx) =>
        {
            body ??= new AnalyzerRequest();
            if (body.Source is not null)
            {
                var live = await StartLiveAsync(server, body, ctx);
                return Results.Accepted($"{ApiServer.BasePath}/jobs/{live.Id}", live);
            }

            var (kind, file, name) = Check(body);
            var analyzer = new ApiAnalyzer(kind, name, ApiServer.ClientName(ctx), false);
            IDisposable? claim = null;
            var job = await server.ChangeJobAsync(ctx, ApiLevel.Read, Kind, $"analyze {(kind == "ip" ? "BACnet/IP" : "MS/TP")} capture \"{name}\" ({file.Length} octets)", false, async (job, ct) =>
            {
                analyzers.Add(job.Id, analyzer);
                try
                {
                    await (kind == "ip" ? RunIpAsync(analyzer, file, job, ct) : RunMstpAsync(analyzer, file, body.Baud, job, ct));
                    analyzer.Finish("succeeded", null);
                    Publish(server, analyzer);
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
                finally
                {
                    claim?.Dispose();
                }
            }, () =>
            {
                claim = analyzers.Claim(null);
                return Task.CompletedTask;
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

    // ---- live -----------------------------------------------------------------------------------

    private static async Task<JobView> StartLiveAsync(ApiServer server, AnalyzerRequest body, HttpContext ctx)
    {
        var analyzers = server.Analyzers;
        var (kind, source, filter, duration) = CheckLive(body);
        var name = CleanName(body.Name);
        ApiAnalyzer analyzer = null!;
        LiveSource opened = null!;
        IDisposable claim = null!;
        var job = await server.ChangeJobAsync(ctx, ApiLevel.Read, Kind, $"listen to {(kind == "ip" ? "BACnet/IP" : "MS/TP")} on {source} for {duration.TotalSeconds:0} s", false, async (job, ct) =>
        {
            analyzers.Add(job.Id, analyzer);
            try
            {
                await using (opened)
                {
                    await RunLiveAsync(server, analyzer, opened, duration, job, ct);
                }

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
                analyzer.Finish("failed", ApiErrors.Describe(ex).Error);
                throw;
            }
            finally
            {
                claim.Dispose();
            }
        }, async () =>
        {
            // Resolved and opened before the job starts, so a wrong name or a port in use is refused at once.
            Func<Task<LiveSource>> open;
            string key;
            if (analyzers.Opener?.Invoke(body) is { } own)
            {
                (key, open) = (source, () => Task.FromResult(own));
            }
            else if (kind == "ip")
            {
                var device = LiveSource.Device(source, PcapCapture.Devices());
                (key, open) = (device.Name, () => Task.FromResult(LiveSource.OpenIp(device, filter)));
            }
            else if (source.Equals("sim", StringComparison.OrdinalIgnoreCase))
            {
                (key, open) = ("sim", () => Task.FromResult(LiveSource.Simulated(body.Baud)));
            }
            else if (DatalinkFactory.IsAgentLine(source))
            {
                var (host, port) = AgentConnection.ParseEndpoint(source);
                (key, open) = ($"agent {host}:{port}", () => LiveSource.OpenAgentAsync(body, source, server.Options, m => server.Events.Publish("log", m), ctx.RequestAborted));
            }
            else
            {
                var port = LiveSource.SerialPortNamed(source, SerialOctetSource.PortNames());
                (key, open) = (port, () => Task.FromResult(LiveSource.OpenSerial(port, body.Baud)));
            }

            claim = analyzers.Claim(key);
            try
            {
                opened = await open();
            }
            catch
            {
                claim.Dispose();
                throw;
            }

            analyzer = new ApiAnalyzer(kind, name.Length > 0 ? name : opened.Name, ApiServer.ClientName(ctx), true);
        });
        analyzers.Add(job.Id, analyzer);
        return job;
    }

    private static (string Kind, string Source, string Filter, TimeSpan Duration) CheckLive(AnalyzerRequest body)
    {
        var kind = CheckKind(body);
        var source = body.Source!.Trim();
        if (source.Length == 0 || source.Length > 300 || source.Any(char.IsControl))
        {
            throw new ArgumentException("source is a capture interface (ip), or a serial port, agent://HOST or sim (mstp): GET /analyzers/sources lists this PC's.");
        }

        if (body.File is not null)
        {
            throw new ArgumentException("Give file or source, not both.");
        }

        if (kind == "ip" && DatalinkFactory.IsAgentLine(source))
        {
            throw new ArgumentException("An agent listens to an MS/TP trunk: use kind mstp.");
        }

        if (kind == "mstp" && body.Filter is not null)
        {
            throw new ArgumentException("filter is for ip.");
        }

        if (!DatalinkFactory.IsAgentLine(source) && (body.AgentToken is not null || body.Fingerprint is not null || body.AcceptIntercepted))
        {
            throw new ArgumentException("agentToken, fingerprint and acceptIntercepted are for an agent://HOST source.");
        }

        if (body.Baud is not null && DatalinkFactory.IsAgentLine(source))
        {
            throw new ArgumentException("The agent knows its trunk's baud rate: leave baud out.");
        }

        var duration = SequenceRunner.Duration(body.Duration ?? DefaultDuration);
        if (duration <= TimeSpan.Zero || duration > MaxDuration)
        {
            throw new ArgumentException($"duration is more than 0 and at most {MaxDuration.TotalHours:0}h.");
        }

        return (kind, source, string.IsNullOrWhiteSpace(body.Filter) ? LiveSource.DefaultFilter : body.Filter.Trim(), duration);
    }

    /// <summary>Listen until the time is up or the job is stopped; both keep the results. A source that ends by itself fails the job, results kept too.</summary>
    private static async Task RunLiveAsync(ApiServer server, ApiAnalyzer analyzer, LiveSource source, TimeSpan duration, JobManager.Job job, CancellationToken ct)
    {
        await source.DetectAsync(m => job.Report(0, null, m), ct);
        foreach (var n in source.Notes)
        {
            analyzer.Note(n);
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stop.CancelAfter(duration);
        Action<bool> refresh;
        Func<Task> feed;
        Func<string> progress;
        if (source.Packets is { } packets)
        {
            var reader = new BipPacketReader();
            var ip = NewIp(analyzer);
            refresh = _ =>
            {
                // Only when nothing waits: a packet still to come may be the reply.
                if (!packets.TryPeek(out var _))
                {
                    ip.Advance(DateTime.UtcNow);
                }

                analyzer.Set(ip.Report(final: false));
            };
            progress = () => $"{analyzer.Ip?.Bacnet ?? 0} BACnet packets of {analyzer.Ip?.Packets ?? 0}";
            feed = async () =>
            {
                await foreach (var p in packets.ReadAllAsync(stop.Token))
                {
                    analyzer.Locked(() => Take(reader, ip, p));
                }
            };
        }
        else
        {
            var line = source.Line!;
            var session = Session(line.BaudRate, line.TimestampSource, analyzer, source.Clock);
            refresh = last =>
            {
                if (last)
                {
                    session.Complete();
                }

                analyzer.Set(session.Analyzer.Report(), source.Clock);
            };
            progress = () => $"{analyzer.Mstp?.ValidFrames ?? 0} frames";
            feed = async () =>
            {
                await foreach (var chunk in line.ReadAsync(stop.Token))
                {
                    analyzer.Locked(() => session.Feed(chunk));
                }
            };
        }

        analyzer.Follow(() => refresh(false));
        job.Report(0, (int)duration.TotalSeconds, $"listening on {source.Name}");
        var checks = CheckAsync(server, analyzer, duration, job, progress, stop.Token);
        try
        {
            await feed();
            if (!stop.IsCancellationRequested)
            {
                throw new IOException($"{source.Name} stopped: {source.Ended() ?? "the source ended"}. The results are what was heard until then.");
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
        finally
        {
            await stop.CancelAsync();
            await checks;
            analyzer.Follow(null);
            analyzer.Locked(() => refresh(true));
            if (source.Dropped() is var dropped and > 0)
            {
                analyzer.Note($"{dropped} packets were dropped before they were analyzed: replies may be missing.");
            }

            if (analyzer.Ip is { Bacnet: 0 } none)
            {
                analyzer.Note($"No BACnet/IP packets among {none.Packets}. Traffic between other devices is seen only on a span port, hub or TAP.");
            }
            else if (analyzer.Mstp is { ValidFrames: 0 } quiet)
            {
                analyzer.Note($"No MS/TP frames in {quiet.Octets} octets: check the wiring, the baud rate and that the trunk is running.");
            }

            Publish(server, analyzer);
        }
    }

    private static async Task CheckAsync(ApiServer server, ApiAnalyzer analyzer, TimeSpan duration, JobManager.Job job, Func<string> progress, CancellationToken ct)
    {
        var started = Stopwatch.GetTimestamp();
        using var timer = new PeriodicTimer(CheckEvery);
        try
        {
            for (var n = 1; await timer.WaitForNextTickAsync(ct); n++)
            {
                analyzer.Refresh();
                Publish(server, analyzer);
                if (n % ProgressChecks == 0)
                {
                    job.Report((int)Stopwatch.GetElapsedTime(started).TotalSeconds, (int)duration.TotalSeconds, progress());
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    /// <summary>Each finding goes out as a <c>finding</c> event once, when it is first made.</summary>
    private static void Publish(ApiServer server, ApiAnalyzer analyzer)
    {
        foreach (var f in analyzer.NewFindings())
        {
            server.Events.Publish("finding", new FindingEventView(analyzer.Id, analyzer.Kind, analyzer.Source, f));
        }
    }

    private static BipAnalyzer NewIp(ApiAnalyzer analyzer)
    {
        var ip = new BipAnalyzer(new IpAnalyzerOptions { MaxTransactions = ApiAnalyzer.MaxTransactions });
        ip.TransactionClosed += analyzer.Add;
        return ip;
    }

    private static void Take(BipPacketReader reader, BipAnalyzer ip, CapturedPacket p)
    {
        if (reader.Read(p.TimestampUtc, p.LinkType, p.Data) is { } packet)
        {
            ip.Add(packet);
        }
        else
        {
            ip.CountOther();
        }
    }

    // ---- files ----------------------------------------------------------------------------------

    private static string CheckKind(AnalyzerRequest body) => body.Kind?.Trim().ToLowerInvariant() is "ip" or "mstp" ? Checked(body) : throw new ArgumentException("kind is ip (BACnet/IP) or mstp (an MS/TP trunk).");

    private static string Checked(AnalyzerRequest body)
    {
        var kind = body.Kind!.Trim().ToLowerInvariant();
        if (body.Baud is { } baud)
        {
            if (kind == "ip")
            {
                throw new ArgumentException("baud is for mstp.");
            }

            CheckBaud(baud);
        }

        return kind;
    }

    private static string CleanName(string? name) => new string([.. (name ?? "").Where(c => !char.IsControl(c)).Take(100)]).Trim();

    private sealed class BodyLimit(long octets) : IRequestSizeLimitMetadata
    {
        public long? MaxRequestBodySize => octets;
    }

    private static (string Kind, byte[] File, string Name) Check(AnalyzerRequest body)
    {
        var kind = CheckKind(body);
        if (body.Filter is not null || body.Duration is not null || body.AgentToken is not null || body.Fingerprint is not null || body.AcceptIntercepted)
        {
            throw new ArgumentException("filter, duration, agentToken, fingerprint and acceptIntercepted are for a live source: give source.");
        }

        if (body.File is not { Length: > 0 } file)
        {
            throw new ArgumentException("file is the capture itself as base64 (pcapng or pcap; for mstp also a .bactbraw log), or give source to listen live. The API never reads files.");
        }

        if (file.Length > ApiAnalyzers.MaxFile)
        {
            throw new ApiException(StatusCodes.Status413PayloadTooLarge, $"The capture is {file.Length} octets; at most {ApiAnalyzers.MaxFile}. Use bactb {kind} analyze, or split it.");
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

        var name = CleanName(body.Name);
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
        var ip = NewIp(analyzer);
        var trunk = 0;
        foreach (var f in Read(file, analyzer, job, ct))
        {
            trunk += f.LinkType == LinkTypes.BacnetMsTp ? 1 : 0;
            Take(reader, ip, f);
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

    /// <summary>Live sources listened to at the same time.</summary>
    public const int MaxLive = 4;

    private readonly Lock _lock = new();
    private readonly List<ApiAnalyzer> _analyzers = [];
    private readonly HashSet<string> _claims = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>For tests: sources that need no hardware.</summary>
    internal Func<AnalyzerRequest, LiveSource?>? Opener { get; set; }

    /// <summary>One file at a time (null); each live source once, and at most <see cref="MaxLive"/>. Dispose when the analysis ends.</summary>
    internal IDisposable Claim(string? source)
    {
        lock (_lock)
        {
            if (source is not null && _claims.Count(c => c.Length > 0) >= MaxLive)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"{MaxLive} live analyzers are running already: stop one first (DELETE /jobs/{{id}} keeps its results).");
            }

            if (!_claims.Add(source ?? ""))
            {
                throw new ApiException(StatusCodes.Status409Conflict, source is null ? "Another capture is being analyzed: wait for it to end." : $"An analyzer is already listening on {source}.");
            }
        }

        return new Release(this, source ?? "");
    }

    /// <summary>Wait until every source is closed again (their jobs were cancelled).</summary>
    internal async Task IdleAsync(TimeSpan limit)
    {
        var started = Stopwatch.GetTimestamp();
        while (Stopwatch.GetElapsedTime(started) < limit)
        {
            lock (_lock)
            {
                if (_claims.Count == 0)
                {
                    return;
                }
            }

            await Task.Delay(20).ConfigureAwait(false);
        }
    }

    private sealed class Release(ApiAnalyzers owner, string source) : IDisposable
    {
        private int _done;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _done, 1) == 0)
            {
                lock (owner._lock)
                {
                    owner._claims.Remove(source);
                }
            }
        }
    }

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
    private const int MaxFindingEvents = 500;
    internal const int MaxTransactions = 200_000;

    private readonly Lock _lock = new();
    private readonly List<string> _notes = [];
    private readonly List<AnalyzerTransactionView> _transactions = [];
    private readonly HashSet<(string Kind, string? Who)> _published = [];
    private long _dropped;
    private Action? _refresh;
    private IpAnalysisReport? _ip;
    private MstpBusReport? _mstp;
    private CaptureClock? _clock;
    private string? _error;

    internal ApiAnalyzer(string kind, string source, string client, bool live) => (Kind, Source, StartedBy, Live) = (kind, source, client, live);

    public string Id { get; internal set; } = "";

    /// <summary>ip or mstp.</summary>
    public string Kind { get; }

    /// <summary>The name the client gave, or the live source's.</summary>
    public string Source { get; }

    /// <summary>Listening to a live source rather than reading a capture.</summary>
    public bool Live { get; }

    internal IpAnalysisReport? Ip => _ip;

    internal MstpBusReport? Mstp => _mstp;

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

    /// <summary>Live: packets are taken under the same lock the results are read under.</summary>
    internal void Locked(Action action)
    {
        lock (_lock)
        {
            action();
        }
    }

    /// <summary>Live: how to bring the report up to date; null when the listening is over.</summary>
    internal void Follow(Action? refresh)
    {
        lock (_lock)
        {
            _refresh = refresh;
        }
    }

    internal void Refresh()
    {
        lock (_lock)
        {
            _refresh?.Invoke();
        }
    }

    /// <summary>Findings not handed out before, by what they are about; their counts keep growing in the results.</summary>
    internal IReadOnlyList<AnalyzerFindingView> NewFindings()
    {
        lock (_lock)
        {
            var fresh = Findings().Where(f => f.Kind != "coarse-timing" && _published.Count < MaxFindingEvents && _published.Add((f.Kind, f.Who))).ToList();
            if (_published.Count == MaxFindingEvents && fresh.Count > 0)
            {
                _notes.Add($"Only the first {MaxFindingEvents} findings were sent as events.");
            }

            return fresh;
        }
    }

    private IEnumerable<AnalyzerFindingView> Findings() => _ip is { } ip ? ip.Findings.Select(Finding) : _mstp is { } mstp ? mstp.Findings.Select(Finding) : [];

    private static AnalyzerFindingView Finding(IpFinding f) => new(Severity(f.Severity), f.Kind, f.Text, f.Who, f.First, f.Count);

    private static AnalyzerFindingView Finding(MstpFinding f) => new(Severity(f.Severity), f.Kind, f.Text, f.Node is { } n ? $"{n}" : null, null, f.Count);

    private static string Severity(FindingSeverity s) => JsonNamingPolicy.KebabCaseLower.ConvertName(s.ToString());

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

    internal void Add(IpTransaction t)
    {
        lock (_lock)
        {
            Keep(new AnalyzerTransactionView(t.Time, t.Client, t.Server, t.InvokeId, BacnetNames.Of(t.Service), t.Outcome, Round(t.LatencyMs), t.Segments, t.Retries));
        }
    }

    internal void Set(IpAnalysisReport report)
    {
        lock (_lock)
        {
            _ip = report;
        }
    }

    internal void Set(MstpBusReport report, CaptureClock clock)
    {
        lock (_lock)
        {
            (_mstp, _clock) = (report, clock);
        }
    }

    private IReadOnlyList<string> Notes() => _dropped == 0 ? [.. _notes]
        : [.. _notes, $"Only the first {MaxTransactions} transactions are listed; {_dropped} more are in the statistics."];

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
            if (full)
            {
                _refresh?.Invoke();
            }

            return new AnalyzerView(Id, Kind, Source, Live, State, StartedBy, StartedUtc, _error, Notes(), _transactions.Count,
                full && _ip is { } ip ? View(ip) : null, full && _mstp is { } mstp ? View(mstp, _clock!) : null);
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

    private static IpAnalysisView View(IpAnalysisReport r) => new(
        r.Packets, r.Bacnet, r.Malformed, r.First, r.Last, Math.Round(r.Duration.TotalSeconds, 3),
        [.. r.Findings.Select(Finding)],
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

    private static MstpAnalysisView View(MstpBusReport r, CaptureClock clock) => new(
        r.BaudRate, r.FineTiming, Math.Round(r.DurationSeconds, 3), r.ValidFrames,
        r.FramesByType.ToDictionary(f => JsonNamingPolicy.KebabCaseLower.ConvertName(f.Key.ToString()), f => f.Value),
        r.HeaderCrcErrors, r.DataCrcErrors, r.TruncatedFrames, r.TooLongFrames, r.LineErrors, r.Octets, r.NoiseOctets,
        Math.Round(r.Utilisation, 4), Math.Round(r.PollOverhead, 4), [.. r.Ring.Select(m => (int)m)], r.RingChanges, r.LostTokens, Timing(r.TokenLoop),
        r.HighestMaster, r.HighestPolled, r.SuggestedMaxMaster, r.Hints, [.. r.Findings.Select(Finding)],
        [.. r.Nodes.Select(n => new MstpNodeView(n.Mac, JsonNamingPolicy.KebabCaseLower.ConvertName(n.Role.ToString()), n.FramesSent, n.TokensSent, n.TokensReceived, n.MissedTokens, n.DropOuts,
            n.TimesPolled, n.PollReplies, n.RequestsSent, n.RepliesSent, n.RepliesPostponed, n.RequestsUnanswered, n.LateReplies, n.Retries, n.Broadcasts,
            n.DataCrcErrors, n.ErrorsOnItsTurn, Timing(n.UsageDelay), Timing(n.TokenHold), Timing(n.TokenLoop), Timing(n.ReplyLatency)))],
        r.Events.Count,
        [.. r.Events.Take(MaxEvents).Select(e => new MstpEventView(clock.ToUtc(e.Timestamp), e.Kind, e.Text, e.Node))]);
}
