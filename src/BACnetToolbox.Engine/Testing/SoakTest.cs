using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Testing;

public sealed record SoakOptions
{
    public TimeSpan Duration { get; init; } = TimeSpan.FromHours(1);

    /// <summary>Pause between rounds of reads (one round reads every point once).</summary>
    public TimeSpan Interval { get; init; } = TimeSpan.FromSeconds(1);

    public required IReadOnlyList<(ObjectIdentifier Object, PropertyIdentifier Property)> Points { get; init; }

    /// <summary>Objects to hold a COV subscription on for the whole run (renewed before it lapses).</summary>
    public IReadOnlyList<ObjectIdentifier> Cov { get; init; } = [];

    /// <summary>On MS/TP: our node's token counter. Its rate per minute gives the token-rotation trend.</summary>
    public Func<long>? TokensReceived { get; init; }

    /// <summary>Runs each read, e.g. to wait for a turn at the device. The waiting is not part of the latency.</summary>
    public Func<Func<Task>, CancellationToken, Task>? Around { get; init; }
}

/// <param name="Minute">Minutes since the start (0-based).</param>
/// <param name="TokenLoopMs">Mean time between tokens at our node that minute; null when not on MS/TP or no token came.</param>
public sealed record SoakMinute(int Minute, int Requests, int Ok, int Errors, int Rejects, int Aborts, int Timeouts, double P50Ms, double P95Ms, double P99Ms, double MaxMs, int CovNotifications, double? TokenLoopMs);

/// <summary>Running totals after a round: requests, answered, refused (error/reject/abort), no answer, COV notifications.</summary>
public sealed record SoakProgress(TimeSpan Elapsed, int Requests, int Ok, int Refused, int Timeouts, int CovNotifications);

public sealed record SoakResult(TimeSpan Elapsed, int Requests, int Ok, int Errors, int Rejects, int Aborts, int Timeouts,
    double P50Ms, double P90Ms, double P95Ms, double P99Ms, double MaxMs, int CovNotifications, int CovResubscribeFailures,
    IReadOnlyDictionary<string, int> ErrorCounts, IReadOnlyList<SoakMinute> Minutes)
{
    public double SuccessRate => Requests == 0 ? 0 : (double)Ok / Requests;
}

/// <summary>
/// Hours of reads (and optionally COV) against one device: success rate, latency percentiles, error counts by kind,
/// a per-minute table and, on MS/TP, the token-rotation trend at our node. Read-only; COV subscriptions are
/// cancelled at the end.
/// </summary>
public sealed class SoakTest(BacnetClient client, BacnetAddress at, ObjectIdentifier device, SoakOptions options)
{
    private const uint ProcessId = 0xB7D0;

    /// <summary>Raised after every minute with that minute's numbers.</summary>
    public event Action<SoakMinute>? MinuteDone;

    /// <summary>Raised after every round of reads with the running totals, for a live display.</summary>
    public event Action<SoakProgress>? RoundDone;

    public async Task<SoakResult> RunAsync(CancellationToken ct = default)
    {
        var all = new List<double>();
        var minute = new List<double>();
        var minutes = new List<SoakMinute>();
        var errorCounts = new Dictionary<string, int>();
        int requests = 0, ok = 0, errors = 0, rejects = 0, aborts = 0, timeouts = 0;
        int mReq = 0, mOk = 0, mErr = 0, mRej = 0, mAbt = 0, mTo = 0;
        var covCount = 0;
        var covMinute = 0;
        var covFailures = 0;
        var notes = new ConcurrentQueue<CovNotification>();

        void OnUnconfirmed(UnconfirmedReceived u)
        {
            if (u.Decoded is CovNotification n && n.SubscriberProcessId == ProcessId && n.InitiatingDevice == device)
            {
                notes.Enqueue(n);
            }
        }

        var lifetime = (uint)Math.Clamp(options.Duration.TotalSeconds / 4, 120, 3600);
        async Task<int> SubscribeAllAsync(bool cancel)
        {
            var failed = 0;
            foreach (var obj in options.Cov)
            {
                try
                {
                    var req = cancel ? new SubscribeCovRequest(ProcessId, obj, null, null) : new SubscribeCovRequest(ProcessId, obj, false, lifetime);
                    await client.SendConfirmedAsync(at, ConfirmedService.SubscribeCov, ServiceCodec.Encode(req), cancel ? CancellationToken.None : ct).ConfigureAwait(false);
                }
                catch (Exception e) when (e is BacnetServiceException or TimeoutException)
                {
                    failed++;
                }
            }

            return failed;
        }

        var clock = Stopwatch.StartNew();
        var tokens0 = options.TokensReceived?.Invoke();
        var minuteStart = TimeSpan.Zero;
        var minuteNo = 0;
        var nextRenew = TimeSpan.FromSeconds(lifetime * 0.75);

        void CloseMinute()
        {
            var now = clock.Elapsed;
            double? loop = null;
            if (options.TokensReceived is { } counter && tokens0 is { } t0)
            {
                var t1 = counter();
                var n = t1 - t0;
                loop = n > 0 ? (now - minuteStart).TotalMilliseconds / n : null;
                tokens0 = t1;
            }

            minute.Sort();
            var row = new SoakMinute(minuteNo, mReq, mOk, mErr, mRej, mAbt, mTo, Pct(minute, 50), Pct(minute, 95), Pct(minute, 99), minute.Count > 0 ? minute[^1] : 0, covMinute, loop);
            minutes.Add(row);
            MinuteDone?.Invoke(row);
            minute.Clear();
            mReq = mOk = mErr = mRej = mAbt = mTo = covMinute = 0;
            minuteStart = now;
            minuteNo++;
        }

        client.UnconfirmedRequestReceived += OnUnconfirmed;
        try
        {
            covFailures += await SubscribeAllAsync(false).ConfigureAwait(false);
            while (clock.Elapsed < options.Duration && !ct.IsCancellationRequested)
            {
                var roundStart = clock.Elapsed;
                foreach (var (obj, prop) in options.Points)
                {
                    if (ct.IsCancellationRequested || clock.Elapsed >= options.Duration)
                    {
                        break;
                    }

                    var watch = new Stopwatch();
                    async Task ReadAsync()
                    {
                        watch.Start();
                        await client.ReadPropertyAsync(at, obj, prop, null, ct).ConfigureAwait(false);
                        watch.Stop();
                    }

                    requests++;
                    mReq++;
                    try
                    {
                        await (options.Around is { } around ? around(ReadAsync, ct) : ReadAsync()).ConfigureAwait(false);
                        ok++;
                        mOk++;
                        all.Add(watch.Elapsed.TotalMilliseconds);
                        minute.Add(watch.Elapsed.TotalMilliseconds);
                    }
                    catch (BacnetServiceException e)
                    {
                        string key;
                        if (e.BasicError is { } be)
                        {
                            errors++;
                            mErr++;
                            key = $"error {BacnetNames.Of(be.Class)}:{BacnetNames.Of(be.Code)}";
                        }
                        else if (e.RejectReason is { } r)
                        {
                            rejects++;
                            mRej++;
                            key = $"reject {BacnetNames.Of(r)}";
                        }
                        else
                        {
                            aborts++;
                            mAbt++;
                            key = $"abort {(e.AbortReason is { } a ? BacnetNames.Of(a) : "?")}";
                        }

                        errorCounts[key] = errorCounts.GetValueOrDefault(key) + 1;
                    }
                    catch (TimeoutException)
                    {
                        timeouts++;
                        mTo++;
                        errorCounts["no answer"] = errorCounts.GetValueOrDefault("no answer") + 1;
                    }
                    catch (OperationCanceledException) when (ct.IsCancellationRequested)
                    {
                        requests--;
                        mReq--;
                        break;
                    }

                    while (notes.TryDequeue(out _))
                    {
                        covCount++;
                        covMinute++;
                    }

                    if (clock.Elapsed - minuteStart >= TimeSpan.FromMinutes(1))
                    {
                        CloseMinute();
                    }
                }

                RoundDone?.Invoke(new SoakProgress(clock.Elapsed, requests, ok, errors + rejects + aborts, timeouts, covCount));

                if (options.Cov.Count > 0 && clock.Elapsed >= nextRenew)
                {
                    covFailures += await SubscribeAllAsync(false).ConfigureAwait(false);
                    nextRenew = clock.Elapsed + TimeSpan.FromSeconds(lifetime * 0.75);
                }

                var rest = options.Interval - (clock.Elapsed - roundStart);
                if (rest > TimeSpan.Zero)
                {
                    try
                    {
                        await Task.Delay(rest < options.Duration - clock.Elapsed ? rest : options.Duration - clock.Elapsed > TimeSpan.Zero ? options.Duration - clock.Elapsed : TimeSpan.Zero, ct).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }

                if (clock.Elapsed - minuteStart >= TimeSpan.FromMinutes(1))
                {
                    CloseMinute();
                }
            }

            while (notes.TryDequeue(out _))
            {
                covCount++;
                covMinute++;
            }

            if (mReq > 0 || covMinute > 0)
            {
                CloseMinute();
            }
        }
        finally
        {
            client.UnconfirmedRequestReceived -= OnUnconfirmed;
            if (options.Cov.Count > 0)
            {
                await SubscribeAllAsync(true).ConfigureAwait(false);
            }
        }

        all.Sort();
        return new SoakResult(clock.Elapsed, requests, ok, errors, rejects, aborts, timeouts,
            Pct(all, 50), Pct(all, 90), Pct(all, 95), Pct(all, 99), all.Count > 0 ? all[^1] : 0, covCount, covFailures, errorCounts, minutes);
    }

    /// <summary>"av:1" (its Present_Value) or "av:1 status-flags".</summary>
    public static (ObjectIdentifier Object, PropertyIdentifier Property) ParsePoint(string text)
    {
        var parts = (text ?? "").Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length == 0 ? throw new FormatException("An empty point; give e.g. av:1 or \"av:1 status-flags\".")
            : (BacnetParse.ParseObject(parts[0]), parts.Length > 1 ? BacnetParse.ParseProperty(parts[1]) : PropertyIdentifier.PresentValue);
    }

    public static string Name((ObjectIdentifier Object, PropertyIdentifier Property) point) =>
        $"{BacnetNames.Of(point.Object.Type)}:{point.Object.Instance} {BacnetNames.Of(point.Property)}";

    /// <summary>What to read when no points are named: Present_Value of up to 10 objects, else the device's System_Status.</summary>
    public static async Task<IReadOnlyList<(ObjectIdentifier Object, PropertyIdentifier Property)>> DefaultPointsAsync(BacnetClient client, BacnetAddress at, ObjectIdentifier device, CancellationToken ct = default)
    {
        var objects = await new DeviceExplorer(client).ReadObjectListAsync(at, device, null, ct).ConfigureAwait(false);
        var points = objects.Where(o => ObjectRequirements.PresentValueKind(o.Type) != ValueKind.Any).Take(10).Select(o => (o, PropertyIdentifier.PresentValue)).ToList();
        return points.Count > 0 ? points : [(device, PropertyIdentifier.SystemStatus)];
    }

    /// <summary>The run as one check (success rate against a minimum), for JUnit.</summary>
    public static ComplianceReport ToReport(SoakResult result, string device, string address, DateTime startedUtc, double minSuccess)
    {
        var detail = string.Create(CultureInfo.InvariantCulture, $"{result.SuccessRate:P3} of {result.Requests} answered; p99 {result.P99Ms:0.0} ms");
        var check = new CheckResult("soak.success-rate", "Soak", string.Create(CultureInfo.InvariantCulture, $"At least {minSuccess:P1} of requests answered"), "soak",
            result.SuccessRate >= minSuccess ? CheckStatus.Pass : CheckStatus.Fail, detail, result.Elapsed);
        return new ComplianceReport(device, address, startedUtc, result.Elapsed, [check]);
    }

    /// <summary>Nearest-rank percentile of a sorted list.</summary>
    public static double Pct(List<double> sorted, double p)
    {
        if (sorted.Count == 0)
        {
            return 0;
        }

        var rank = (int)Math.Ceiling(p / 100 * sorted.Count);
        return sorted[Math.Clamp(rank - 1, 0, sorted.Count - 1)];
    }

    public static void WriteMinutesCsv(TextWriter w, IEnumerable<SoakMinute> minutes)
    {
        var inv = CultureInfo.InvariantCulture;
        w.WriteLine("minute,requests,ok,errors,rejects,aborts,timeouts,p50_ms,p95_ms,p99_ms,max_ms,cov_notifications,token_loop_ms");
        foreach (var m in minutes)
        {
            w.WriteLine(string.Join(',', m.Minute.ToString(inv), m.Requests.ToString(inv), m.Ok.ToString(inv), m.Errors.ToString(inv), m.Rejects.ToString(inv),
                m.Aborts.ToString(inv), m.Timeouts.ToString(inv), m.P50Ms.ToString("0.0", inv), m.P95Ms.ToString("0.0", inv), m.P99Ms.ToString("0.0", inv),
                m.MaxMs.ToString("0.0", inv), m.CovNotifications.ToString(inv), m.TokenLoopMs?.ToString("0.0", inv) ?? ""));
        }
    }
}
