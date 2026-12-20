using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using YamlDotNet.Serialization;

namespace BACnetToolbox.Engine.Testing;

/// <summary>
/// Runs a test sequence (JSON or YAML) against one device: reads and writes with an expected outcome each
/// (value within a tolerance, a given error, reject, abort or no answer), time limits, waits, loops, variables and
/// waits for a COV notification. The result is a <see cref="ComplianceReport"/>, so it writes to JUnit and HTML
/// like the compliance check.
/// </summary>
/// <remarks>
/// <code>
/// name: AHU-1 smoke test
/// variables: { setpoint: 21.5 }
/// steps:
///   - read: av:1 present-value
///     expect: { value: ${setpoint}, tolerance: 0.2 }
///     within: 2s
///     save: sp
///   - write: av:2 present-value
///     value: 22
///     priority: 8
///   - read: av:999 present-value
///     expect: { error: unknown-object }
///   - waitCov: av:2
///     timeout: 10s
///   - repeat: 3
///     steps: [ { wait: 1s }, { read: ai:1 pv, expect: { min: -40, max: 120 } } ]
/// </code>
/// </remarks>
public sealed partial class SequenceRunner(BacnetClient client, BacnetAddress at, ObjectIdentifier device)
{
    private const string Ref = "sequence";
    private readonly Dictionary<string, string> _vars = new(StringComparer.OrdinalIgnoreCase);
    private readonly CheckLog _log = new();
    private string _group = "";
    private int _stepNo;
    private bool _stop;

    public event Action<CheckResult>? Progress
    {
        add => _log.Added += value;
        remove => _log.Added -= value;
    }

    /// <summary>Variables after the run (initial values plus every <c>save</c>).</summary>
    public IReadOnlyDictionary<string, string> Variables => _vars;

    private static readonly JsonSerializerOptions JsonRead = new() { ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    /// <summary>Loads a sequence; YAML when the extension is .yml/.yaml, JSON otherwise.</summary>
    public static JsonObject Load(string path)
    {
        var text = File.ReadAllText(path);
        var yaml = path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase);
        return Parse(text, yaml);
    }

    public static JsonObject Parse(string text, bool yaml)
    {
        if (yaml)
        {
            var graph = new DeserializerBuilder().Build().Deserialize<object?>(text);
            text = JsonSerializer.Serialize(Plain(graph));
        }

        return JsonNode.Parse(text, documentOptions: new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true }) as JsonObject
            ?? throw new FormatException("A sequence is an object with 'steps'.");
    }

    /// <summary>YamlDotNet gives dictionaries of object and strings for every scalar; numbers and booleans are restored here.</summary>
    private static object? Plain(object? node) => node switch
    {
        IDictionary<object, object?> map => map.ToDictionary(kv => Convert.ToString(kv.Key, CultureInfo.InvariantCulture)!, kv => Plain(kv.Value)),
        IList<object?> list => list.Select(Plain).ToList(),
        string s when s is "true" or "false" => s == "true",
        string s when !s.Contains("${", StringComparison.Ordinal) && double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && !s.StartsWith('+') => d,
        _ => node,
    };

    public async Task<ComplianceReport> RunAsync(JsonObject sequence, CancellationToken ct = default)
    {
        var started = DateTime.UtcNow;
        var clock = Stopwatch.StartNew();
        _group = Str(sequence["name"]) ?? "sequence";
        if (sequence["variables"] is JsonObject vars)
        {
            foreach (var (k, v) in vars)
            {
                _vars[k] = Text(v) ?? "";
            }
        }

        var stopOnFail = sequence["stopOnFail"]?.GetValue<bool>() ?? false;
        var steps = sequence["steps"] as JsonArray ?? throw new FormatException("The sequence has no 'steps' list.");
        await RunStepsAsync(steps, stopOnFail, ct).ConfigureAwait(false);
        return new ComplianceReport(_group, $"{BacnetNames.Of(device.Type)}:{device.Instance} at {at}", started, clock.Elapsed, [.. _log.Results]);
    }

    private async Task RunStepsAsync(JsonArray steps, bool stopOnFail, CancellationToken ct)
    {
        foreach (var node in steps)
        {
            if (_stop)
            {
                return;
            }

            ct.ThrowIfCancellationRequested();
            if (node is not JsonObject step)
            {
                continue;
            }

            _stepNo++;
            _log.Start();
            CheckResult? result;
            try
            {
                result = await StepAsync(step, stopOnFail, ct).ConfigureAwait(false);
            }
            catch (Exception e) when (e is FormatException or ArgumentException or InvalidOperationException or KeyNotFoundException)
            {
                result = _log.Fail(StepId(step), _group, Title(step), Ref, $"bad step: {e.Message}");
            }

            if (result?.Status == CheckStatus.Fail && stopOnFail)
            {
                _stop = true;
            }
        }
    }

    private string StepId(JsonObject step) => Str(step["name"]) is { } n ? Sub(n) : $"step-{_stepNo}";

    private string Title(JsonObject step) =>
        Str(step["read"]) is { } r ? $"read {Sub(r)}"
        : Str(step["write"]) is { } w ? $"write {Sub(w)} = {WriteValue(step)}"
        : Str(step["waitCov"]) is { } c ? $"wait for COV from {Sub(c)}"
        : step.ContainsKey("wait") ? $"wait {Text(step["wait"])}"
        : "step";

    private async Task<CheckResult?> StepAsync(JsonObject step, bool stopOnFail, CancellationToken ct)
    {
        if (step["repeat"] is { } repeat)
        {
            var count = int.Parse(Sub(Text(repeat)!), CultureInfo.InvariantCulture);
            var inner = step["steps"] as JsonArray ?? throw new FormatException("'repeat' needs 'steps'.");
            for (var i = 0; i < count && !_stop; i++)
            {
                _vars["i"] = i.ToString(CultureInfo.InvariantCulture);
                await RunStepsAsync(inner, stopOnFail, ct).ConfigureAwait(false);
            }

            return null;
        }

        if (step["set"] is JsonObject set)
        {
            foreach (var (k, v) in set)
            {
                _vars[k] = Sub(Text(v) ?? "");
            }

            return null;
        }

        if (step["wait"] is { } wait && step.Count(kv => kv.Key != "name") == 1)
        {
            await Task.Delay(Duration(Text(wait)!), ct).ConfigureAwait(false);
            return null;
        }

        if (Str(step["read"]) is { } read)
        {
            return await ReadAsync(step, read, ct).ConfigureAwait(false);
        }

        if (Str(step["write"]) is { } write)
        {
            return await WriteAsync(step, write, ct).ConfigureAwait(false);
        }

        if (Str(step["waitCov"]) is { } cov)
        {
            return await WaitCovAsync(step, cov, ct).ConfigureAwait(false);
        }

        throw new FormatException("Unknown step: use read, write, wait, waitCov, repeat or set.");
    }

    /// <summary>"av:1 present-value", "av:1 pv", "av:1 priority-array[8]".</summary>
    private (ObjectIdentifier Obj, PropertyIdentifier Prop, uint? Index) Target(string text)
    {
        var parts = Sub(text).Split((char[]?)null, 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        var obj = BacnetParse.ParseObject(parts[0]);
        var propText = parts.Length > 1 ? parts[1] : "present-value";
        uint? index = null;
        if (propText.EndsWith(']') && propText.IndexOf('[', StringComparison.Ordinal) is var b and > 0)
        {
            index = uint.Parse(propText[(b + 1)..^1], CultureInfo.InvariantCulture);
            propText = propText[..b];
        }

        return (obj, BacnetParse.ParseProperty(propText), index);
    }

    private async Task<CheckResult> ReadAsync(JsonObject step, string text, CancellationToken ct)
    {
        var (obj, prop, index) = Target(text);
        var watch = Stopwatch.StartNew();
        IReadOnlyList<BacnetValue>? value = null;
        Exception? error = null;
        try
        {
            value = await client.ReadPropertyAsync(at, obj, prop, index, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is BacnetServiceException or TimeoutException)
        {
            error = e;
        }

        watch.Stop();
        var shown = value is null ? Describe(error) : string.Join(", ", BacnetText.FormatProperty(obj, prop, index, value));
        if (value is not null && Str(step["save"]) is { } save)
        {
            _vars[save] = Raw(value);
        }

        var problems = Expect(step["expect"], obj, prop, value, error);
        Within(step, watch.Elapsed, problems);
        return Report(step, problems, $"{shown} ({watch.Elapsed.TotalMilliseconds:0} ms)");
    }

    private async Task<CheckResult> WriteAsync(JsonObject step, string text, CancellationToken ct)
    {
        var (obj, prop, index) = Target(text);
        var raw = Sub(WriteValue(step) ?? throw new FormatException("'write' needs 'value'."));
        var value = BacnetParse.ParseValue(raw, Str(step["type"]), obj, prop);
        byte? priority = step["priority"] is { } p ? byte.Parse(Sub(Text(p)!), CultureInfo.InvariantCulture) : null;
        var watch = Stopwatch.StartNew();
        Exception? error = null;
        try
        {
            await client.WritePropertyAsync(at, obj, prop, [value], priority, index, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is BacnetServiceException or TimeoutException)
        {
            error = e;
        }

        watch.Stop();
        var problems = Expect(step["expect"], obj, prop, null, error);
        Within(step, watch.Elapsed, problems);
        return Report(step, problems, $"{Describe(error)} ({watch.Elapsed.TotalMilliseconds:0} ms)");
    }

    private async Task<CheckResult> WaitCovAsync(JsonObject step, string text, CancellationToken ct)
    {
        var obj = BacnetParse.ParseObject(Sub(text).Trim());
        var timeout = step["timeout"] is { } t ? Duration(Text(t)!) : TimeSpan.FromSeconds(10);
        var pid = (uint)(0xB700 + (_stepNo & 0xFF));
        var notes = new ConcurrentQueue<CovNotification>();
        void OnUnconfirmed(UnconfirmedReceived u)
        {
            if (u.Decoded is CovNotification n && n.SubscriberProcessId == pid && n.MonitoredObject == obj)
            {
                notes.Enqueue(n);
            }
        }

        client.UnconfirmedRequestReceived += OnUnconfirmed;
        var problems = new List<string>();
        var watch = Stopwatch.StartNew();
        string shown;
        try
        {
            var lifetime = (uint)Math.Ceiling(timeout.TotalSeconds) + 10;
            await client.SendConfirmedAsync(at, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(pid, obj, false, lifetime)), ct).ConfigureAwait(false);

            // The first notification answers the subscription; with 'skipInitial' only a later one counts.
            var skip = step["skipInitial"]?.GetValue<bool>() ?? false ? 1 : 0;
            CovNotification? hit = null;
            var seen = 0;
            while (watch.Elapsed < timeout && hit is null)
            {
                while (notes.TryDequeue(out var n))
                {
                    if (seen++ >= skip)
                    {
                        hit = n;
                        break;
                    }
                }

                if (hit is null)
                {
                    await Task.Delay(25, ct).ConfigureAwait(false);
                }
            }

            if (hit is null)
            {
                problems.Add($"no COV notification within {timeout.TotalSeconds:0.#} s");
                shown = "no notification";
            }
            else
            {
                var pv = hit.Values.FirstOrDefault(v => v.Property == PropertyIdentifier.PresentValue)?.Value;
                shown = pv is null ? "notification without Present_Value" : $"Present_Value {string.Join(", ", BacnetText.FormatProperty(obj, PropertyIdentifier.PresentValue, null, pv))}";
                if (pv is not null && Str(step["save"]) is { } save)
                {
                    _vars[save] = Raw(pv);
                }

                problems.AddRange(Expect(step["expect"], obj, PropertyIdentifier.PresentValue, pv, null));
            }
        }
        catch (Exception e) when (e is BacnetServiceException or TimeoutException)
        {
            problems.Add($"subscription refused: {Describe(e)}");
            shown = Describe(e);
        }
        finally
        {
            client.UnconfirmedRequestReceived -= OnUnconfirmed;
            try
            {
                await client.SendConfirmedAsync(at, ConfirmedService.SubscribeCov, ServiceCodec.Encode(new SubscribeCovRequest(pid, obj, null, null)), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception e) when (e is BacnetServiceException or TimeoutException)
            {
                // Cancelling is best effort: the subscription expires anyway.
            }
        }

        Within(step, watch.Elapsed, problems);
        return Report(step, problems, $"{shown} after {watch.Elapsed.TotalMilliseconds:0} ms");
    }

    private CheckResult Report(JsonObject step, List<string> problems, string detail) =>
        problems.Count == 0
            ? _log.Pass(StepId(step), _group, Title(step), Ref, detail)
            : _log.Fail(StepId(step), _group, Title(step), Ref, $"{string.Join("; ", problems)} — got {detail}");

    private static void Within(JsonObject step, TimeSpan elapsed, List<string> problems)
    {
        if (step["within"] is { } w && Duration(Text(w)!) is var limit && elapsed > limit)
        {
            problems.Add($"took {elapsed.TotalMilliseconds:0} ms, limit {limit.TotalMilliseconds:0} ms");
        }
    }

    /// <summary>
    /// What went wrong against the expectation; empty when met. No 'expect' means "success". A scalar means
    /// "value equals". An object may hold value (+ tolerance), min, max, error, reject, abort, timeout, ok.
    /// </summary>
    private List<string> Expect(JsonNode? expect, ObjectIdentifier obj, PropertyIdentifier prop, IReadOnlyList<BacnetValue>? value, Exception? error)
    {
        var problems = new List<string>();
        var spec = expect as JsonObject ?? (expect is null ? new JsonObject { ["ok"] = true } : new JsonObject { ["value"] = expect.DeepClone() });

        if (Str(spec["error"]) is { } wantError)
        {
            var parts = Sub(wantError).Split(':', 2, StringSplitOptions.TrimEntries);
            var code = BacnetParse.ParseEnum<ErrorCode>(parts[^1]);
            ErrorClass? cls = parts.Length == 2 ? BacnetParse.ParseEnum<ErrorClass>(parts[0]) : null;
            if (error is not BacnetServiceException { BasicError: { } e } || e.Code != code || cls is { } c && e.Class != c)
            {
                problems.Add($"expected error {wantError}");
            }

            return problems;
        }

        if (Str(spec["reject"]) is { } wantReject)
        {
            var want = wantReject is "any" or "" ? (RejectReason?)null : BacnetParse.ParseEnum<RejectReason>(Sub(wantReject));
            if (error is not BacnetServiceException { RejectReason: { } r } || want is { } w && r != w)
            {
                problems.Add($"expected reject {wantReject}");
            }

            return problems;
        }

        if (Str(spec["abort"]) is { } wantAbort)
        {
            var want = wantAbort is "any" or "" ? (AbortReason?)null : BacnetParse.ParseEnum<AbortReason>(Sub(wantAbort));
            if (error is not BacnetServiceException { AbortReason: { } a } || want is { } w && a != w)
            {
                problems.Add($"expected abort {wantAbort}");
            }

            return problems;
        }

        if (spec["timeout"] is { } to && Text(to) == "true")
        {
            if (error is not TimeoutException)
            {
                problems.Add("expected no answer");
            }

            return problems;
        }

        if (error is not null)
        {
            problems.Add("expected success");
            return problems;
        }

        if (value is null)
        {
            return problems;
        }

        var number = Number(value);
        if (spec["value"] is { } wantNode)
        {
            var wantText = Sub(Text(wantNode) ?? "");
            var tolerance = spec["tolerance"] is { } tol ? double.Parse(Sub(Text(tol)!), CultureInfo.InvariantCulture) : (double?)null;
            bool? match;
            if (tolerance is { } t && number is { } have && double.TryParse(wantText, NumberStyles.Float, CultureInfo.InvariantCulture, out var w))
            {
                match = Math.Abs(have - w) <= t;
            }
            else
            {
                match = ComplianceChecker.Compare(obj, prop, wantText, value)
                    ?? string.Equals(string.Join(", ", BacnetText.FormatProperty(obj, prop, null, value)), wantText, StringComparison.OrdinalIgnoreCase);
            }

            if (match != true)
            {
                problems.Add($"expected {wantText}{(tolerance is { } tt ? $" ± {tt.ToString(CultureInfo.InvariantCulture)}" : "")}");
            }
        }

        if (spec["min"] is { } min && (number is not { } n1 || n1 < double.Parse(Sub(Text(min)!), CultureInfo.InvariantCulture)))
        {
            problems.Add($"expected ≥ {Text(min)}");
        }

        if (spec["max"] is { } max && (number is not { } n2 || n2 > double.Parse(Sub(Text(max)!), CultureInfo.InvariantCulture)))
        {
            problems.Add($"expected ≤ {Text(max)}");
        }

        return problems;
    }

    private static double? Number(IReadOnlyList<BacnetValue> v) => v is [var one] ? one switch
    {
        BacnetValue.RealValue r => r.Value,
        BacnetValue.DoubleValue d => d.Value,
        BacnetValue.UnsignedValue u => u.Value,
        BacnetValue.SignedValue s => s.Value,
        BacnetValue.EnumeratedValue e => e.Value,
        _ => null,
    } : null;

    /// <summary>A value as a variable: numbers invariant, strings unquoted.</summary>
    private static string Raw(IReadOnlyList<BacnetValue> v) => v is [var one] ? one switch
    {
        BacnetValue.RealValue r => r.Value.ToString("R", CultureInfo.InvariantCulture),
        BacnetValue.DoubleValue d => d.Value.ToString("R", CultureInfo.InvariantCulture),
        BacnetValue.UnsignedValue u => u.Value.ToString(CultureInfo.InvariantCulture),
        BacnetValue.SignedValue s => s.Value.ToString(CultureInfo.InvariantCulture),
        BacnetValue.EnumeratedValue e => e.Value.ToString(CultureInfo.InvariantCulture),
        BacnetValue.BooleanValue b => b.Value ? "true" : "false",
        BacnetValue.CharacterStringValue c => c.Value.Value,
        _ => one.ToString() ?? "",
    } : string.Join(", ", v);

    private static string Describe(Exception? e) => e switch
    {
        null => "ok",
        BacnetServiceException { BasicError: { } err } => $"error {BacnetNames.Of(err.Class)}:{BacnetNames.Of(err.Code)}",
        BacnetServiceException { RejectReason: { } r } => $"reject {BacnetNames.Of(r)}",
        BacnetServiceException { AbortReason: { } a } => $"abort {BacnetNames.Of(a)}",
        TimeoutException => "no answer",
        _ => e.Message,
    };

    [GeneratedRegex(@"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")]
    private static partial Regex VarPattern();

    private string Sub(string text) => VarPattern().Replace(text, m =>
        _vars.TryGetValue(m.Groups[1].Value, out var v) ? v : throw new KeyNotFoundException($"variable '{m.Groups[1].Value}' is not set"));

    private static string? Str(JsonNode? n) => n is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    /// <summary>A write step's value as text: "null" (relinquish) when it is null, null when there is none.</summary>
    public static string? WriteValue(JsonObject step) => Text(step["value"]) ?? (step.ContainsKey("value") ? "null" : null);

    /// <summary>Any scalar as invariant text.</summary>
    private static string? Text(JsonNode? n) => n switch
    {
        null => null,
        JsonValue v when v.TryGetValue<string>(out var s) => s,
        JsonValue v when v.TryGetValue<bool>(out var b) => b ? "true" : "false",
        JsonValue v when v.TryGetValue<double>(out var d) => d.ToString("R", CultureInfo.InvariantCulture),
        _ => n.ToJsonString(),
    };

    /// <summary>"500ms", "2s", "1.5 s", "3m", "1h" or a bare number of seconds.</summary>
    public static TimeSpan Duration(string text)
    {
        var t = text.Trim().ToLowerInvariant();
        var (num, unit) = t.EndsWith("ms", StringComparison.Ordinal) ? (t[..^2], 0.001)
            : t.EndsWith('s') ? (t[..^1], 1.0)
            : t.EndsWith('m') ? (t[..^1], 60.0)
            : t.EndsWith('h') ? (t[..^1], 3600.0)
            : (t, 1.0);
        return TimeSpan.FromSeconds(double.Parse(num.Trim(), NumberStyles.Float, CultureInfo.InvariantCulture) * unit);
    }
}
