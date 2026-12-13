using System.Diagnostics;

namespace BACnetToolbox.Engine.Compliance;

public enum CheckStatus
{
    Pass,

    /// <summary>The device does not do what the standard (or its own claims) says.</summary>
    Fail,

    /// <summary>Allowed but worth a look (e.g. a service that works but is not claimed).</summary>
    Warn,

    /// <summary>Not run: not applicable, or needs consent (write/DCC tests) that was not given.</summary>
    Skip,
}

/// <param name="Id">Stable identifier, e.g. "device.required-properties" (JUnit test name).</param>
/// <param name="Group">Suite within the report (Device, Objects, Errors, Services, Commandable, COV, DCC, PICS, EDE).</param>
/// <param name="Reference">Clause, e.g. "135 §12.11"; "135.1 §…" for the test standard.</param>
public sealed record CheckResult(string Id, string Group, string Title, string Reference, CheckStatus Status, string Detail, TimeSpan Duration);

public sealed record ComplianceReport(string Device, string Address, DateTime StartedUtc, TimeSpan Duration, IReadOnlyList<CheckResult> Results)
{
    public int Count(CheckStatus status) => Results.Count(r => r.Status == status);

    public bool Passed => Count(CheckStatus.Fail) == 0;
}

/// <summary>Collects results with timing; one per run.</summary>
public sealed class CheckLog
{
    private readonly List<CheckResult> _results = [];
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private TimeSpan _last;

    public IReadOnlyList<CheckResult> Results => _results;

    public event Action<CheckResult>? Added;

    public CheckResult Add(string id, string group, string title, string reference, CheckStatus status, string detail)
    {
        var now = _clock.Elapsed;
        var r = new CheckResult(id, group, title, reference, status, detail, now - _last);
        _last = now;
        _results.Add(r);
        Added?.Invoke(r);
        return r;
    }

    public CheckResult Pass(string id, string group, string title, string reference, string detail = "") => Add(id, group, title, reference, CheckStatus.Pass, detail);

    public CheckResult Fail(string id, string group, string title, string reference, string detail) => Add(id, group, title, reference, CheckStatus.Fail, detail);

    public CheckResult Skip(string id, string group, string title, string reference, string why) => Add(id, group, title, reference, CheckStatus.Skip, why);

    /// <summary>Pass when <paramref name="problems"/> is empty, else Fail listing them (first 20).</summary>
    public CheckResult Expect(string id, string group, string title, string reference, IReadOnlyCollection<string> problems, string passDetail = "") =>
        problems.Count == 0
            ? Pass(id, group, title, reference, passDetail)
            : Fail(id, group, title, reference, string.Join("; ", problems.Take(20)) + (problems.Count > 20 ? $"; … {problems.Count - 20} more" : ""));

    /// <summary>Marks the start of a check, so its duration excludes the time between checks.</summary>
    public void Start() => _last = _clock.Elapsed;
}
