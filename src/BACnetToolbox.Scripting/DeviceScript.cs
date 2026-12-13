using System.Diagnostics;
using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Microsoft.CodeAnalysis.Scripting;

namespace BACnetToolbox.Scripting;

public sealed record DeviceScriptOptions
{
    /// <summary>Longest a timer, write or request callback may run before the script is stopped.</summary>
    public TimeSpan CallbackLimit { get; init; } = TimeSpan.FromMilliseconds(100);

    /// <summary>Longest the script's top-level code (setting up handlers) may run.</summary>
    public TimeSpan StartLimit { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>Seed of the script's <see cref="ScriptGlobals.Random"/>.</summary>
    public int Seed { get; init; } = 1;

    /// <summary>Shortest period <see cref="ScriptGlobals.Every(double, Action)"/> accepts.</summary>
    public TimeSpan MinPeriod { get; init; } = TimeSpan.FromMilliseconds(50);
}

/// <summary>
/// A C# script (Roslyn) driving an emulated device: timers, reactions to writes, answers to requests. It is
/// compiled once per load; <see cref="LoadAsync"/> again swaps in a new version live, keeping the old one if the
/// new one does not compile. Each callback runs under the device lock with a time limit; a callback that runs
/// past it stops the whole script. Scripts run with the tool's own rights: only load scripts you trust.
/// </summary>
public sealed class DeviceScript : IAsyncDisposable
{
    private static readonly ScriptOptions Options = ScriptOptions.Default
        .WithReferences(typeof(ScriptGlobals).Assembly, typeof(BacnetValue).Assembly, typeof(SimulatedDevice).Assembly, typeof(Enumerable).Assembly)
        .WithImports("System", "System.Linq", "System.Collections.Generic", "System.Math", "BACnetToolbox.Protocol")
        .WithLanguageVersion(LanguageVersion.Latest)
        .WithOptimizationLevel(OptimizationLevel.Release);

    private readonly DeviceScriptOptions _options;
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly Func<ConfirmedRequest, ServerReply?>? _previousIntercept;
    private Generation? _current;
    private long _callbacks;
    private long _errors;

    public DeviceScript(SimulatedDevice device, DeviceScriptOptions? options = null)
    {
        Device = device;
        _options = options ?? new DeviceScriptOptions();
        Random = new Random(_options.Seed);
        _previousIntercept = device.Intercept;
        device.Intercept = r => OnRequest(r) ?? _previousIntercept?.Invoke(r);
        device.WriteFilter = OnWriting;
        device.Written += OnWritten;
    }

    public SimulatedDevice Device { get; }

    internal Random Random { get; }

    internal TimeSpan Elapsed => _clock.Elapsed;

    /// <summary>A script is loaded and running.</summary>
    public bool Running => _current is { Stopped: false };

    /// <summary>Why the script stopped (time limit, unload), or null.</summary>
    public string? StoppedReason { get; private set; }

    public long Callbacks => Interlocked.Read(ref _callbacks);

    public long Errors => Interlocked.Read(ref _errors);

    /// <summary>Script output (<c>Log(...)</c>), errors and stops.</summary>
    public event Action<string>? Log;

    /// <summary>
    /// Compile <paramref name="code"/>, stop the running version and start the new one. Returns compile errors
    /// ("line 3: ...") and leaves the running version alone if there are any.
    /// </summary>
    public async Task<IReadOnlyList<string>> LoadAsync(string code, string? name = null)
    {
        var (script, errors) = Compile(code);
        if (errors.Count > 0)
        {
            foreach (var e in errors)
            {
                Write($"{name ?? "script"}: {e}");
            }

            return errors;
        }

        Stop(null);
        var generation = new Generation();
        _current = generation;
        StoppedReason = null;
        try
        {
            await ScriptGuard.RunAsync(_options.StartLimit, () => script!.RunAsync(new ScriptGlobals(this), cancellationToken: generation.Token)).ConfigureAwait(false);
            Write($"{name ?? "script"} started: {generation.Timers.Count} timers, {generation.Writes.Count} write handlers, {generation.Requests.Count} request handlers.");
            return [];
        }
        catch (ScriptTimeoutException ex)
        {
            Stop($"{name ?? "script"} stopped while starting: {ex.Message}");
            return [ex.Message];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            Stop($"{name ?? "script"} failed while starting: {ex.GetType().Name}: {ex.Message}");
            return [$"{ex.GetType().Name}: {ex.Message}"];
        }
    }

    /// <summary>Compile only (for checking a script before using it).</summary>
    public static (Script<object>? Script, IReadOnlyList<string> Errors) Compile(string code)
    {
        var tree = CSharpSyntaxTree.ParseText(code, new CSharpParseOptions(LanguageVersion.Latest, kind: SourceCodeKind.Script));
        var instrumented = ScriptGuard.Instrument(tree.GetRoot()).ToFullString();
        var script = CSharpScript.Create(instrumented, Options, typeof(ScriptGlobals));
        var errors = script.Compile()
            .Where(d => d.Severity == DiagnosticSeverity.Error)
            .Select(d => string.Create(CultureInfo.InvariantCulture, $"line {d.Location.GetLineSpan().StartLinePosition.Line + 1}: {d.GetMessage(CultureInfo.InvariantCulture)}"))
            .ToList();
        return errors.Count > 0 ? (null, errors) : (script, []);
    }

    /// <summary>Stop the running script (timers, handlers); the device carries on without it.</summary>
    public void Stop(string? reason)
    {
        if (_current is not { } g || g.Stopped)
        {
            return;
        }

        g.Stop();
        if (reason is not null)
        {
            StoppedReason = reason;
            Write(reason);
        }
    }

    // ---- registration (from ScriptGlobals) --------------------------------------------------------

    internal void AddTimer(TimeSpan period, Action action)
    {
        var g = _current ?? throw new InvalidOperationException("No script is loading.");
        if (period < _options.MinPeriod)
        {
            throw new ArgumentOutOfRangeException(nameof(period), $"Every needs at least {_options.MinPeriod.TotalMilliseconds:0} ms.");
        }

        g.Timers.Add(Task.Run(async () =>
        {
            using var timer = new PeriodicTimer(period);
            try
            {
                while (await timer.WaitForNextTickAsync(g.Token).ConfigureAwait(false) && !g.Stopped)
                {
                    Invoke(g, action, "timer");
                }
            }
            catch (OperationCanceledException)
            {
            }
        }, CancellationToken.None));
    }

    internal void AddWrite((ObjectIdentifier? Object, PropertyIdentifier? Property) filter, Action<WriteEvent> handler, bool before) =>
        (_current ?? throw new InvalidOperationException("No script is loading.")).Writes.Add((filter.Object, filter.Property, handler, before));

    internal void AddRequest(Action<RequestEvent> handler) =>
        (_current ?? throw new InvalidOperationException("No script is loading.")).Requests.Add(handler);

    internal void Write(string text) => Log?.Invoke(text);

    // ---- dispatch -------------------------------------------------------------------------------

    private BacnetError? OnWriting(PropertyWrite write)
    {
        if (_current is not { Stopped: false } g)
        {
            return null;
        }

        var e = new WriteEvent(write);
        foreach (var (obj, property, handler, before) in g.Writes.ToList())
        {
            if (before && Matches(obj, property, write) && !Invoke(g, () => handler(e), "write"))
            {
                break;
            }

            if (e.Denied is not null)
            {
                return e.Denied;
            }
        }

        return null;
    }

    private void OnWritten(PropertyWrite write)
    {
        if (_current is not { Stopped: false } g)
        {
            return;
        }

        var e = new WriteEvent(write);
        foreach (var (obj, property, handler, before) in g.Writes.ToList())
        {
            if (!before && Matches(obj, property, write) && !Invoke(g, () => handler(e), "write"))
            {
                break;
            }
        }
    }

    private ServerReply? OnRequest(ConfirmedRequest request)
    {
        if (_current is not { Stopped: false, Requests.Count: > 0 } g)
        {
            return null;
        }

        var e = new RequestEvent(request);
        foreach (var handler in g.Requests.ToList())
        {
            if (!Invoke(g, () => handler(e), "request") || e.Reply is not null)
            {
                break;
            }
        }

        return e.Reply;
    }

    private static bool Matches(ObjectIdentifier? obj, PropertyIdentifier? property, PropertyWrite w) =>
        (obj is null || obj == w.Object) && (property is null || property == w.Property);

    /// <summary>Run one callback under the device lock and the time limit. False if the script was stopped.</summary>
    private bool Invoke(Generation g, Action action, string what)
    {
        if (g.Stopped)
        {
            return false;
        }

        try
        {
            Device.RunLocked(() => ScriptGuard.Run(_options.CallbackLimit, action));
            Interlocked.Increment(ref _callbacks);
            return true;
        }
        catch (ScriptTimeoutException ex)
        {
            Stop($"Script stopped: a {what} callback ran past {_options.CallbackLimit.TotalMilliseconds:0} ms ({ex.Message})");
            return false;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (Interlocked.Increment(ref _errors) <= 50)
            {
                Write($"Script error in a {what} callback: {ex.GetType().Name}: {ex.Message}");
            }

            return true;
        }
    }

    public async ValueTask DisposeAsync()
    {
        var timers = _current?.Timers.ToList() ?? [];
        Stop(null);
        Device.Written -= OnWritten;
        Device.WriteFilter = null;
        Device.Intercept = _previousIntercept;
        await Task.WhenAll(timers).ConfigureAwait(false);
        _current?.Dispose();
    }

    /// <summary>One loaded version of the script: its handlers and timers.</summary>
    private sealed class Generation : IDisposable
    {
        private readonly CancellationTokenSource _stop = new();

        public List<Task> Timers { get; } = [];

        public List<(ObjectIdentifier? Object, PropertyIdentifier? Property, Action<WriteEvent> Handler, bool Before)> Writes { get; } = [];

        public List<Action<RequestEvent>> Requests { get; } = [];

        public bool Stopped { get; private set; }

        public CancellationToken Token => _stop.Token;

        public void Stop()
        {
            Stopped = true;
            _stop.Cancel();
        }

        public void Dispose() => _stop.Dispose();
    }
}
