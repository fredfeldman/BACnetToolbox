using System.Collections.Concurrent;

namespace BACnetToolbox.Api;

/// <summary>A long operation (discover, …) as clients see it.</summary>
public sealed record JobView(string Id, string Kind, string State, DateTime StartedUtc, DateTime? FinishedUtc, int? Done, int? Total, string? Message, object? Result, string? Error);

/// <summary>
/// Long operations run as jobs: the request returns 202 at once with the job, and the client polls
/// <c>GET /jobs/{id}</c> or follows the event stream, and may cancel. The last <see cref="Kept"/> jobs are kept.
/// </summary>
public sealed class JobManager(EventHub events)
{
    public const int Kept = 100;

    private readonly ConcurrentDictionary<string, Job> _jobs = new();
    private int _next;

    public IReadOnlyList<JobView> List() => [.. _jobs.Values.OrderBy(j => j.Number).Select(j => j.View())];

    public JobView? Get(string id) => _jobs.TryGetValue(id, out var j) ? j.View() : null;

    /// <summary>Running jobs of one kind (e.g. to refuse a second discovery).</summary>
    public JobView? Running(string kind) => _jobs.Values.FirstOrDefault(j => j.Kind == kind && j.IsRunning)?.View();

    public JobView Start(string kind, Func<Job, CancellationToken, Task<object?>> work)
    {
        var number = Interlocked.Increment(ref _next);
        var job = new Job(this, $"{kind}-{number}", kind, number);
        _jobs[job.Id] = job;
        Prune();
        events.Publish("job", job.View());
        _ = Task.Run(async () =>
        {
            try
            {
                job.Finish("succeeded", await work(job, job.Cancellation.Token).ConfigureAwait(false), null);
            }
            catch (OperationCanceledException) when (job.Cancellation.IsCancellationRequested)
            {
                job.Finish("cancelled", null, null);
            }
#pragma warning disable CA1031 // a job reports any failure to its client
            catch (Exception ex)
#pragma warning restore CA1031
            {
                job.Finish("failed", null, ApiErrors.Describe(ex).Error);
            }
        });
        return job.View();
    }

    /// <summary>Ask a running job to stop. False when there is no such job.</summary>
    public bool Cancel(string id)
    {
        if (!_jobs.TryGetValue(id, out var job))
        {
            return false;
        }

        job.Cancel();
        return true;
    }

    public void CancelAll()
    {
        foreach (var j in _jobs.Values)
        {
            j.Cancel();
        }
    }

    private void Prune()
    {
        foreach (var old in _jobs.Values.Where(j => !j.IsRunning).OrderBy(j => j.Number).SkipLast(Kept).ToList())
        {
            _jobs.TryRemove(old.Id, out _);
        }
    }

    /// <summary>A running job: reports progress, and ends once.</summary>
    public sealed class Job
    {
        private readonly JobManager _owner;
        private readonly Lock _lock = new();
        private string _state = "running";
        private DateTime? _finished;
        private int? _done;
        private int? _total;
        private string? _message;
        private object? _result;
        private string? _error;

        internal Job(JobManager owner, string id, string kind, int number)
        {
            _owner = owner;
            Id = id;
            Kind = kind;
            Number = number;
        }

        public string Id { get; }

        public string Kind { get; }

        internal int Number { get; }

        internal DateTime Started { get; } = DateTime.UtcNow;

        internal CancellationTokenSource Cancellation { get; } = new();

        internal bool IsRunning
        {
            get
            {
                lock (_lock)
                {
                    return _state == "running";
                }
            }
        }

        public void Report(int? done, int? total, string? message = null)
        {
            lock (_lock)
            {
                (_done, _total, _message) = (done, total, message ?? _message);
            }

            _owner.Events.Publish("job", View());
        }

        internal void Cancel()
        {
            try
            {
                Cancellation.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }

        internal void Finish(string state, object? result, string? error)
        {
            lock (_lock)
            {
                (_state, _result, _error, _finished) = (state, result, error, DateTime.UtcNow);
            }

            _owner.Events.Publish("job", View());
        }

        internal JobView View()
        {
            lock (_lock)
            {
                return new JobView(Id, Kind, _state, Started, _finished, _done, _total, _message, _result, _error);
            }
        }
    }

    private EventHub Events => events;
}
