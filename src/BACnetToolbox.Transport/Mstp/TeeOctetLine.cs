using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace BACnetToolbox.Transport.Mstp;

/// <summary>
/// One physical line shared by several users: a single pump reads the line and hands every chunk to
/// <see cref="ChunkRead"/> listeners (capture streams) and to each open <see cref="Tap"/> (an MS/TP node).
/// Writes through a tap go to the line and, unless the line echoes its own transmissions, are reported as
/// chunks too (with <c>Sent</c> set), so captures show the whole bus.
/// </summary>
public sealed class TeeOctetLine : IAsyncDisposable
{
    private readonly IOctetSource _inner;
    private readonly IOctetLine? _writable;
    private readonly bool _lineEchoes;
    private readonly Lock _lock = new();
    private readonly List<TapLine> _taps = [];
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _pump;

    /// <param name="inner">The line. Taps can write only if it is an <see cref="IOctetLine"/>.</param>
    /// <param name="lineEchoes">The line reads back what is written (RS-485 with the receiver left on): sent chunks are then not reported twice.</param>
    public TeeOctetLine(IOctetSource inner, bool lineEchoes = false)
    {
        _inner = inner;
        _writable = inner as IOctetLine;
        _lineEchoes = lineEchoes;
        _pump = Task.Run(PumpAsync);
    }

    public string Name => _inner.Name;

    public int BaudRate => _inner.BaudRate;

    public TimestampSource TimestampSource => _inner.TimestampSource;

    public bool CanWrite => _writable is not null;

    /// <summary>Every chunk on the line; <c>sent</c> is true for the agent's own transmissions. Raised on the pump or the writer's thread.</summary>
    public event Action<SerialChunk, bool>? ChunkRead;

    /// <summary>The line ended (unplugged adapter, closed pipe) or failed.</summary>
    public event Action<Exception?>? Ended;

    /// <summary>A view of the line for one node: reads every chunk from now on, writes to the line. Disposing it detaches only the view.</summary>
    public IOctetLine Tap(string name)
    {
        if (_writable is null)
        {
            throw new InvalidOperationException($"{_inner.Name} is listen-only.");
        }

        var tap = new TapLine(this, name);
        lock (_lock)
        {
            _taps.Add(tap);
        }

        return tap;
    }

    private async Task PumpAsync()
    {
        Exception? failure = null;
        try
        {
            await foreach (var chunk in _inner.ReadAsync(_stop.Token).ConfigureAwait(false))
            {
                ChunkRead?.Invoke(chunk, false);
                lock (_lock)
                {
                    foreach (var t in _taps)
                    {
                        t.Incoming.Writer.TryWrite(chunk);
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            failure = ex;
        }

        if (!_stop.IsCancellationRequested)
        {
            Ended?.Invoke(failure);
        }

        lock (_lock)
        {
            foreach (var t in _taps)
            {
                t.Incoming.Writer.TryComplete();
            }
        }
    }

    private void Write(ReadOnlySpan<byte> octets)
    {
        var stamp = Stopwatch.GetTimestamp();
        _writable!.Write(octets);
        if (!_lineEchoes)
        {
            ChunkRead?.Invoke(new SerialChunk(octets.ToArray(), stamp, SerialLineErrors.None), true);
        }
    }

    private void Detach(TapLine tap)
    {
        lock (_lock)
        {
            _taps.Remove(tap);
        }

        tap.Incoming.Writer.TryComplete();
    }

    public async ValueTask DisposeAsync()
    {
        if (_stop.IsCancellationRequested)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        await _inner.DisposeAsync().ConfigureAwait(false);
        try
        {
            await _pump.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }

        _stop.Dispose();
    }

    private sealed class TapLine(TeeOctetLine tee, string name) : IOctetLine
    {
        public Channel<SerialChunk> Incoming { get; } = Channel.CreateUnbounded<SerialChunk>(new UnboundedChannelOptions { SingleReader = true });

        public string Name => $"{tee.Name} ({name})";

        public int BaudRate => tee.BaudRate;

        public TimestampSource TimestampSource => tee.TimestampSource;

        public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            while (true)
            {
                SerialChunk? chunk;
                try
                {
                    if (!await Incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        yield break;
                    }

                    if (!Incoming.Reader.TryRead(out chunk))
                    {
                        continue;
                    }
                }
                catch (OperationCanceledException)
                {
                    yield break;
                }

                yield return chunk;
            }
        }

        public void Write(ReadOnlySpan<byte> octets) => tee.Write(octets);

        public ValueTask DisposeAsync()
        {
            tee.Detach(this);
            return ValueTask.CompletedTask;
        }
    }
}
