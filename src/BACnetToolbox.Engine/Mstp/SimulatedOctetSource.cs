using System.Diagnostics;
using System.Runtime.CompilerServices;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Engine.Mstp;

/// <summary>
/// A simulated MS/TP trunk played out in real time: <see cref="MstpTrafficGenerator"/> traffic delivered as
/// a serial port would deliver it, paced by the wall clock. Lets the live capture paths (Wireshark pipe,
/// extcap, the analyzer) run without an RS-485 adapter.
/// </summary>
public sealed class SimulatedOctetSource(MstpTrafficOptions options) : IOctetSource
{
    public MstpTrafficOptions Options { get; } = options;

    public string Name => $"simulated MS/TP bus @ {BaudRate} (masters {string.Join(",", Options.Masters)})";

    public int BaudRate => Options.BaudRate;

    public TimestampSource TimestampSource => TimestampSource.Exact;

    public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var start = Stopwatch.GetTimestamp();
        foreach (var (octets, timestamp) in MstpTrafficGenerator.ToChunks(MstpTrafficGenerator.Stream(Options), BaudRate, chunkSize: 64))
        {
            var due = start + timestamp;
            var wait = due - Stopwatch.GetTimestamp();
            if (wait > 0)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(wait / (double)Stopwatch.Frequency), cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    yield break;
                }
            }

            if (cancellationToken.IsCancellationRequested)
            {
                yield break;
            }

            yield return new SerialChunk(octets, due, SerialLineErrors.None);
        }
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}
