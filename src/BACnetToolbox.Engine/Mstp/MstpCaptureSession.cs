using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Engine.Mstp;

/// <summary>
/// Passive MS/TP capture pipeline: line octets → receive state machine → bus analyzer. Frames, noise and
/// line errors are raised in time order for live views and capture files.
/// </summary>
public sealed class MstpCaptureSession
{
    private readonly MstpReceiver _receiver;

    public MstpCaptureSession(int baudRate, TimestampSource source, TimeSpan? frameAbort = null)
    {
        _receiver = new MstpReceiver(new MstpReceiverOptions { BaudRate = baudRate, FrameAbort = frameAbort ?? TimeSpan.FromMilliseconds(100) });
        Analyzer = new MstpBusAnalyzer(baudRate, source);
        _receiver.FrameReceived += f =>
        {
            Analyzer.OnFrame(f);
            FrameReceived?.Invoke(f);
        };
        _receiver.NoiseReceived += n =>
        {
            Analyzer.OnNoise(n);
            NoiseReceived?.Invoke(n);
        };
    }

    public MstpBusAnalyzer Analyzer { get; }

    public long OctetTicks => _receiver.OctetTicks;

    public event Action<MstpCapturedFrame>? FrameReceived;

    public event Action<MstpNoise>? NoiseReceived;

    public void Feed(SerialChunk chunk)
    {
        Analyzer.OnLineErrors(chunk.Errors, chunk.Timestamp);
        _receiver.Feed(chunk.Octets, chunk.Timestamp);
    }

    public void Feed(ReadOnlySpan<byte> octets, long timestamp) => _receiver.Feed(octets, timestamp);

    public void Complete() => _receiver.Flush();

    public async Task RunAsync(IOctetSource source, CancellationToken cancellationToken)
    {
        try
        {
            await foreach (var chunk in source.ReadAsync(cancellationToken).ConfigureAwait(false))
            {
                Feed(chunk);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }

        Complete();
    }
}

/// <summary>How well a block of octets parses as MS/TP at one baud rate.</summary>
public sealed record BaudScore(int BaudRate, int ValidFrames, int BadFrames, long NoiseOctets, long Octets)
{
    /// <summary>Good frames count for, broken frames and stray octets against.</summary>
    public double Score => ValidFrames - (2.0 * BadFrames) - (NoiseOctets / 8.0);

    public bool LooksRight => ValidFrames >= 3 && ValidFrames > 4 * BadFrames;
}

/// <summary>Auto-detects the baud rate by scoring how many valid MS/TP headers and frames each candidate rate yields.</summary>
public static class MstpBaudDetector
{
    public static readonly IReadOnlyList<int> StandardRates = [9600, 19200, 38400, 57600, 76800, 115200];

    /// <summary>
    /// Listens at each standard rate for <paramref name="probe"/> and picks the one that decodes best; null when none
    /// looks right. <paramref name="open"/> opens the line at a rate (listen-only); each one is closed again.
    /// </summary>
    public static async Task<BaudScore?> DetectAsync(Func<int, IOctetSource> open, TimeSpan probe, Action<BaudScore>? tried, CancellationToken ct)
    {
        BaudScore? best = null;
        foreach (var rate in StandardRates)
        {
            var octets = new List<byte>();
            await using (var source = open(rate))
            {
                using var window = CancellationTokenSource.CreateLinkedTokenSource(ct);
                window.CancelAfter(probe);
                try
                {
                    await foreach (var chunk in source.ReadAsync(window.Token).ConfigureAwait(false))
                    {
                        octets.AddRange(chunk.Octets);
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                }
            }

            ct.ThrowIfCancellationRequested();
            var score = Score(rate, octets.ToArray());
            tried?.Invoke(score);
            if (score.LooksRight && (best is null || score.Score > best.Score))
            {
                best = score;
            }
        }

        return best;
    }

    public static BaudScore Score(int baudRate, ReadOnlySpan<byte> octets)
    {
        var receiver = new MstpReceiver(new MstpReceiverOptions { BaudRate = baudRate });
        int valid = 0, bad = 0;
        long noise = 0;
        receiver.FrameReceived += f =>
        {
            if (f.IsValid)
            {
                valid++;
            }
            else
            {
                bad++;
            }
        };
        receiver.NoiseReceived += n => noise += n.Octets.Length;
        receiver.Feed(octets, 0);
        receiver.Flush();
        return new BaudScore(baudRate, valid, bad, noise, octets.Length);
    }
}
