using System.Diagnostics;

namespace BACnetToolbox.Transport;

/// <summary>Maps <see cref="Stopwatch"/> timestamps to wall-clock UTC, anchored once at capture start.</summary>
public sealed class CaptureClock
{
    public CaptureClock()
        : this(DateTime.UtcNow, Stopwatch.GetTimestamp())
    {
    }

    public CaptureClock(DateTime anchorUtc, long anchorTimestamp)
    {
        AnchorUtc = DateTime.SpecifyKind(anchorUtc, DateTimeKind.Utc);
        AnchorTimestamp = anchorTimestamp;
    }

    public DateTime AnchorUtc { get; }

    public long AnchorTimestamp { get; }

    public DateTime ToUtc(long timestamp) => AnchorUtc.AddTicks((long)((timestamp - AnchorTimestamp) * (double)TimeSpan.TicksPerSecond / Stopwatch.Frequency));

    public long ToTimestamp(DateTime utc) => AnchorTimestamp + (long)((utc - AnchorUtc).Ticks * (double)Stopwatch.Frequency / TimeSpan.TicksPerSecond);

    public static double Milliseconds(long ticks) => ticks * 1000.0 / Stopwatch.Frequency;

    public static long FromMilliseconds(double ms) => (long)(ms * Stopwatch.Frequency / 1000.0);
}
