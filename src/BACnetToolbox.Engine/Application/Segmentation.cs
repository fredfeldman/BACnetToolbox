namespace BACnetToolbox.Engine.Application;

/// <summary>What a segment receiver wants sent back: a SegmentACK (positive or negative) for <see cref="SequenceNumber"/>.</summary>
public readonly record struct SegmentAckAction(bool Negative, byte SequenceNumber, byte WindowSize);

/// <summary>
/// Receives a segmented message (ComplexACK at a client, confirmed request at a server) and decides
/// when to acknowledge [135 §5.3, §5.4]. The first segment is acknowledged on its own; after that one
/// SegmentACK per window, plus one for the last segment. A segment out of order gets a negative ACK
/// naming the last one received in order.
/// </summary>
public sealed class SegmentReceiver
{
    private readonly List<byte[]> _segments = [];
    private int _windowStart;

    public SegmentReceiver(byte proposedWindowSize, byte ourMaxWindowSize)
    {
        WindowSize = (byte)Math.Clamp(Math.Min((int)proposedWindowSize, ourMaxWindowSize), 1, 127);
    }

    public byte WindowSize { get; }

    public bool Complete { get; private set; }

    public int SegmentCount => _segments.Count;

    public int Length => _segments.Sum(s => s.Length);

    /// <summary>Offer the next segment; returns the ACK to send, if any.</summary>
    public SegmentAckAction? Accept(byte sequenceNumber, bool moreFollows, ReadOnlySpan<byte> data)
    {
        if (Complete)
        {
            // The sender missed our final ACK; repeat it.
            return new SegmentAckAction(false, (byte)(_segments.Count - 1), WindowSize);
        }

        var expected = _segments.Count;
        if (sequenceNumber != (byte)expected)
        {
            return expected == 0 ? null : new SegmentAckAction(true, (byte)(expected - 1), WindowSize);
        }

        _segments.Add(data.ToArray());
        var received = _segments.Count;
        if (!moreFollows)
        {
            Complete = true;
            return new SegmentAckAction(false, sequenceNumber, WindowSize);
        }

        if (received == 1 || received - _windowStart >= WindowSize)
        {
            _windowStart = received;
            return new SegmentAckAction(false, sequenceNumber, WindowSize);
        }

        return null;
    }

    public byte[] ToArray()
    {
        var result = new byte[Length];
        var at = 0;
        foreach (var s in _segments)
        {
            s.CopyTo(result, at);
            at += s.Length;
        }

        return result;
    }
}

/// <summary>
/// Sends a message in segments [135 §5.3, §5.4]. The first segment goes alone; the peer's SegmentACK
/// then sets the window size. Sequence numbers wrap at 256.
/// </summary>
public sealed class SegmentSender
{
    private readonly ReadOnlyMemory<byte> _data;
    private readonly int _segmentSize;
    private int _windowStart;
    private int _windowEnd;

    public SegmentSender(ReadOnlyMemory<byte> data, int segmentSize, byte proposedWindowSize)
    {
        if (segmentSize < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(segmentSize), "Segment size must be at least one octet.");
        }

        _data = data;
        _segmentSize = segmentSize;
        ProposedWindowSize = (byte)Math.Clamp((int)proposedWindowSize, 1, 127);
        Count = Math.Max(1, (data.Length + segmentSize - 1) / segmentSize);
        WindowSize = 1;
    }

    public int Count { get; }

    public byte ProposedWindowSize { get; }

    /// <summary>Current window size: 1 until the first SegmentACK, then the peer's actual window size.</summary>
    public byte WindowSize { get; private set; }

    /// <summary>Index of the next segment to send.</summary>
    public int Next { get; private set; }

    public bool AllAcknowledged { get; private set; }

    public ReadOnlyMemory<byte> Segment(int index) =>
        _data.Slice(index * _segmentSize, Math.Min(_segmentSize, _data.Length - (index * _segmentSize)));

    public bool IsLast(int index) => index == Count - 1;

    /// <summary>Indexes of the segments to send now; call again after a timeout to resend the same window.</summary>
    public IReadOnlyList<int> CurrentWindow()
    {
        _windowStart = Next;
        _windowEnd = Math.Min(Next + WindowSize, Count);
        return Enumerable.Range(_windowStart, _windowEnd - _windowStart).ToList();
    }

    /// <summary>Apply a SegmentACK. Returns false if its sequence number does not fit the window sent.</summary>
    public bool OnAck(byte sequenceNumber, bool negative, byte actualWindowSize)
    {
        // A NAK may name the segment before the window (none of this window arrived). A positive ACK
        // for it is a duplicate of the previous window's ACK and is ignored [135 5.4.4.3].
        for (var i = _windowStart - 1; i < _windowEnd; i++)
        {
            if ((byte)i == sequenceNumber && (i >= _windowStart || negative))
            {
                Next = i + 1;
                WindowSize = (byte)Math.Clamp((int)actualWindowSize, 1, 127);
                AllAcknowledged = !negative && i == Count - 1;
                return true;
            }
        }

        return false;
    }
}
