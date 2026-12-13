using System.Buffers.Binary;
using System.Diagnostics;

namespace BACnetToolbox.Datalink.Mstp;

public enum MstpFrameStatus
{
    Ok,
    BadHeaderCrc,
    BadDataCrc,

    /// <summary>The line went quiet (Tframe_abort) or a new preamble started before the frame was complete.</summary>
    Truncated,

    /// <summary>Header CRC good, but the length is larger than any receiver accepts.</summary>
    TooLong,
}

/// <summary>
/// A frame (or what is left of one) seen on the line. <see cref="Frame"/> is set whenever the header CRC was
/// good; for <see cref="MstpFrameStatus.BadDataCrc"/> its data is the received (unchecked) field.
/// Timestamps are <see cref="Stopwatch"/> ticks: <see cref="Start"/> is when the first octet began
/// (estimated from the bit rate), <see cref="End"/> when the last one arrived.
/// </summary>
public sealed record MstpCapturedFrame(MstpFrameStatus Status, MstpFrame? Frame, byte[] Raw, long Start, long End, string? Error = null)
{
    public bool IsValid => Status == MstpFrameStatus.Ok;

    public override string ToString() => Status == MstpFrameStatus.Ok
        ? Frame!.ToString()
        : $"[{Status}] " + (Frame?.ToString() ?? Convert.ToHexString(Raw.AsSpan(0, Math.Min(Raw.Length, 16)))) + (Error is null ? "" : $": {Error}");
}

/// <summary>Octets between frames that are not part of any frame (line noise, wrong baud, bias problems).</summary>
public sealed record MstpNoise(byte[] Octets, long Start, long End);

public sealed record MstpReceiverOptions
{
    public int BaudRate { get; init; } = 38400;

    /// <summary>
    /// Silence inside a frame after which it is abandoned. The standard allows 60 bit times up to 100 ms
    /// [135 §9.5.3]; the default is the upper bound because USB adapters deliver octets in bursts.
    /// </summary>
    public TimeSpan FrameAbort { get; init; } = TimeSpan.FromMilliseconds(100);

    /// <summary>Length fields above this are reported as <see cref="MstpFrameStatus.TooLong"/>.</summary>
    public int MaxDataLength { get; init; } = 1600;
}

/// <summary>
/// The receive-frame state machine of [135 §9.5.4] (IDLE → PREAMBLE → HEADER → HEADER_CRC → DATA → DATA_CRC),
/// made tolerant for passive analysis: after a header or data failure the octets after the preamble are
/// scanned again, so a good frame that started inside a broken one (octets lost to overrun or noise) is
/// still found. Never transmits.
/// </summary>
public sealed class MstpReceiver
{
    private enum State
    {
        Idle,
        Preamble,
        Header,
        Data,
    }

    private readonly MstpReceiverOptions _options;
    private readonly long _abortTicks;
    private readonly List<byte> _raw = new(1600);
    private readonly List<long> _times = new(1600);
    private readonly List<byte> _noise = [];
    private long _noiseStart;
    private long _noiseEnd;
    private State _state;
    private int _dataTotal;
    private long _lastTime = long.MinValue;
    private long _lastFed = long.MinValue;

    public MstpReceiver(MstpReceiverOptions? options = null)
    {
        _options = options ?? new MstpReceiverOptions();
        OctetTicks = OctetTicksFor(_options.BaudRate);
        _abortTicks = (long)(_options.FrameAbort.TotalSeconds * Stopwatch.Frequency);
    }

    /// <summary>Time one octet takes on the wire (start + 8 data + stop bits).</summary>
    public long OctetTicks { get; }

    public static long OctetTicksFor(int baudRate) => Stopwatch.Frequency * 10 / baudRate;

    public event Action<MstpCapturedFrame>? FrameReceived;

    public event Action<MstpNoise>? NoiseReceived;

    public long Octets { get; private set; }

    /// <summary>
    /// Feed a chunk read from the port at <paramref name="endTimestamp"/>. The octets are assumed to have
    /// arrived back to back, so earlier octets in the chunk get earlier timestamps.
    /// </summary>
    public void Feed(ReadOnlySpan<byte> octets, long endTimestamp)
    {
        for (var i = 0; i < octets.Length; i++)
        {
            var t = Math.Max(endTimestamp - ((octets.Length - 1 - i) * OctetTicks), _lastFed);
            FeedOctet(octets[i], t);
        }
    }

    public void FeedOctet(byte octet, long timestamp)
    {
        Octets++;
        _lastFed = Math.Max(_lastFed, timestamp);
        while (_state != State.Idle && timestamp - _lastTime > _abortTicks)
        {
            Abandon(MstpFrameStatus.Truncated, "silence inside the frame");
        }

        if (_noise.Count > 0 && timestamp - _noiseEnd > _abortTicks)
        {
            EmitNoise();
        }

        Process(octet, timestamp);
    }

    /// <summary>End of input (or a long silence): report a partial frame and pending noise.</summary>
    public void Flush()
    {
        while (_state != State.Idle)
        {
            Abandon(MstpFrameStatus.Truncated, "capture ended inside the frame");
        }

        EmitNoise();
    }

    private void Process(byte b, long t)
    {
        _lastTime = t;
        switch (_state)
        {
            case State.Idle:
                if (b == MstpFrame.Preamble1)
                {
                    EmitNoise();
                    Begin(b, t);
                    _state = State.Preamble;
                }
                else
                {
                    AddNoise(b, t);
                }

                break;

            case State.Preamble:
                if (b == MstpFrame.Preamble2)
                {
                    Append(b, t);
                    _state = State.Header;
                }
                else
                {
                    // The 0x55 was noise; this octet starts over from IDLE (it may be another 0x55).
                    AddNoise(_raw[0], _times[0]);
                    _raw.Clear();
                    _times.Clear();
                    _state = State.Idle;
                    Process(b, t);
                }

                break;

            case State.Header:
                Append(b, t);
                if (_raw.Count == MstpFrame.HeaderLength)
                {
                    EndOfHeader();
                }

                break;

            case State.Data:
                Append(b, t);
                if (_raw.Count == MstpFrame.HeaderLength + _dataTotal)
                {
                    EndOfData();
                }

                break;
        }
    }

    private void EndOfHeader()
    {
        byte crc = 0xFF;
        for (var i = 2; i < MstpFrame.HeaderLength; i++)
        {
            crc = MstpCrc.HeaderStep(crc, _raw[i]);
        }

        if (crc != MstpCrc.HeaderResidue)
        {
            Abandon(MstpFrameStatus.BadHeaderCrc, null);
            return;
        }

        var length = (_raw[5] << 8) | _raw[6];
        if (length == 0)
        {
            Emit(MstpFrameStatus.Ok, Header(ReadOnlyMemory<byte>.Empty), null);
            return;
        }

        if (length > _options.MaxDataLength)
        {
            Abandon(MstpFrameStatus.TooLong, $"length {length} exceeds {_options.MaxDataLength}");
            return;
        }

        _dataTotal = length + 2; // data + CRC-16, or COBS data + COBS CRC-32K (length field is encoded size − 2)
        _state = State.Data;
    }

    private void EndOfData()
    {
        var field = _raw.Skip(MstpFrame.HeaderLength).ToArray();
        var type = (MstpFrameType)_raw[2];
        if (!MstpFrame.IsCobsType(type))
        {
            ushort crc = 0xFFFF;
            foreach (var b in field)
            {
                crc = MstpCrc.DataStep(crc, b);
            }

            var data = field.AsMemory(0, field.Length - 2);
            if (crc == MstpCrc.DataResidue)
            {
                Emit(MstpFrameStatus.Ok, Header(data), null);
            }
            else
            {
                Abandon(MstpFrameStatus.BadDataCrc, $"data CRC {BinaryPrimitives.ReadUInt16LittleEndian(field.AsSpan(field.Length - 2)):X4}, expected {MstpCrc.Data(data.Span):X4}", data);
            }

            return;
        }

        var error = DecodeCobs(field, out var decoded);
        if (error is null)
        {
            Emit(MstpFrameStatus.Ok, Header(decoded), null);
        }
        else
        {
            Abandon(MstpFrameStatus.BadDataCrc, error, field);
        }
    }

    /// <summary>Split an extended frame's field into data and CRC-32K, check, and COBS-decode.</summary>
    public static string? DecodeCobs(byte[] field, out byte[] data)
    {
        data = [];
        const int EncodedCrcLength = 5;
        if (field.Length <= EncodedCrcLength)
        {
            return "extended frame shorter than its CRC-32K";
        }

        var encodedData = field.AsSpan(0, field.Length - EncodedCrcLength);
        var crcBytes = MstpCobs.Decode(field.AsSpan(field.Length - EncodedCrcLength));
        if (crcBytes is not { Length: 4 })
        {
            return "CRC-32K field is not valid COBS";
        }

        var expected = MstpCrc.Crc32K(encodedData);
        var received = BinaryPrimitives.ReadUInt32LittleEndian(crcBytes);
        if (expected != received)
        {
            return $"CRC-32K {received:X8}, expected {expected:X8}";
        }

        var decoded = MstpCobs.Decode(encodedData);
        if (decoded is null)
        {
            return "data field is not valid COBS";
        }

        data = decoded;
        return null;
    }

    private MstpFrame Header(ReadOnlyMemory<byte> data) => new((MstpFrameType)_raw[2], _raw[3], _raw[4], data);

    private void Begin(byte b, long t)
    {
        _raw.Clear();
        _times.Clear();
        Append(b, t);
    }

    private void Append(byte b, long t)
    {
        _raw.Add(b);
        _times.Add(t);
    }

    private void Emit(MstpFrameStatus status, MstpFrame? frame, string? error)
    {
        var raw = _raw.ToArray();
        var start = _times[0] - OctetTicks;
        var end = _times[^1];
        _raw.Clear();
        _times.Clear();
        _state = State.Idle;
        FrameReceived?.Invoke(new MstpCapturedFrame(status, frame, raw, start, end, error));
    }

    /// <summary>
    /// Report the frame as failed, then rescan. After a header failure every octet after the preamble is
    /// examined again. After a data failure, a preamble inside the data field followed by a good header (or
    /// by too few octets to tell) means octets were lost and the next frame began there: the broken frame is
    /// cut at that point and the rest is examined again.
    /// </summary>
    private void Abandon(MstpFrameStatus status, string? error, ReadOnlyMemory<byte>? data = null)
    {
        var raw = _raw.ToArray();
        var times = _times.ToArray();
        _raw.Clear();
        _times.Clear();
        var inData = _state == State.Data;
        _state = State.Idle;
        var start = times[0] - OctetTicks;

        if (!inData)
        {
            if (status == MstpFrameStatus.Truncated && raw.Length <= 2)
            {
                // Just a preamble before the silence: noise, not a frame.
                foreach (var (b, t) in raw.Zip(times))
                {
                    AddNoise(b, t);
                }

                return;
            }

            FrameReceived?.Invoke(new MstpCapturedFrame(status, null, raw, start, times[^1], error));
            Rescan(raw, times, 2);
            return;
        }

        var cut = FindHiddenFrame(raw);
        if (cut < 0)
        {
            var header = new MstpFrame((MstpFrameType)raw[2], raw[3], raw[4], data ?? raw.AsMemory(MstpFrame.HeaderLength));
            FrameReceived?.Invoke(new MstpCapturedFrame(status, header, raw, start, times[^1], error));
            return;
        }

        var part = raw.AsMemory(0, cut);
        var cutFrame = new MstpFrame((MstpFrameType)raw[2], raw[3], raw[4], part[MstpFrame.HeaderLength..]);
        FrameReceived?.Invoke(new MstpCapturedFrame(MstpFrameStatus.Truncated, cutFrame, part.ToArray(), start, times[cut - 1], "the next frame's preamble arrived inside the data (octets lost?)"));
        Rescan(raw, times, cut);
    }

    private static int FindHiddenFrame(byte[] raw)
    {
        for (var i = MstpFrame.HeaderLength; i + 1 < raw.Length; i++)
        {
            if (raw[i] != MstpFrame.Preamble1 || raw[i + 1] != MstpFrame.Preamble2)
            {
                continue;
            }

            if (i + MstpFrame.HeaderLength > raw.Length)
            {
                return i;
            }

            byte crc = 0xFF;
            for (var j = i + 2; j < i + MstpFrame.HeaderLength; j++)
            {
                crc = MstpCrc.HeaderStep(crc, raw[j]);
            }

            if (crc == MstpCrc.HeaderResidue)
            {
                return i;
            }
        }

        return raw.Length > MstpFrame.HeaderLength && raw[^1] == MstpFrame.Preamble1 ? raw.Length - 1 : -1;
    }

    private void Rescan(byte[] raw, long[] times, int from)
    {
        for (var i = from; i < raw.Length; i++)
        {
            Process(raw[i], times[i]);
        }
    }

    private void AddNoise(byte b, long t)
    {
        if (_noise.Count == 0)
        {
            _noiseStart = t - OctetTicks;
        }

        _noise.Add(b);
        _noiseEnd = t;
    }

    private void EmitNoise()
    {
        if (_noise.Count == 0)
        {
            return;
        }

        var octets = _noise.ToArray();
        _noise.Clear();
        NoiseReceived?.Invoke(new MstpNoise(octets, _noiseStart, _noiseEnd));
    }
}
