using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using BACnetToolbox.Datalink.Mstp;

namespace BACnetToolbox.Transport.Mstp;

/// <summary>
/// BACnet MS/TP as a datalink: an <see cref="MstpMasterNode"/> on an <see cref="IOctetLine"/>. One thread
/// owns the receive FSM and the node, so timing decisions never wait on the application. NPDUs go out on
/// our token; replies to Data-Expecting-Reply go out at once if the layer above queues them within
/// <see cref="MstpNodeOptions.ReplyDelay"/>, else Reply-Postponed is sent and the reply follows on our token.
/// </summary>
public sealed class MstpPort : IDatalinkPort
{
    private readonly IOctetLine _line;
    private readonly MstpNodeOptions _options;
    private readonly MstpMasterNode _node;
    private readonly MstpReceiver _receiver;
    private readonly ConcurrentQueue<SerialChunk> _incoming = new();
    private readonly ConcurrentQueue<MstpFrame> _outgoing = new();
    private readonly AutoResetEvent _wake = new(false);
    private readonly CancellationTokenSource _stop = new();
    private readonly Stopwatch _clock = Stopwatch.StartNew();
    private readonly Queue<byte[]> _recentlySent = new();
    private readonly ConcurrentDictionary<byte, TaskCompletionSource<byte[]>> _tests = new();
    private readonly Thread _thread;
    private readonly Task _reader;
    private readonly bool _allowExtended;
    private bool _duplicateMacReported;
    private int _dataFramesSent;

    private MstpPort(IOctetLine line, MstpNodeOptions options, bool allowExtendedFrames)
    {
        _line = line;
        _options = options with { BaudRate = line.BaudRate };
        _allowExtended = allowExtendedFrames;
        _node = new MstpMasterNode(_options);
        _receiver = new MstpReceiver(new MstpReceiverOptions { BaudRate = line.BaudRate });
        _receiver.FrameReceived += OnCapturedFrame;
        _receiver.NoiseReceived += n => _node.InvalidOctets(n.Octets.Length, Now, false);
        _node.Transmit += OnTransmit;
        _node.Received += OnNodeReceived;
        _node.TestResponse += f =>
        {
            if (_tests.TryRemove(f.Source, out var tcs))
            {
                tcs.TrySetResult(f.Data.ToArray());
            }
        };
        _node.Log += m => Log?.Invoke(m);
        _thread = new Thread(Run) { IsBackground = true, Name = $"MS/TP {_options.Mac}", Priority = ThreadPriority.AboveNormal };
        _reader = Task.Run(ReadLoopAsync);
    }

    /// <summary>Join the bus on <paramref name="line"/> as master <see cref="MstpNodeOptions.Mac"/>.</summary>
    public static MstpPort Start(IOctetLine line, MstpNodeOptions options, bool allowExtendedFrames = false)
    {
        var port = new MstpPort(line, options, allowExtendedFrames);
        HighResolutionTimer.Begin();
        port._node.Start(port.Now);
        port._thread.Start();
        return port;
    }

    public string Name => $"MS/TP {_line.Name}, MAC {_options.Mac}";

    public byte[] LocalMac => [_options.Mac];

    public int MaxNpduLength => _allowExtended ? MstpFrame.MaxExtendedDataLength : MstpFrame.MaxLegacyDataLength;

    public MstpNodeOptions Options => _options;

    public event Action<DatalinkFrame>? FrameReceived;

    /// <summary>Token ring events in plain words (raised on the port thread).</summary>
    public event Action<string>? Log;

    /// <summary>The line stopped delivering (USB adapter unplugged, pipe closed …) without Dispose: the reason.</summary>
    public event Action<string>? LineClosed;

    /// <summary>Every valid frame seen on the line, ours included (raised on the port thread).</summary>
    public event Action<MstpFrame, bool>? FrameTraced;

    public MstpMasterState State => _node.State;

    public byte NextStation => _node.NextStation;

    public bool SoleMaster => _node.SoleMaster;

    public long TokensReceived => _node.TokensReceived;

    public long RepliesPostponed => _node.RepliesPostponed;

    public long ReplyTimeouts => _node.ReplyTimeouts;

    /// <summary>Whether the node is in the token ring (false for a slave, and for a low-impact master while idle).</summary>
    public bool InRing => _node.InRing;

    /// <summary>Slave: requests not answered within the reply delay.</summary>
    public long RepliesMissed => _node.RepliesMissed;

    /// <summary>Slave: frames it was asked to send but may not (unsolicited).</summary>
    public long FramesDropped => _node.FramesDropped;

    /// <summary>Low-impact: tokens and polls let pass while out of the ring.</summary>
    public long TokensDeclined => _node.TokensDeclined;

    /// <summary>
    /// Faults this node commits on the bus (fault injection): token faults, Reply-Postponed, and bad CRCs or
    /// truncation on the data frames it sends. Safe to change while running.
    /// </summary>
    public MstpFaults Faults
    {
        get => _node.Faults;
        set => _node.Faults = value;
    }

    /// <summary>Data frames sent with a fault applied.</summary>
    public long FramesCorrupted { get; private set; }

    private TimeSpan Now => _clock.Elapsed;

    public ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default)
    {
        if (npdu.Length > MaxNpduLength)
        {
            throw new ArgumentException($"NPDU of {npdu.Length} octets is longer than MS/TP carries ({MaxNpduLength}).", nameof(npdu));
        }

        var destination = destinationMac is { Length: 1 } mac ? mac[0] : MstpFrame.BroadcastAddress;
        var expectingReply = npdu.Length > 1 && (npdu.Span[1] & 0x04) != 0 && destination != MstpFrame.BroadcastAddress;
        var extended = npdu.Length > MstpFrame.MaxLegacyDataLength;
        var type = (expectingReply, extended) switch
        {
            (true, false) => MstpFrameType.BacnetDataExpectingReply,
            (false, false) => MstpFrameType.BacnetDataNotExpectingReply,
            (true, true) => MstpFrameType.BacnetExtendedDataExpectingReply,
            (false, true) => MstpFrameType.BacnetExtendedDataNotExpectingReply,
        };
        _outgoing.Enqueue(new MstpFrame(type, destination, _options.Mac, npdu.ToArray()));
        _wake.Set();
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Send a Test-Request with <paramref name="data"/> to <paramref name="destination"/> and return the
    /// Test-Response data, or null if none arrived within <paramref name="timeout"/>.
    /// </summary>
    public async Task<byte[]?> TestAsync(byte destination, byte[] data, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        _tests[destination] = tcs;
        _outgoing.Enqueue(new MstpFrame(MstpFrameType.TestRequest, destination, _options.Mac, data));
        _wake.Set();
        try
        {
            return await tcs.Task.WaitAsync(timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            _tests.TryRemove(destination, out _);
            return null;
        }
    }

    private async Task ReadLoopAsync()
    {
        try
        {
            await foreach (var chunk in _line.ReadAsync(_stop.Token).ConfigureAwait(false))
            {
                _incoming.Enqueue(chunk);
                _wake.Set();
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (!_stop.IsCancellationRequested)
        {
            Log?.Invoke($"{_line.Name} failed: {ex.Message}");
            LineClosed?.Invoke($"{_line.Name} failed: {ex.Message}");
            return;
        }

        if (!_stop.IsCancellationRequested)
        {
            Log?.Invoke($"{_line.Name} closed");
            LineClosed?.Invoke($"{_line.Name} closed");
        }
    }

    private void Run()
    {
        while (!_stop.IsCancellationRequested)
        {
            while (_incoming.TryDequeue(out var chunk))
            {
                _node.LineActivity(Now);
                _receiver.Feed(chunk.Octets, chunk.Timestamp);
            }

            while (_outgoing.TryDequeue(out var frame))
            {
                _node.Enqueue(frame);
            }

            _node.Tick(Now);
            _wake.WaitOne(1);
        }
    }

    private void OnCapturedFrame(MstpCapturedFrame captured)
    {
        var now = Now;
        if (!captured.IsValid || captured.Frame is not { } frame)
        {
            _node.InvalidOctets(captured.Raw.Length, now, true);
            return;
        }

        if (frame.Source == _options.Mac)
        {
            if (IsEcho(captured.Raw))
            {
                return; // our own frame read back (adapters with echo)
            }

            if (!_duplicateMacReported)
            {
                _duplicateMacReported = true;
                Log?.Invoke($"Another station is sending with our MAC {_options.Mac}: {frame}");
            }

            return;
        }

        FrameTraced?.Invoke(frame, false);
        _node.FrameReceived(frame, captured.Raw.Length, now);
    }

    private bool IsEcho(byte[] raw)
    {
        foreach (var sent in _recentlySent)
        {
            if (sent.AsSpan().SequenceEqual(raw))
            {
                return true;
            }
        }

        return false;
    }

    private void OnTransmit(MstpFrame frame)
    {
        var bytes = frame.Encode();
        if (!frame.Data.IsEmpty && _node.Faults is { } f && (f.BadHeaderCrcEvery > 0 || f.BadDataCrcEvery > 0 || f.TruncateEvery > 0))
        {
            bytes = Corrupt(bytes, f, ++_dataFramesSent);
        }

        _recentlySent.Enqueue(bytes);
        if (_recentlySent.Count > 8)
        {
            _recentlySent.Dequeue();
        }

        FrameTraced?.Invoke(frame, true);
        _line.Write(bytes);
    }

    private byte[] Corrupt(byte[] bytes, MstpFaults f, int n)
    {
        static bool Due(int every, int n) => every > 0 && n % every == 0;
        var faulty = false;
        if (Due(f.BadHeaderCrcEvery, n))
        {
            bytes[MstpFrame.HeaderLength - 1] ^= 0xFF;
            faulty = true;
        }

        if (Due(f.BadDataCrcEvery, n))
        {
            bytes[^1] ^= 0xFF;
            faulty = true;
        }

        if (Due(f.TruncateEvery, n))
        {
            // Keep the header and half the data: the receiver must time out (Tframe_abort) and drop it.
            var keep = MstpFrame.HeaderLength + ((bytes.Length - MstpFrame.HeaderLength) / 2);
            bytes = bytes[..keep];
            faulty = true;
        }

        if (faulty)
        {
            FramesCorrupted++;
        }

        return bytes;
    }

    private void OnNodeReceived(MstpFrame frame)
    {
        if (!MstpFrame.CarriesNpdu(frame.FrameType))
        {
            return;
        }

        FrameReceived?.Invoke(new DatalinkFrame([frame.Source], frame.Data, MstpFrame.HeaderLength, frame.IsBroadcast, Stopwatch.GetTimestamp()));
    }

    public async ValueTask DisposeAsync()
    {
        if (_stop.IsCancellationRequested)
        {
            return;
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        _wake.Set();
        if (Thread.CurrentThread != _thread)
        {
            _thread.Join(TimeSpan.FromSeconds(2));
        }

        await _line.DisposeAsync().ConfigureAwait(false);
        try
        {
            await _reader.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }

        HighResolutionTimer.End();
        _wake.Dispose();
        _stop.Dispose();
        foreach (var tcs in _tests.Values)
        {
            tcs.TrySetCanceled();
        }
    }

    /// <summary>1 ms timer resolution on Windows while a port is open (MS/TP timers are a few ms).</summary>
    private static class HighResolutionTimer
    {
        private static int _users;

        public static void Begin()
        {
            if (OperatingSystem.IsWindows() && Interlocked.Increment(ref _users) == 1)
            {
                _ = TimeBeginPeriod(1);
            }
        }

        public static void End()
        {
            if (OperatingSystem.IsWindows() && Interlocked.Decrement(ref _users) == 0)
            {
                _ = TimeEndPeriod(1);
            }
        }

        [DllImport("winmm.dll", EntryPoint = "timeBeginPeriod")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint TimeBeginPeriod(uint period);

        [DllImport("winmm.dll", EntryPoint = "timeEndPeriod")]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern uint TimeEndPeriod(uint period);
    }
}
