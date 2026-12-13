using System.Diagnostics;
using System.IO.Pipes;
using System.IO.Ports;
using System.Runtime.CompilerServices;
using System.Threading.Channels;

namespace BACnetToolbox.Transport.Mstp;

/// <summary>An MS/TP line we can also transmit on (an active node needs both directions).</summary>
public interface IOctetLine : IOctetSource
{
    /// <summary>Put octets on the line. Returns when they have been handed to the driver.</summary>
    void Write(ReadOnlySpan<byte> octets);
}

/// <summary>
/// RS-485 adapter in transmit mode. Most USB-485 adapters switch direction by themselves; for those that
/// key the driver from RTS, set <c>rtsDirection</c> so RTS is raised for the length of each frame.
/// </summary>
public sealed class SerialOctetLine : IOctetLine
{
    private readonly SerialPort _port;
    private readonly bool _rtsDirection;

    private SerialOctetLine(SerialPort port, bool rtsDirection)
    {
        _port = port;
        _rtsDirection = rtsDirection;
    }

    public static SerialOctetLine Open(string portName, int baudRate, bool rtsDirection = false)
    {
        var port = new SerialPort(portName, baudRate, Parity.None, 8, StopBits.One)
        {
            Handshake = Handshake.None,
            RtsEnable = false,
            DtrEnable = false,
            ReadBufferSize = 1 << 16,
            ReadTimeout = SerialPort.InfiniteTimeout,
        };
        port.Open();
        port.DiscardInBuffer();
        return new SerialOctetLine(port, rtsDirection);
    }

    public string Name => $"{_port.PortName} @ {_port.BaudRate}";

    public int BaudRate => _port.BaudRate;

    public TimestampSource TimestampSource => TimestampSource.SerialDriver;

    public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        await using var registration = cancellationToken.Register(() => _port.Close());
        while (!cancellationToken.IsCancellationRequested)
        {
            int count;
            try
            {
                count = await _port.BaseStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (cancellationToken.IsCancellationRequested && ex is OperationCanceledException or IOException or ObjectDisposedException or InvalidOperationException)
            {
                yield break;
            }

            if (count > 0)
            {
                yield return new SerialChunk(buffer.AsSpan(0, count).ToArray(), Stopwatch.GetTimestamp(), SerialLineErrors.None);
            }
        }
    }

    public void Write(ReadOnlySpan<byte> octets)
    {
        if (_rtsDirection)
        {
            _port.RtsEnable = true;
        }

        _port.BaseStream.Write(octets);
        _port.BaseStream.Flush();
        if (_rtsDirection)
        {
            // Hold RTS until the UART has shifted the last octet out.
            var until = Stopwatch.GetTimestamp() + (Stopwatch.Frequency * 10 * (octets.Length + 1) / _port.BaudRate);
            while (_port.BytesToWrite > 0 || Stopwatch.GetTimestamp() < until)
            {
                Thread.SpinWait(50);
            }

            _port.RtsEnable = false;
        }
    }

    public ValueTask DisposeAsync()
    {
        _port.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// A named pipe used as an MS/TP line, as YABE does (its DemoServer serves its MS/TP node on
/// <c>\\.\pipe\COM1003</c>). Byte stream, no line timing.
/// </summary>
public sealed class PipeOctetLine : IOctetLine
{
    private readonly NamedPipeClientStream _pipe;
    private readonly Lock _writeLock = new();

    private PipeOctetLine(NamedPipeClientStream pipe, string name, int baudRate)
    {
        _pipe = pipe;
        Name = $"pipe {name}";
        BaudRate = baudRate;
    }

    /// <summary>Connect to <paramref name="name"/> (with or without the <c>\\.\pipe\</c> prefix).</summary>
    public static async Task<PipeOctetLine> ConnectAsync(string name, int baudRate = 38400, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        const string Prefix = @"\\.\pipe\";
        var bare = name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ? name[Prefix.Length..] : name;
        var pipe = new NamedPipeClientStream(".", bare, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            await pipe.ConnectAsync(timeout ?? TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return new PipeOctetLine(pipe, bare, baudRate);
    }

    public string Name { get; }

    public int BaudRate { get; }

    public TimestampSource TimestampSource => TimestampSource.SerialDriver;

    public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        while (!cancellationToken.IsCancellationRequested)
        {
            int count;
            try
            {
                count = await _pipe.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException)
            {
                yield break;
            }

            if (count == 0)
            {
                yield break; // the other end closed the pipe
            }

            yield return new SerialChunk(buffer.AsSpan(0, count).ToArray(), Stopwatch.GetTimestamp(), SerialLineErrors.None);
        }
    }

    public void Write(ReadOnlySpan<byte> octets)
    {
        lock (_writeLock)
        {
            try
            {
                _pipe.Write(octets);
                _pipe.Flush();
            }
            catch (IOException)
            {
                // Pipe closed by the other end; reading will end too.
            }
        }
    }

    public ValueTask DisposeAsync() => _pipe.DisposeAsync();
}

/// <summary>
/// An in-memory RS-485 bus: whatever one attached line writes, every other attached line reads. For tests
/// and demos of several nodes (ours or simulated devices) without hardware.
/// </summary>
public sealed class VirtualMstpBus
{
    private readonly Lock _lock = new();
    private readonly List<Line> _lines = [];

    public VirtualMstpBus(int baudRate = 38400) => BaudRate = baudRate;

    public int BaudRate { get; }

    public IOctetLine Attach(string name)
    {
        var line = new Line(this, name);
        lock (_lock)
        {
            _lines.Add(line);
        }

        return line;
    }

    private void Broadcast(Line from, ReadOnlySpan<byte> octets)
    {
        var chunk = new SerialChunk(octets.ToArray(), Stopwatch.GetTimestamp(), SerialLineErrors.None);
        lock (_lock)
        {
            foreach (var l in _lines)
            {
                if (l != from)
                {
                    l.Incoming.Writer.TryWrite(chunk);
                }
            }
        }
    }

    private void Detach(Line line)
    {
        lock (_lock)
        {
            _lines.Remove(line);
        }

        line.Incoming.Writer.TryComplete();
    }

    private sealed class Line(VirtualMstpBus bus, string name) : IOctetLine
    {
        public Channel<SerialChunk> Incoming { get; } = Channel.CreateUnbounded<SerialChunk>(new UnboundedChannelOptions { SingleReader = true });

        public string Name { get; } = $"virtual bus ({name})";

        public int BaudRate => bus.BaudRate;

        public TimestampSource TimestampSource => TimestampSource.Exact;

        public async IAsyncEnumerable<SerialChunk> ReadAsync([EnumeratorCancellation] CancellationToken cancellationToken)
        {
            while (true)
            {
                SerialChunk chunk;
                try
                {
                    if (!await Incoming.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        yield break;
                    }

                    if (!Incoming.Reader.TryRead(out chunk!))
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

        public void Write(ReadOnlySpan<byte> octets) => bus.Broadcast(this, octets);

        public ValueTask DisposeAsync()
        {
            bus.Detach(this);
            return ValueTask.CompletedTask;
        }
    }
}
