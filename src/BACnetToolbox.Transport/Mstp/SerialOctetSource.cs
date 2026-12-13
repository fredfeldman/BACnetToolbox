using System.Diagnostics;
using System.IO.Ports;
using System.Runtime.CompilerServices;

namespace BACnetToolbox.Transport.Mstp;

/// <summary>Line errors the UART reported since the previous chunk.</summary>
[Flags]
public enum SerialLineErrors
{
    None = 0,
    Framing = 1,
    Parity = 2,
    Overrun = 4,
    BufferOverflow = 8,
    Break = 16,
}

/// <summary>Where timestamps come from, so analyzers can say how far to trust the timing figures.</summary>
public enum TimestampSource
{
    /// <summary>Generated or replayed traffic: exact.</summary>
    Exact,

    /// <summary>Stamped when the OS hands a read to us. USB adapters add 1–16 ms of jitter.</summary>
    SerialDriver,

    /// <summary>Stamped in the receive path of a remote agent's hardware UART.</summary>
    RemoteAgent,
}

/// <summary>Octets read in one go, stamped (Stopwatch ticks) when the read completed.</summary>
public sealed record SerialChunk(byte[] Octets, long Timestamp, SerialLineErrors Errors);

/// <summary>A source of raw MS/TP line octets: a serial port, a replayed log, or a remote agent.</summary>
public interface IOctetSource : IAsyncDisposable
{
    string Name { get; }

    int BaudRate { get; }

    TimestampSource TimestampSource { get; }

    IAsyncEnumerable<SerialChunk> ReadAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Listen-only serial port for MS/TP capture. It never writes, and keeps RTS and DTR off because many
/// RS-485 adapters drive their transmitter enable from one of them. Use a receive-only adapter (or one with
/// the driver enable tied off) on a live bus.
/// </summary>
public sealed class SerialOctetSource : IOctetSource
{
    private readonly SerialPort _port;
    private int _errors;

    private SerialOctetSource(SerialPort port)
    {
        _port = port;
        _port.ErrorReceived += OnError;
        _port.PinChanged += OnPinChanged;
    }

    public static SerialOctetSource Open(string portName, int baudRate)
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
        return new SerialOctetSource(port);
    }

    public static string[] PortNames() => SerialPort.GetPortNames();

    public string Name => $"{_port.PortName} @ {_port.BaudRate} (listen-only)";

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

            var timestamp = Stopwatch.GetTimestamp();
            if (count == 0)
            {
                continue;
            }

            var errors = (SerialLineErrors)Interlocked.Exchange(ref _errors, 0);
            yield return new SerialChunk(buffer.AsSpan(0, count).ToArray(), timestamp, errors);
        }
    }

    private void OnError(object sender, SerialErrorReceivedEventArgs e)
    {
        var flag = e.EventType switch
        {
            SerialError.Frame => SerialLineErrors.Framing,
            SerialError.RXParity => SerialLineErrors.Parity,
            SerialError.Overrun => SerialLineErrors.Overrun,
            SerialError.RXOver => SerialLineErrors.BufferOverflow,
            _ => SerialLineErrors.None,
        };
        Interlocked.Or(ref _errors, (int)flag);
    }

    private void OnPinChanged(object sender, SerialPinChangedEventArgs e)
    {
        if (e.EventType == SerialPinChange.Break)
        {
            Interlocked.Or(ref _errors, (int)SerialLineErrors.Break);
        }
    }

    public ValueTask DisposeAsync()
    {
        _port.ErrorReceived -= OnError;
        _port.PinChanged -= OnPinChanged;
        _port.Dispose();
        return ValueTask.CompletedTask;
    }
}
