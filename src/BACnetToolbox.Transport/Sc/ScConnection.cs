using System.Diagnostics;
using System.Net;
using System.Net.WebSockets;
using BACnetToolbox.Datalink.Sc;

namespace BACnetToolbox.Transport.Sc;

/// <summary>Direction of a logged BVLC-SC message.</summary>
public enum ScDirection
{
    Sent,
    Received,
}

/// <summary>A BVLC-SC message seen on one of our connections (the SC traffic log).</summary>
public sealed record ScTraffic(long Timestamp, ScDirection Direction, string Peer, ScMessage? Message, byte[] Raw, string? Error = null)
{
    public override string ToString() => $"{(Direction == ScDirection.Sent ? "TX" : "RX")} {Peer}: {(Message?.ToString() ?? $"undecodable ({Error}) {Convert.ToHexString(Raw)}")}";
}

/// <summary>
/// One BACnet/SC WebSocket connection: sends and receives whole BVLC-SC messages (one binary frame each),
/// numbers outgoing messages, and remembers when anything last arrived (for heartbeats).
/// </summary>
public sealed class ScConnection : IAsyncDisposable
{
    private readonly WebSocket _socket;
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _stop = new();
    private int _nextId = Random.Shared.Next(0, 65536);
    private Task? _receive;
    private int _closed;

    public ScConnection(WebSocket socket, IPEndPoint remote, string label, int maxBvlcLength = 65535)
    {
        _socket = socket;
        Remote = remote;
        Label = label;
        MaxReceive = maxBvlcLength;
        LastReceived = Stopwatch.GetTimestamp();
    }

    public IPEndPoint Remote { get; }

    /// <summary>For logs: "hub wss://…", "node 02:…".</summary>
    public string Label { get; set; }

    public int MaxReceive { get; set; }

    public long LastReceived { get; private set; }

    public bool IsOpen => _closed == 0 && _socket.State == WebSocketState.Open;

    public event Action<ScConnection, ScMessage>? MessageReceived;

    /// <summary>A frame that did not decode, with the error to NAK with.</summary>
    public event Action<ScConnection, byte[], ScDecodeError>? Malformed;

    /// <summary>The connection ended: the reason, in words.</summary>
    public event Action<ScConnection, string>? Closed;

    public event Action<ScTraffic>? Traffic;

    public ushort NextMessageId() => (ushort)Interlocked.Increment(ref _nextId);

    public void Start() => _receive ??= Task.Run(ReceiveLoopAsync, CancellationToken.None);

    /// <summary>Wait for the next message (used for the Connect-Request/Accept exchange before <see cref="Start"/>).</summary>
    public async Task<ScMessage> ReceiveOneAsync(CancellationToken ct)
    {
        while (true)
        {
            var raw = await ReadFrameAsync(ct).ConfigureAwait(false) ?? throw new IOException(CloseText());
            if (ScMessage.TryDecode(raw, out var m, out var error))
            {
                Traffic?.Invoke(new ScTraffic(Stopwatch.GetTimestamp(), ScDirection.Received, Label, m, raw));
                return m!;
            }

            Traffic?.Invoke(new ScTraffic(Stopwatch.GetTimestamp(), ScDirection.Received, Label, null, raw, error!.Reason));
            throw new InvalidDataException($"Undecodable BVLC-SC message: {error!.Reason}");
        }
    }

    public async Task SendAsync(ScMessage message, CancellationToken ct = default)
    {
        var raw = message.Encode();
        await SendRawAsync(raw, ct).ConfigureAwait(false);
        Traffic?.Invoke(new ScTraffic(Stopwatch.GetTimestamp(), ScDirection.Sent, Label, message, raw));
    }

    /// <summary>Send octets as one binary frame, valid BVLC-SC or not (fault injection).</summary>
    public async Task SendRawAsync(ReadOnlyMemory<byte> raw, CancellationToken ct = default)
    {
        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _socket.SendAsync(raw, WebSocketMessageType.Binary, true, ct).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    private async Task<byte[]?> ReadFrameAsync(CancellationToken ct)
    {
        var buffer = new byte[4096];
        using var ms = new MemoryStream();
        while (true)
        {
            var r = await _socket.ReceiveAsync(buffer.AsMemory(), ct).ConfigureAwait(false);
            if (r.MessageType == WebSocketMessageType.Close)
            {
                return null;
            }

            ms.Write(buffer, 0, r.Count);
            if (ms.Length > MaxReceive)
            {
                throw new InvalidDataException($"Frame longer than our Max-BVLC-Length {MaxReceive}.");
            }

            if (r.EndOfMessage)
            {
                LastReceived = Stopwatch.GetTimestamp();
                return r.MessageType == WebSocketMessageType.Binary ? ms.ToArray() : [];
            }
        }
    }

    private string CloseText() => _socket.CloseStatus is { } s ? $"closed by peer ({s}{(string.IsNullOrEmpty(_socket.CloseStatusDescription) ? "" : $": {_socket.CloseStatusDescription}")})" : "closed by peer";

    private async Task ReceiveLoopAsync()
    {
        var reason = "closed";
        try
        {
            while (!_stop.IsCancellationRequested)
            {
                var raw = await ReadFrameAsync(_stop.Token).ConfigureAwait(false);
                if (raw is null)
                {
                    reason = CloseText();
                    break;
                }

                if (raw.Length == 0)
                {
                    continue; // text frames are not BACnet/SC; ignore
                }

                if (ScMessage.TryDecode(raw, out var m, out var error))
                {
                    Traffic?.Invoke(new ScTraffic(Stopwatch.GetTimestamp(), ScDirection.Received, Label, m, raw));
                    MessageReceived?.Invoke(this, m!);
                }
                else
                {
                    Traffic?.Invoke(new ScTraffic(Stopwatch.GetTimestamp(), ScDirection.Received, Label, null, raw, error!.Reason));
                    Malformed?.Invoke(this, raw, error!);
                }
            }
        }
        catch (OperationCanceledException)
        {
            reason = "closed locally";
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or InvalidDataException or ObjectDisposedException)
        {
            reason = $"connection lost: {ex.Message}";
        }

        if (Interlocked.Exchange(ref _closed, 1) == 0)
        {
            Closed?.Invoke(this, reason);
        }
    }

    /// <summary>Close the WebSocket (with a close frame if it is still open).</summary>
    public async Task CloseAsync(string reason = "", WebSocketCloseStatus status = WebSocketCloseStatus.NormalClosure)
    {
        var first = Interlocked.Exchange(ref _closed, 1) == 0;
        try
        {
            if (_socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
            {
                using var t = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                await _socket.CloseOutputAsync(status, reason, t.Token).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
        }

        await _stop.CancelAsync().ConfigureAwait(false);
        _socket.Abort();
        if (_receive is not null)
        {
            try
            {
                await _receive.ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException)
            {
            }
        }

        if (first)
        {
            Closed?.Invoke(this, string.IsNullOrEmpty(reason) ? "closed locally" : reason);
        }
    }

    /// <summary>Drop the TCP connection without any WebSocket close (fault injection: hub "crash").</summary>
    public void Abort()
    {
        _socket.Abort();
    }

    public async ValueTask DisposeAsync()
    {
        await CloseAsync().ConfigureAwait(false);
        _socket.Dispose();
        _sendLock.Dispose();
        _stop.Dispose();
    }
}
