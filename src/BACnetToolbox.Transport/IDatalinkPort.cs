namespace BACnetToolbox.Transport;

/// <summary>An NPDU received from a datalink, with the sender's datalink address (MAC).</summary>
/// <param name="SourceMac">Datalink address of the sender (6 octets for B/IP, 1 for MS/TP).</param>
/// <param name="Npdu">The NPDU octets.</param>
/// <param name="NpduOffset">Where the NPDU starts in the raw frame, for offset-accurate decode errors.</param>
/// <param name="WasBroadcast">True if the frame was sent as a broadcast.</param>
/// <param name="Timestamp">Stopwatch timestamp when the frame arrived.</param>
public sealed record DatalinkFrame(byte[] SourceMac, ReadOnlyMemory<byte> Npdu, int NpduOffset, bool WasBroadcast, long Timestamp);

/// <summary>
/// One BACnet datalink: B/IP, MS/TP, SC, … The network layer sits on top and only sees MACs and NPDUs.
/// </summary>
public interface IDatalinkPort : IAsyncDisposable
{
    /// <summary>Short description for logs, e.g. "B/IP 192.168.1.5:47808".</summary>
    string Name { get; }

    /// <summary>This port's own datalink address.</summary>
    byte[] LocalMac { get; }

    /// <summary>Largest NPDU the datalink carries.</summary>
    int MaxNpduLength { get; }

    /// <summary>Raised on the receive thread for every NPDU that arrives.</summary>
    event Action<DatalinkFrame>? FrameReceived;

    /// <summary>Send an NPDU to <paramref name="destinationMac"/>, or broadcast it when that is null.</summary>
    ValueTask SendAsync(byte[]? destinationMac, ReadOnlyMemory<byte> npdu, CancellationToken cancellationToken = default);
}
