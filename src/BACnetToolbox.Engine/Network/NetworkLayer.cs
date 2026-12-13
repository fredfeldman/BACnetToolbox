using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Transport;

namespace BACnetToolbox.Engine.Network;

/// <summary>An APDU that arrived, with where it came from.</summary>
public sealed record ApduReceived(BacnetAddress Source, Apdu Apdu, Npdu Npdu, DatalinkFrame Frame);

/// <summary>A frame that could not be decoded as NPDU/APDU.</summary>
public sealed record FrameDecodeFailed(DatalinkFrame Frame, DecodeError Error);

/// <summary>
/// The network layer of a non-router node [135 §6]: wraps APDUs in NPDUs with the right DNET/DADR and
/// hands incoming APDUs up with their source address. Network-layer messages are passed up as is.
/// </summary>
public sealed class NetworkLayer : IAsyncDisposable
{
    public NetworkLayer(IDatalinkPort port)
    {
        Port = port;
        port.FrameReceived += OnFrame;
    }

    public IDatalinkPort Port { get; }

    /// <summary>Largest APDU that fits our datalink after the largest NPDU header (routed, 6-octet MACs).</summary>
    public int MaxApduLength => Math.Min(1476, Port.MaxNpduLength - 21);

    public event Action<ApduReceived>? ApduReceived;

    public event Action<BacnetAddress, Npdu>? NetworkMessageReceived;

    public event Action<FrameDecodeFailed>? DecodeFailed;

    public ValueTask SendApduAsync(BacnetAddress destination, Apdu apdu, bool expectingReply, NetworkPriority priority = NetworkPriority.Normal, CancellationToken cancellationToken = default)
    {
        var npdu = new Npdu
        {
            ExpectingReply = expectingReply,
            Priority = priority,
            Destination = destination.Remote,
            Payload = apdu.Encode(),
        };
        return Port.SendAsync(destination.Mac, npdu.Encode(), cancellationToken);
    }

    public ValueTask SendNetworkMessageAsync(BacnetAddress destination, NetworkMessageType type, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        var npdu = new Npdu
        {
            IsNetworkMessage = true,
            Destination = destination.Remote,
            MessageType = type,
            Payload = data,
        };
        return Port.SendAsync(destination.Mac, npdu.Encode(), cancellationToken);
    }

    private void OnFrame(DatalinkFrame frame)
    {
        var decoded = Npdu.Decode(frame.Npdu, frame.NpduOffset);
        if (!decoded.Success)
        {
            DecodeFailed?.Invoke(new FrameDecodeFailed(frame, decoded.Error!));
            return;
        }

        var npdu = decoded.Value!;

        // A message for a specific remote network is for routers, not for us.
        if (npdu.Destination is { IsGlobalBroadcast: false })
        {
            return;
        }

        var source = new BacnetAddress(frame.SourceMac, npdu.Source);
        if (npdu.IsNetworkMessage)
        {
            NetworkMessageReceived?.Invoke(source, npdu);
            return;
        }

        var apdu = Apdu.Decode(npdu.Payload, npdu.PayloadOffset);
        if (!apdu.Success)
        {
            DecodeFailed?.Invoke(new FrameDecodeFailed(frame, apdu.Error!));
            return;
        }

        ApduReceived?.Invoke(new ApduReceived(source, apdu.Value!, npdu, frame));
    }

    public ValueTask DisposeAsync()
    {
        Port.FrameReceived -= OnFrame;
        return Port.DisposeAsync();
    }
}
