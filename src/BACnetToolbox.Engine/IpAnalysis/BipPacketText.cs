using System.Globalization;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;

namespace BACnetToolbox.Engine.IpAnalysis;

/// <summary>Packet list text for a <see cref="BipPacket"/>: a one-line summary, the PDU kind and the invoke ID.</summary>
public static class BipPacketText
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>The invoke ID of a confirmed-service PDU, or "".</summary>
    public static string InvokeOf(Apdu a) => a switch
    {
        ConfirmedRequestPdu c => c.InvokeId.ToString(Inv),
        SimpleAckPdu s => s.InvokeId.ToString(Inv),
        ComplexAckPdu c => c.InvokeId.ToString(Inv),
        ErrorPdu e => e.InvokeId.ToString(Inv),
        RejectPdu r => r.InvokeId.ToString(Inv),
        AbortPdu ab => ab.InvokeId.ToString(Inv),
        SegmentAckPdu s => s.InvokeId.ToString(Inv),
        _ => "",
    };

    /// <summary>"network-message", the APDU type, or "".</summary>
    public static string Kind(BipPacket p) => p.Npdu is { IsNetworkMessage: true } ? "network-message" : p.Apdu?.Type.ToString() ?? "";

    /// <summary>The BVLC function's name, or "".</summary>
    public static string Bvlc(BipPacket p) => p.Bvlc is { } b ? BacnetNames.Of(b.Function) : "";

    /// <summary>One line: BVLC function, network message or APDU type and service.</summary>
    public static string Summary(BipPacket p)
    {
        if (p.Problem is { } problem)
        {
            return "MALFORMED " + problem;
        }

        var bvlc = p.Bvlc!;
        var head = bvlc.Function is BvlcFunction.OriginalUnicastNpdu or BvlcFunction.OriginalBroadcastNpdu ? "" : BacnetNames.Of(bvlc.Function) + (bvlc.Address is { } a ? $" ({a})" : "") + " ";
        if (p.Npdu is not { } npdu)
        {
            return head + bvlc.ToString();
        }

        var route = (npdu.Source is { } src ? $"from {src} " : "") + (npdu.Destination is { } dst ? $"to {dst} " : "");
        if (npdu.IsNetworkMessage)
        {
            return $"{head}{route}{BacnetNames.Of(npdu.MessageType ?? 0)}";
        }

        return head + route + p.Apdu switch
        {
            ConfirmedRequestPdu c => $"{BacnetNames.Of(c.Service)} request, invoke {c.InvokeId}" + (c.Segmented ? $", segment {c.SequenceNumber}" : ""),
            UnconfirmedRequestPdu u => BacnetNames.Of(u.Service),
            SimpleAckPdu s => $"SimpleACK {BacnetNames.Of(s.Service)}, invoke {s.InvokeId}",
            ComplexAckPdu c => $"ComplexACK {BacnetNames.Of(c.Service)}, invoke {c.InvokeId}" + (c.Segmented ? $", segment {c.SequenceNumber}" : ""),
            ErrorPdu e => $"Error {BacnetNames.Of(e.Service)}, invoke {e.InvokeId}",
            RejectPdu r => $"Reject {BacnetNames.Of(r.Reason)}, invoke {r.InvokeId}",
            AbortPdu ab => $"Abort {BacnetNames.Of(ab.Reason)}, invoke {ab.InvokeId}",
            SegmentAckPdu s => $"SegmentACK{(s.NegativeAck ? " (NAK)" : "")}, invoke {s.InvokeId}, segment {s.SequenceNumber}",
            _ => "?",
        };
    }
}
