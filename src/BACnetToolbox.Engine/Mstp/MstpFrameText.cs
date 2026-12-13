using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Mstp;

/// <summary>Frame list text for MS/TP: the NPDU a data frame carries, in one line.</summary>
public static class MstpFrameText
{
    /// <summary>One line for an NPDU: routing, then the service and its decoded arguments.</summary>
    public static string NpduSummary(ReadOnlyMemory<byte> data)
    {
        var n = Npdu.Decode(data);
        if (!n.Success)
        {
            return $"NPDU error {n.Error}";
        }

        var npdu = n.Value!;
        var route = (npdu.Source is { } s ? $"from {s} " : "") + (npdu.Destination is { } d ? $"to {d} " : "");
        if (npdu.IsNetworkMessage)
        {
            return route + (npdu.MessageType is { } t ? Protocol.BacnetNames.Of(t) : "network message");
        }

        var a = Apdu.Decode(npdu.Payload, npdu.PayloadOffset);
        if (!a.Success)
        {
            return route + $"APDU error {a.Error}";
        }

        var apdu = a.Value!;
        var text = route + ServiceRegistry.Describe(apdu);
        var invoke = apdu switch
        {
            ConfirmedRequestPdu c => c.InvokeId,
            ComplexAckPdu c => c.InvokeId,
            SimpleAckPdu c => c.InvokeId,
            ErrorPdu e => e.InvokeId,
            _ => (byte?)null,
        };
        if (invoke is { } id)
        {
            text += $" #{id}";
        }

        if (!apdu.ServiceData.IsEmpty)
        {
            var service = ServiceRegistry.Decode(apdu);
            var detail = service.Success ? service.Value!.ToString() ?? "" : $"(service data error {service.Error})";
            text += " " + (detail.Length > 100 ? detail[..100] + "…" : detail);
        }

        return text;
    }
}
