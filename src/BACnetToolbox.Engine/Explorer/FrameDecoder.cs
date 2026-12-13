using System.Globalization;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>One line of a decoded frame: a layer (MS/TP, BVLC, NPDU, APDU) or a detail under it.</summary>
public sealed record DecodeNode(string Layer, string Text, bool IsError = false)
{
    public List<DecodeNode> Children { get; } = [];

    public DecodeNode Add(string text, bool isError = false)
    {
        var child = new DecodeNode("", text, isError);
        Children.Add(child);
        return child;
    }
}

/// <summary>A frame decoded layer by layer. <see cref="Complete"/> is false if a layer did not decode.</summary>
public sealed record FrameDecode(IReadOnlyList<DecodeNode> Layers, bool Complete)
{
    /// <summary>The decode as indented text: "LAYER text" with details indented under each layer.</summary>
    public string ToText()
    {
        var sb = new System.Text.StringBuilder();
        foreach (var layer in Layers)
        {
            sb.Append(CultureInfo.InvariantCulture, $"{layer.Layer,-5} {layer.Text}").Append('\n');
            Write(sb, layer.Children, "      ");
        }

        return sb.ToString();

        static void Write(System.Text.StringBuilder sb, IEnumerable<DecodeNode> nodes, string indent)
        {
            foreach (var n in nodes)
            {
                sb.Append(indent).Append(n.Text).Append('\n');
                Write(sb, n.Children, indent + "  ");
            }
        }
    }
}

/// <summary>
/// Decodes captured octets (an MS/TP frame 55 FF …, a BVLC packet 81 …, an NPDU 01 … or a bare APDU) down
/// to the service, layer by layer, stopping with an error at the first layer that does not decode.
/// </summary>
public static class FrameDecoder
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    /// <summary>Hex text to octets: spaces, dashes, colons, newlines and a 0x prefix are allowed.</summary>
    public static byte[] ParseHex(string text)
    {
        var clean = new System.Text.StringBuilder(text.Length);
        foreach (var token in text.Split([' ', '\t', '\r', '\n', '-', ':', ','], StringSplitOptions.RemoveEmptyEntries))
        {
            clean.Append(token.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? token[2..] : token);
        }

        return Convert.FromHexString(clean.ToString());
    }

    public static FrameDecode Decode(byte[] data)
    {
        var layers = new List<DecodeNode>();
        var complete = DecodeInto(data, layers);
        return new FrameDecode(layers, complete);
    }

    private static bool DecodeInto(byte[] data, List<DecodeNode> layers)
    {
        ReadOnlyMemory<byte> npduBytes = data;
        var offset = 0;
        if (data.Length >= 2 && data[0] == MstpFrame.Preamble1 && data[1] == MstpFrame.Preamble2)
        {
            if (DecodeMstp(data, layers) is not { } mstpData)
            {
                return false;
            }

            if (mstpData.IsEmpty)
            {
                return true;
            }

            npduBytes = mstpData;
            offset = MstpFrame.HeaderLength;
        }
        else if (data.Length > 0 && data[0] == BvlcMessage.TypeIPv4)
        {
            var bvlc = BvlcMessage.Decode(data);
            if (!bvlc.Success)
            {
                layers.Add(new DecodeNode("BVLC", $"error {bvlc.Error}", true));
                return false;
            }

            layers.Add(new DecodeNode("BVLC", bvlc.Value!.ToString()));
            if (!bvlc.Value.CarriesNpdu)
            {
                return true;
            }

            npduBytes = bvlc.Value.Npdu;
            offset = bvlc.Value.NpduOffset;
        }

        ReadOnlyMemory<byte> apduBytes = npduBytes;
        var apduOffset = offset;
        if (npduBytes.Length > 0 && npduBytes.Span[0] == Npdu.ProtocolVersion)
        {
            var npdu = Npdu.Decode(npduBytes, offset);
            if (!npdu.Success)
            {
                layers.Add(new DecodeNode("NPDU", $"error {npdu.Error}", true));
                return false;
            }

            var n = npdu.Value!;
            var parts = new List<string> { $"priority {BacnetNames.Of(n.Priority)}" };
            if (n.ExpectingReply)
            {
                parts.Add("expecting reply");
            }

            if (n.Destination is { } dst)
            {
                parts.Add($"DNET/DADR {dst} hop {n.HopCount}");
            }

            if (n.Source is { } src)
            {
                parts.Add($"SNET/SADR {src}");
            }

            var npduNode = new DecodeNode("NPDU", string.Join(", ", parts));
            layers.Add(npduNode);
            foreach (var w in n.Warnings)
            {
                npduNode.Add($"warning {w}", true);
            }

            if (n.IsNetworkMessage)
            {
                layers.Add(new DecodeNode("NSDU", $"{BacnetNames.Of(n.MessageType!.Value)} {Convert.ToHexString(n.Payload.Span)}"));
                return true;
            }

            apduBytes = n.Payload;
            apduOffset = n.PayloadOffset;
        }

        var apdu = Apdu.Decode(apduBytes, apduOffset);
        if (!apdu.Success)
        {
            layers.Add(new DecodeNode("APDU", $"error {apdu.Error}", true));
            return false;
        }

        var a = apdu.Value!;
        var apduNode = new DecodeNode("APDU", $"{ServiceRegistry.Describe(a)} {Header(a)}");
        layers.Add(apduNode);
        foreach (var w in a.Warnings)
        {
            apduNode.Add($"warning {w}", true);
        }

        if (a.ServiceData.IsEmpty)
        {
            return true;
        }

        var service = ServiceRegistry.Decode(a);
        if (service.Success)
        {
            apduNode.Add(service.Value?.ToString() ?? "");
            return true;
        }

        apduNode.Add(service.Error!.ToString(), true);
        AddTags(apduNode, TagTree.Decode(a.ServiceData, a.ServiceDataOffset).Nodes);
        return false;
    }

    private static void AddTags(DecodeNode parent, IEnumerable<TagNode> nodes)
    {
        foreach (var t in nodes)
        {
            AddTags(parent.Add(t.ToString()), t.Children);
        }
    }

    /// <summary>The MS/TP layer: adds its node and returns the frame's NPDU (empty if it carries none), or null if it does not decode.</summary>
    private static ReadOnlyMemory<byte>? DecodeMstp(byte[] data, List<DecodeNode> layers)
    {
        var receiver = new MstpReceiver(new MstpReceiverOptions { MaxDataLength = ushort.MaxValue });
        var frames = new List<MstpCapturedFrame>();
        receiver.FrameReceived += frames.Add;
        receiver.Feed(data, 0);
        receiver.Flush();
        if (frames.Count == 0)
        {
            layers.Add(new DecodeNode("MS/TP", "no frame found", true));
            return null;
        }

        var f = frames[0];
        var header = data.Length >= MstpFrame.HeaderLength
            ? $"type {data[2]}, dest {data[3]}, src {data[4]}, length {(data[5] << 8) | data[6]}, header CRC {data[7]:X2}"
            : "";
        if (!f.IsValid)
        {
            var bad = new DecodeNode("MS/TP", $"{f.Status}: {header}" + (f.Error is null ? "" : $" — {f.Error}"), true);
            layers.Add(bad);
            if (f.Status == MstpFrameStatus.BadHeaderCrc && data.Length >= MstpFrame.HeaderLength)
            {
                bad.Add($"expected header CRC {MstpCrc.Header(data.AsSpan(2, 5)):X2}", true);
            }

            return null;
        }

        var node = new DecodeNode("MS/TP", $"{f.Frame} — {header}, CRCs OK" + (MstpFrame.IsCobsType(f.Frame!.FrameType) ? " (COBS, CRC-32K)" : ""));
        layers.Add(node);
        if (f.Raw.Length < data.Length)
        {
            node.Add($"{data.Length - f.Raw.Length} octets after the frame ignored");
        }

        return MstpFrame.CarriesNpdu(f.Frame.FrameType) ? f.Frame.Data : ReadOnlyMemory<byte>.Empty;
    }

    private static string Header(Apdu a) => a switch
    {
        ConfirmedRequestPdu c => $"invoke {c.InvokeId}, max APDU {c.MaxApduAccepted}, max segments {c.MaxSegmentsAccepted?.ToString(Inv) ?? "unspecified"}"
            + (c.Segmented ? $", segment {c.SequenceNumber} window {c.ProposedWindowSize}{(c.MoreFollows ? ", more follows" : "")}" : ""),
        ComplexAckPdu c => $"invoke {c.InvokeId}" + (c.Segmented ? $", segment {c.SequenceNumber} window {c.ProposedWindowSize}{(c.MoreFollows ? ", more follows" : "")}" : ""),
        SimpleAckPdu s => $"invoke {s.InvokeId}",
        ErrorPdu e => $"invoke {e.InvokeId}",
        RejectPdu r => $"invoke {r.InvokeId}",
        AbortPdu ab => $"invoke {ab.InvokeId} from {(ab.FromServer ? "server" : "client")}",
        SegmentAckPdu s => $"invoke {s.InvokeId}, sequence {s.SequenceNumber}, window {s.ActualWindowSize}, from {(s.FromServer ? "server" : "client")}",
        _ => "",
    };
}
