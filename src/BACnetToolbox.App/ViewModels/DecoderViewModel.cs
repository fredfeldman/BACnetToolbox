using System.Collections.ObjectModel;
using System.Globalization;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>Frame decoder (paste hex → layer tree) and a small request builder that can send what it built.</summary>
public sealed partial class DecoderViewModel(MainViewModel main) : ObservableObject
{
    public ObservableCollection<DecodeNode> Layers { get; } = [];

    public IReadOnlyList<string> Services { get; } = ["Who-Is", "Read-Property", "Write-Property"];

    [ObservableProperty]
    private string _hex = "81 0A 00 11 01 04 00 05 01 0C 0C 02 00 00 01 19 4D";

    [ObservableProperty]
    private string _result = "";

    [ObservableProperty]
    private string _service = "Read-Property";

    [ObservableProperty]
    private string _objectText = "device:1";

    [ObservableProperty]
    private string _propertyText = "object-name";

    [ObservableProperty]
    private string _valueText = "";

    [ObservableProperty]
    private string _priorityText = "";

    [ObservableProperty]
    private string _builtApdu = "";

    [RelayCommand]
    private void Decode()
    {
        Layers.Clear();
        try
        {
            var decode = FrameDecoder.Decode(FrameDecoder.ParseHex(Hex));
            foreach (var l in decode.Layers)
            {
                Layers.Add(l);
            }

            Result = decode.Complete ? "Decoded." : "Decoding stopped at the layer marked in red.";
        }
        catch (FormatException)
        {
            Result = "That is not valid hex.";
        }
    }

    /// <summary>Build the request as a B/IP frame (BVLC + NPDU + APDU) and decode it.</summary>
    [RelayCommand]
    private void Build()
    {
        try
        {
            var (apdu, broadcast) = BuildApdu(0);
            var npdu = new Npdu { ExpectingReply = apdu is ConfirmedRequestPdu, Payload = apdu.Encode() }.Encode();
            var frame = (broadcast ? BvlcMessage.Broadcast(npdu) : BvlcMessage.Unicast(npdu)).Encode();
            BuiltApdu = Convert.ToHexString(apdu.Encode());
            Hex = string.Join(" ", frame.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
            Decode();
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException)
        {
            // The previous build's APDU would read as the result of this one.
            BuiltApdu = "";
            Result = ex.Message;
        }
    }

    private (Apdu Apdu, bool Broadcast) BuildApdu(byte invokeId)
    {
        switch (Service)
        {
            case "Who-Is":
                var (low, high) = ParseRange(ObjectText);
                return (new UnconfirmedRequestPdu(UnconfirmedService.WhoIs) { ServiceData = ServiceCodec.Encode(new WhoIs(low, high)) }, true);
            case "Write-Property":
                var wobj = BacnetParse.ParseObject(ObjectText.Trim());
                var wprop = BacnetParse.ParseProperty(PropertyText.Trim());
                var value = BacnetParse.ParseValue(ValueText.Trim(), null, wobj, wprop);
                byte? priority = string.IsNullOrWhiteSpace(PriorityText) ? null
                    : byte.TryParse(PriorityText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var pr) && pr is >= 1 and <= 16 ? pr
                    : throw new FormatException($"Priority '{PriorityText.Trim()}' must be 1–16, or empty for none.");
                return (ConfirmedRequestPdu.Create(invokeId, ConfirmedService.WriteProperty, ServiceCodec.Encode(new WritePropertyRequest(wobj, wprop, null, [value], priority))), false);
            default:
                var obj = BacnetParse.ParseObject(ObjectText.Trim());
                var prop = BacnetParse.ParseProperty(PropertyText.Trim());
                return (ConfirmedRequestPdu.Create(invokeId, ConfirmedService.ReadProperty, ServiceCodec.Encode(new ReadPropertyRequest(obj, prop))), false);
        }
    }

    /// <summary>
    /// The Who-Is range: empty (or "all") asks every device; one instance (1234 or device:1234) asks that device;
    /// LOW-HIGH a range. Anything else is refused rather than quietly widened to every device on the site.
    /// </summary>
    private static (uint? Low, uint? High) ParseRange(string text)
    {
        const uint MaxInstance = 4_194_303;
        var t = text.Trim();
        if (t.Length == 0 || t.Equals("all", StringComparison.OrdinalIgnoreCase) || t == "*")
        {
            return (null, null);
        }

        if (t.StartsWith("device:", StringComparison.OrdinalIgnoreCase) || t.StartsWith("dev:", StringComparison.OrdinalIgnoreCase))
        {
            t = t[(t.IndexOf(':') + 1)..];
        }

        var parts = t.Split(['-', ' ', ','], StringSplitOptions.RemoveEmptyEntries);
        uint lo = 0, hi = 0;
        var ok = parts.Length switch
        {
            1 => uint.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out lo) && (hi = lo) == lo,
            2 => uint.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out lo) && uint.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out hi),
            _ => false,
        };
        return ok && lo <= hi && hi <= MaxInstance
            ? (lo, hi)
            : throw new FormatException($"Who-Is range '{text.Trim()}': give one instance (1234), a range (1000-1999), or leave it empty to ask every device. Instances go up to {MaxInstance}.");
    }

    /// <summary>Send the built request: Who-Is as a broadcast, the others to the device selected in the network map.</summary>
    [RelayCommand]
    private Task SendAsync() => main.RunAsync($"Send {Service}", async () =>
    {
        var client = main.Client ?? throw new InvalidOperationException("Connect first.");
        var (apdu, broadcast) = BuildApdu(0);
        if (broadcast)
        {
            await client.Network.SendApduAsync(BacnetAddress.GlobalBroadcast, apdu, false);
            Result = "Who-Is sent; answers appear in the network map.";
            return;
        }

        var device = main.SelectedNode switch
        {
            DeviceNode d => d,
            ObjectNode o => o.DeviceNode,
            _ => throw new InvalidOperationException("Select the target device in the network map first."),
        };
        var request = (ConfirmedRequestPdu)apdu;
        if (request.Service == ConfirmedService.WriteProperty && !main.ConfirmChange($"Send this Write-Property to device {device.Device.Instance}?"))
        {
            return;
        }

        var reply = await client.SendConfirmedAsync(device.Address, request.Service, request.ServiceData);
        Result = reply.ServiceData is null ? "SimpleACK"
            : ServiceCodec.Decode<ReadPropertyAck>(reply.ServiceData) is { Success: true, Value: { } ack }
                ? "ComplexACK: " + string.Join("; ", BacnetText.FormatProperty(ack.ObjectId, ack.Property, ack.ArrayIndex, ack.Value))
                : "ComplexACK " + Convert.ToHexString(reply.ServiceData);
        main.Write($"{Service} to device {device.Device.Instance}: {Result}");
    });
}
