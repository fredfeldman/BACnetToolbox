using System.Collections.ObjectModel;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;

namespace BACnetToolbox.App.ViewModels;

/// <summary>A node of the network map: network → device → object type → object.</summary>
public abstract partial class TreeNode : ObservableObject
{
    [ObservableProperty]
    private string _title = "";

    [ObservableProperty]
    private bool _isExpanded;

    [ObservableProperty]
    private string? _detail;

    public ObservableCollection<TreeNode> Children { get; } = [];

    /// <summary>Short glyph shown before the title.</summary>
    public abstract string Glyph { get; }

    /// <summary>What a screen reader or a copy of the item gives: the title, not the class name.</summary>
    public override string ToString() => Title;
}

/// <summary>The local network, or a remote network number reached through a router.</summary>
public sealed class NetworkNode : TreeNode
{
    public NetworkNode(ushort? network, string title)
    {
        Network = network;
        Title = title;
        IsExpanded = true;
    }

    /// <summary>Null for the directly connected network.</summary>
    public ushort? Network { get; }

    public override string Glyph => "🖧";
}

/// <summary>A router found by Who-Is-Router-To-Network.</summary>
public sealed class RouterNode : TreeNode
{
    public RouterNode(RouterInfo router)
    {
        Router = router;
        Title = $"Router {BacnetAddress.FormatMac(router.Mac)}";
        Detail = "to networks " + string.Join(", ", router.Networks);
    }

    public RouterInfo Router { get; }

    public override string Glyph => "⇄";
}

public sealed partial class DeviceNode : TreeNode
{
    public DeviceNode(DiscoveredDevice device)
    {
        Device = device;
        Update(device, null);
    }

    public DiscoveredDevice Device { get; private set; }

    public string? Name { get; private set; }

    public bool ObjectsLoaded { get; set; }

    public BacnetAddress Address => Device.Address;

    public ObjectIdentifier Id => Device.IAm.Device;

    public override string Glyph => "▣";

    public void Update(DiscoveredDevice device, string? name)
    {
        Device = device;
        Name = name ?? Name;
        Title = Name is null ? $"Device {device.Instance}" : $"{Name} ({device.Instance})";
        Detail = $"{device.Address} · vendor {device.IAm.VendorId} · max APDU {device.IAm.MaxApduLengthAccepted} · {BacnetNames.Of(device.IAm.Segmentation)}";
    }
}

/// <summary>Groups a device's objects by type ("analog-value (12)").</summary>
public sealed class ObjectTypeNode : TreeNode
{
    public ObjectTypeNode(ObjectType type, int count)
    {
        Type = type;
        Title = $"{BacnetNames.Of(type)} ({count})";
    }

    public ObjectType Type { get; }

    public override string Glyph => "▸";
}

public sealed class ObjectNode : TreeNode
{
    public ObjectNode(DeviceNode device, ObjectEntry entry)
    {
        DeviceNode = device;
        Id = entry.Id;
        Name = entry.Name;
        Title = entry.Name is null ? entry.Id.ToString() : $"{entry.Name}";
        Detail = $"{BacnetNames.Of(entry.Id.Type)}:{entry.Id.Instance}";
    }

    public DeviceNode DeviceNode { get; }

    public ObjectIdentifier Id { get; }

    public string? Name { get; }

    public override string Glyph => Id.Type switch
    {
        ObjectType.Schedule or ObjectType.Calendar => "🗓",
        ObjectType.TrendLog or ObjectType.TrendLogMultiple => "📈",
        ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => "◐",
        _ => "•",
    };
}
