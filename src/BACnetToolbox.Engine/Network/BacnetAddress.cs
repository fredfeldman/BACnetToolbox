using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Protocol.Network;

namespace BACnetToolbox.Engine.Network;

/// <summary>
/// Where a BACnet message goes or came from. <see cref="Mac"/> is the datalink address on our own
/// network: the device itself, or the router towards it (null = local broadcast).
/// <see cref="Remote"/> is DNET/DADR (or SNET/SADR) when the device is on another network.
/// </summary>
public sealed record BacnetAddress(byte[]? Mac, NetworkAddress? Remote = null)
{
    public static BacnetAddress LocalBroadcast { get; } = new((byte[]?)null);

    public static BacnetAddress GlobalBroadcast { get; } = new(null, new NetworkAddress(NetworkAddress.GlobalBroadcastNetwork, []));

    public static BacnetAddress RemoteBroadcast(ushort network, byte[]? routerMac = null) => new(routerMac, new NetworkAddress(network, []));

    public static BacnetAddress Ip(BipAddress address) => new(address.ToMac());

    public bool IsBroadcast => Mac is null || Remote is { IsBroadcast: true };

    public bool Equals(BacnetAddress? other) =>
        other is not null && Remote == other.Remote
        && (Mac is null ? other.Mac is null : other.Mac is not null && Mac.AsSpan().SequenceEqual(other.Mac));

    public override int GetHashCode() => HashCode.Combine(Mac?.Length ?? -1, Mac is { Length: > 0 } m ? m[^1] : 0, Remote);

    /// <summary>
    /// Six-octet MACs are B/IP addresses unless the program runs on BACnet/SC, where they are VMACs. Set once at
    /// start-up by whoever opens an SC port (formatting only).
    /// </summary>
    public static bool SixOctetMacsAreVmacs { get; set; }

    public static string FormatMac(byte[] mac) => mac.Length switch
    {
        6 when SixOctetMacsAreVmacs => string.Join(':', mac.Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture))),
        6 => BipAddress.FromMac(mac).ToString(),
        3 => "vmac " + Convert.ToHexString(mac),
        1 => mac[0].ToString(System.Globalization.CultureInfo.InvariantCulture),
        0 => "*",
        _ => Convert.ToHexString(mac),
    };

    public override string ToString()
    {
        if (Remote is { } r)
        {
            var target = r.IsGlobalBroadcast ? "global broadcast" : r.IsBroadcast ? $"net {r.Network} broadcast" : $"net {r.Network} mac {FormatMac(r.Mac)}";
            return Mac is null ? target : $"{target} via {FormatMac(Mac)}";
        }

        return Mac is null ? "local broadcast" : FormatMac(Mac);
    }
}
