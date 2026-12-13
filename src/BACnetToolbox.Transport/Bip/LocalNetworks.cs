using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace BACnetToolbox.Transport.Bip;

/// <summary>
/// This PC's IPv4 networks, for deciding where B/IP broadcasts go. With no interface chosen and several networks
/// (say office Wi-Fi and the controls LAN) there is no right guess, so callers ask instead of picking one.
/// </summary>
public static class LocalNetworks
{
    public sealed record Network(string Name, IPAddress Address, int PrefixLength, bool HasGateway)
    {
        public override string ToString() => $"{Address}/{PrefixLength}  {Name}{(HasGateway ? "  (has a gateway)" : "")}";
    }

    /// <summary>The IPv4 addresses of the interfaces that are up, loopback left out.</summary>
    public static IReadOnlyList<Network> List() =>
    [
        .. NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses
                .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
                .Select(a => new Network(n.Name, a.Address, a.PrefixLength, n.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork)))),
    ];

    /// <summary>
    /// The address to use when none was chosen: the only network, or loopback when there is none. With several
    /// it throws, naming them, because broadcasts would otherwise go to whichever has a gateway.
    /// </summary>
    /// <param name="howToChoose">How the user picks one, e.g. "with -i" or "under Interface".</param>
    public static IPAddress Default(string howToChoose)
    {
        var networks = List();
        return networks.Count switch
        {
            0 => IPAddress.Loopback,
            1 => networks[0].Address,
            _ => throw new InvalidOperationException(
                $"This PC is on {networks.Count} networks, so it cannot tell which one the controls are on. Choose it {howToChoose}:"
                + string.Concat(networks.Select(n => Environment.NewLine + "  " + n))),
        };
    }
}
