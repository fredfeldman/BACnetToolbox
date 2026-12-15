using System.Globalization;
using System.Net;
using System.Net.Sockets;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Datalink.Bip6;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip6;
using BACnetToolbox.Transport.Sc;

namespace BACnetToolbox.Hosting;

/// <summary>Device addresses as people type them, read for the datalink in use.</summary>
public static class LinkAddress
{
    /// <summary>
    /// A MAC on <paramref name="port"/>: the MS/TP address (0–254), an SC VMAC (12 hex digits), an IPv6 VMAC
    /// (6 hex digits) or [ipv6]:port (resolved with Virtual-Address-Resolution), or ip[:port] on B/IP.
    /// </summary>
    public static async Task<byte[]> ParseAsync(IDatalinkPort port, string text, CancellationToken ct = default)
    {
        switch (port)
        {
            case { LocalMac.Length: 1 }:
                return [byte.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture)];
            case ScPort:
                return Datalink.Sc.Vmac.Parse(text).ToMac();
            case Bip6Port v6:
                if (text.Length is 6 or 8 && !text.Contains("::", StringComparison.Ordinal) && text.Replace(":", "", StringComparison.Ordinal).All(Uri.IsHexDigit))
                {
                    return Vmac6.Parse(text).ToMac();
                }

                var ep = IPEndPoint.Parse(text);
                if (ep.Port == 0)
                {
                    ep.Port = 47808;
                }

                var vmac = await v6.ResolveVmacAsync(ep, ct).ConfigureAwait(false)
                    ?? throw new TimeoutException($"{ep} did not answer Virtual-Address-Resolution: no BACnet/IPv6 node there.");
                return vmac.ToMac();
            default:
                return BipAddress.Parse(text).ToMac();
        }
    }

    /// <summary>A MAC on a remote network: decimal for MS/TP (e.g. 12), else hex (colons allowed).</summary>
    public static byte[] ParseMac(string text) =>
        byte.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var b) ? [b] : Convert.FromHexString(text.Replace(":", "", StringComparison.Ordinal));

    /// <summary>[ipv6]:port or a bare IPv6 address (port 47808).</summary>
    /// <param name="what">The option or field, for the error.</param>
    public static IPEndPoint ParseIpv6EndPoint(string text, string what)
    {
        if (IPAddress.TryParse(text.Trim('[', ']'), out var bare) && bare.AddressFamily == AddressFamily.InterNetworkV6)
        {
            return new IPEndPoint(bare, 47808);
        }

        return IPEndPoint.TryParse(text, out var ep) && ep.AddressFamily == AddressFamily.InterNetworkV6
            ? ep.Port == 0 ? new IPEndPoint(ep.Address, 47808) : ep
            : throw new ArgumentException($"{what} {text}: give an IPv6 address or [ipv6]:port, e.g. [2001:db8::10]:47808.");
    }
}
