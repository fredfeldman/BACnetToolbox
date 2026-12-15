using System.Net;

namespace BACnetToolbox.Api;

/// <summary>
/// Who opens and closes the session's connection for API clients. The window implements it so that a connection
/// made by a script shows in its fields and network map, on its UI thread; without one the server attaches the
/// session itself (bactb serve).
/// </summary>
public interface IConnectionHost
{
    /// <summary>Connect over B/IP; returns the link's name. Throws InvalidOperationException when already connected.</summary>
    Task<string> ConnectBipAsync(IPAddress local, int port, IPEndPoint? bbmd, string client, CancellationToken ct);

    /// <summary>Disconnect (cancelling COV subscriptions first). Does nothing when not connected.</summary>
    Task DisconnectAsync(string client);
}
