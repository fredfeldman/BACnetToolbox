using System.Collections.Concurrent;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>A client as the server has seen it: its name (X-Client-Name, self-declared) and address.</summary>
public sealed record ApiClientView(string Key, string Name, string Address, DateTime FirstSeenUtc, DateTime LastSeenUtc, long Requests, int OpenStreams);

/// <summary>
/// The clients that sent requests with the token, for the window's API panel. HTTP has no sessions, so a "client" is a
/// name and address; disconnecting one ends its open event streams. Locking everyone out means stopping the server
/// or starting it with a new token.
/// </summary>
public sealed class ApiClients
{
    private readonly ConcurrentDictionary<string, Entry> _clients = new();

    public IReadOnlyList<ApiClientView> List() => [.. _clients.Values.Select(e => e.View()).OrderByDescending(c => c.LastSeenUtc)];

    internal Entry Seen(HttpContext ctx)
    {
        var name = ApiServer.ClientName(ctx);
        var address = ApiServer.ClientAddress(ctx);
        var entry = _clients.GetOrAdd($"{name}|{address}", key => new Entry(key, name, address));
        entry.Touch();
        return entry;
    }

    /// <summary>End the client's open event streams. False when there is no such client.</summary>
    public bool Disconnect(string key)
    {
        if (!_clients.TryGetValue(key, out var entry))
        {
            return false;
        }

        entry.AbortStreams();
        return true;
    }

    internal sealed class Entry(string key, string name, string address)
    {
        private readonly Lock _lock = new();
        private readonly List<HttpContext> _streams = [];
        private readonly DateTime _first = DateTime.UtcNow;
        private DateTime _last = DateTime.UtcNow;
        private long _requests;

        public void Touch()
        {
            lock (_lock)
            {
                _last = DateTime.UtcNow;
                _requests++;
            }
        }

        public IDisposable OpenStream(HttpContext ctx)
        {
            lock (_lock)
            {
                _streams.Add(ctx);
            }

            return new Closer(() =>
            {
                lock (_lock)
                {
                    _streams.Remove(ctx);
                }
            });
        }

        public void AbortStreams()
        {
            List<HttpContext> open;
            lock (_lock)
            {
                open = [.. _streams];
            }

            foreach (var c in open)
            {
                c.Abort();
            }
        }

        public ApiClientView View()
        {
            lock (_lock)
            {
                return new ApiClientView(key, name, address, _first, _last, _requests, _streams.Count);
            }
        }
    }

    private sealed class Closer(Action close) : IDisposable
    {
        public void Dispose() => close();
    }
}
