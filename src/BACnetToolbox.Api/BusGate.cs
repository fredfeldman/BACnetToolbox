using System.Collections.Concurrent;

namespace BACnetToolbox.Api;

/// <summary>
/// Keeps API clients from flooding the bus: one request at a time per device, and a limit on requests in flight
/// overall, lower on MS/TP (a 38.4k trunk carries a few frames per token pass).
/// </summary>
#pragma warning disable CA1001 // lives as long as the server; semaphores without wait handles hold nothing to free
public sealed class BusGate(int ipLimit = 8, int mstpLimit = 1)
#pragma warning restore CA1001
{
    private readonly ConcurrentDictionary<uint, SemaphoreSlim> _devices = new();
    private readonly SemaphoreSlim _ip = new(ipLimit, ipLimit);
    private readonly SemaphoreSlim _mstp = new(mstpLimit, mstpLimit);

    public async Task<T> RunAsync<T>(uint device, bool slowLink, Func<Task<T>> body, CancellationToken ct)
    {
        var one = _devices.GetOrAdd(device, _ => new SemaphoreSlim(1, 1));
        await one.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var all = slowLink ? _mstp : _ip;
            await all.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                return await body().ConfigureAwait(false);
            }
            finally
            {
                all.Release();
            }
        }
        finally
        {
            one.Release();
        }
    }
}
