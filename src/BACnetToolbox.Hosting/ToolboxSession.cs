using System.Collections.Concurrent;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Transport.Sc;

namespace BACnetToolbox.Hosting;

/// <summary>Who-Is and router discovery together.</summary>
public sealed record DiscoveryResult(IReadOnlyList<DiscoveredDevice> Devices, IReadOnlyList<RouterInfo> Routers);

/// <summary>
/// One connection to a BACnet network and what hangs off it: the client, the explorer, COV subscriptions,
/// schedules and trends, and the devices heard since connecting. The window holds one, and so will the
/// integration API, so that both see and act on the same connection.
/// </summary>
/// <remarks>
/// Opening the datalink (and asking the user first) is the front end's job, through <see cref="DatalinkFactory"/>;
/// the session takes the open port in <see cref="Attach"/>. Events come on whatever thread raised them.
/// </remarks>
public sealed class ToolboxSession : IAsyncDisposable
{
    private readonly ConcurrentDictionary<uint, DiscoveredDevice> _devices = new();
    private readonly Lock _lock = new();
    private bool _vmacsSet;
    private bool _closing;
    private EventListener? _events;
    private readonly List<Enrolment> _enrolments = [];

    /// <summary>The message for an action that needs a connection.</summary>
    public const string NotConnectedMessage = "Not connected: connect first.";

    public BacnetClient? Client { get; private set; }

    public DeviceExplorer? Explorer { get; private set; }

    public CovMonitor? Monitor { get; private set; }

    public SchedulesAndTrends? Schedules { get; private set; }

    /// <summary>The agent under the connection, when it is an MS/TP agent.</summary>
    public AgentConnection? Agent { get; private set; }

    /// <summary>The datalink in use.</summary>
    public IDatalinkPort? Port => Client?.Network.Port;

    public bool IsConnected => Client is not null;

    /// <summary>When the current connection was made.</summary>
    public DateTime? ConnectedUtc { get; private set; }

    /// <summary>Devices heard (I-Am) since connecting, by instance.</summary>
    public IReadOnlyList<DiscoveredDevice> Devices => [.. _devices.Values.OrderBy(d => d.Instance)];

    /// <summary>
    /// Recipient_List entries for this PC that a front end added and that should not outlive the connection: they are
    /// removed (best effort) before disconnecting, like COV subscriptions.
    /// </summary>
    public IReadOnlyList<Enrolment> Enrolments
    {
        get
        {
            lock (_lock)
            {
                return [.. _enrolments];
            }
        }
    }

    /// <summary>Remember an entry to remove on disconnect (replacing one for the same class, recipient and process).</summary>
    public void Remember(Enrolment enrolment)
    {
        lock (_lock)
        {
            _enrolments.RemoveAll(e => e.Same(enrolment));
            _enrolments.Add(enrolment);
        }
    }

    /// <summary>Forget the entries matching <paramref name="match"/> (they were removed some other way).</summary>
    public void Forget(Func<Enrolment, bool> match)
    {
        lock (_lock)
        {
            _enrolments.RemoveAll(e => match(e));
        }
    }

    /// <summary>
    /// Remove the remembered entries (all, or one owner's) from their Recipient_Lists. Failures are logged and the
    /// entries forgotten: the device keeps them until someone removes them by hand.
    /// </summary>
    public async Task UnenrolAsync(string? owner, CancellationToken cancellationToken)
    {
        var client = Client;
        List<Enrolment> mine;
        lock (_lock)
        {
            mine = [.. _enrolments.Where(e => owner is null || e.Owner == owner)];
            _enrolments.RemoveAll(e => owner is null || e.Owner == owner);
        }

        if (client is null)
        {
            return;
        }

        foreach (var e in mine)
        {
            try
            {
                var removed = await new DeviceAlarms(client).UnenrolAsync(e.Device, e.NotificationClass, e.Entry, cancellationToken).ConfigureAwait(false);
                Log?.Invoke($"Removed this PC (process {e.Entry.ProcessId}) from {e.NotificationClass}'s Recipient_List on device {e.Instance}{(removed == 0 ? " (it was already gone)" : "")}.");
            }
            catch (Exception ex) when (ex is BacnetServiceException or TimeoutException or OperationCanceledException or InvalidDataException)
            {
                Log?.Invoke($"Could not remove this PC (process {e.Entry.ProcessId}) from {e.NotificationClass}'s Recipient_List on device {e.Instance}: {ex.Message}. Remove it by hand.");
            }
        }
    }

    /// <summary>The client, or a clear "connect first" error.</summary>
    public BacnetClient ConnectedClient => Client ?? throw new InvalidOperationException(NotConnectedMessage);

    /// <summary>Something worth telling the user.</summary>
    public event Action<string>? Log;

    /// <summary>A device answered (I-Am), new or again.</summary>
    public event Action<DiscoveredDevice>? DeviceHeard;

    /// <summary>A router answered Who-Is-Router-To-Network during <see cref="DiscoverAsync"/>.</summary>
    public event Action<RouterInfo>? RouterHeard;

    /// <summary>A COV notification for a subscription of <see cref="Monitor"/>.</summary>
    public event Action<CovUpdate>? CovUpdated;

    /// <summary>
    /// An event notification sent to this PC or broadcast, heard by the session's one listener while connected
    /// (confirmed ones are acknowledged once, however many front ends follow them).
    /// </summary>
    public event Action<EventReceived>? EventHeard;

    /// <summary>
    /// The line under the current connection died (adapter unplugged, agent gone). The session stays attached:
    /// the front end decides when to call <see cref="DisconnectAsync"/>, and should check the port is still
    /// <see cref="Port"/> by then.
    /// </summary>
    public event Action<IDatalinkPort, string>? ConnectionLost;

    /// <summary>Connected (true) or disconnected (false).</summary>
    public event Action<bool>? ConnectionChanged;

    /// <summary>
    /// Start using an open datalink. The session owns it from here, and closes it on disconnect.
    /// </summary>
    /// <param name="agent">The agent the port belongs to, so its loss is reported.</param>
    public void Attach(IDatalinkPort port, ClientOptions options, AgentConnection? agent = null)
    {
        lock (_lock)
        {
            if (Client is not null || _closing)
            {
                throw new InvalidOperationException("Already connected: disconnect first.");
            }

            // Six-octet MACs are SC VMACs on BACnet/SC and B/IP addresses everywhere else.
            if (port is ScPort)
            {
                BacnetAddress.SixOctetMacsAreVmacs = true;
                _vmacsSet = true;
            }
            else if (_vmacsSet)
            {
                BacnetAddress.SixOctetMacsAreVmacs = false;
                _vmacsSet = false;
            }

            var client = new BacnetClient(new NetworkLayer(port), options);
            client.IAmReceived += OnIAm;
            var monitor = new CovMonitor(client);
            monitor.Updated += u => CovUpdated?.Invoke(u);
            monitor.RenewalFailed += w => Log?.Invoke($"COV renewal for {w.Object} failed: {w.Error}");
            var events = new EventListener(client);
            events.Received += e => EventHeard?.Invoke(e);
            if (port is MstpPort mstp)
            {
                mstp.LineClosed += why => Lost(port, why);
            }

            if (agent is not null)
            {
                agent.Closed += e => Lost(port, e is null ? $"the agent at {agent.Endpoint} closed the connection" : $"the agent at {agent.Endpoint}: {e.Message}");
            }

            _devices.Clear();
            Client = client;
            Explorer = new DeviceExplorer(client);
            Monitor = monitor;
            _events = events;
            Schedules = new SchedulesAndTrends(client);
            Agent = agent;
            ConnectedUtc = DateTime.UtcNow;
        }

        ConnectionChanged?.Invoke(true);
    }

    /// <summary>
    /// Who-Is (all devices, or an instance range) and Who-Is-Router-To-Network together, listening for
    /// <paramref name="listen"/>. Each answer is also raised as <see cref="DeviceHeard"/> or <see cref="RouterHeard"/>.
    /// </summary>
    public async Task<DiscoveryResult> DiscoverAsync(uint? low, uint? high, TimeSpan listen, BacnetAddress? destination = null, CancellationToken ct = default)
    {
        if (low is null != high is null)
        {
            throw new ArgumentException("Give both ends of the instance range, or neither.");
        }

        var client = ConnectedClient;
        var routers = NetworkDiscovery.FindRoutersAsync(client.Network, listen, ct);
        var devices = await client.WhoIsAsync(low, high, listen, destination, ct).ConfigureAwait(false);
        var found = new DiscoveryResult(devices, await routers.ConfigureAwait(false));
        foreach (var r in found.Routers)
        {
            RouterHeard?.Invoke(r);
        }

        return found;
    }

    /// <summary>Forget the devices heard so far (e.g. when the window clears its map).</summary>
    public void ClearDevices() => _devices.Clear();

    /// <summary>
    /// Cancel the COV subscriptions (rather than leave devices sending to us until their lifetimes run out),
    /// then close the client and its datalink. Does nothing when not connected.
    /// </summary>
    /// <param name="beforeClose">
    /// Runs on the caller's context while the client is still open, after COV: e.g. leaving a Recipient_List.
    /// The connection is closed even if it throws.
    /// </param>
    public async Task DisconnectAsync(Func<Task>? beforeClose = null)
    {
        BacnetClient client;
        CovMonitor monitor;
        lock (_lock)
        {
            if (Client is null || _closing)
            {
                return;
            }

            _closing = true;
            client = Client;
            monitor = Monitor!;
        }

        // No ConfigureAwait(false) up to the hook: it runs on the caller's context (the window's UI thread).
        try
        {
            if (monitor.Watches.Count > 0)
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                var (cancelled, failed) = await monitor.UnsubscribeAllAsync(limit.Token);
                Log?.Invoke($"COV subscriptions cancelled: {cancelled}{(failed > 0 ? $", {failed} not answered (they end with their lifetime)" : "")}.");
            }

            if (Enrolments.Count > 0)
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await UnenrolAsync(null, limit.Token);
            }

            await monitor.DisposeAsync();
            if (beforeClose is not null)
            {
                await beforeClose();
            }
        }
        finally
        {
            client.IAmReceived -= OnIAm;
            _events?.Dispose();
            lock (_lock)
            {
                Client = null;
                Explorer = null;
                Monitor = null;
                _events = null;
                Schedules = null;
                Agent = null;
                ConnectedUtc = null;
            }

            try
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            finally
            {
                lock (_lock)
                {
                    _closing = false;
                }

                ConnectionChanged?.Invoke(false);
            }
        }
    }

    public ValueTask DisposeAsync() => new(DisconnectAsync());

    private void OnIAm(DiscoveredDevice device)
    {
        _devices[device.Instance] = device;
        DeviceHeard?.Invoke(device);
    }

    private void Lost(IDatalinkPort port, string why)
    {
        if (ReferenceEquals(Port, port) && !_closing)
        {
            ConnectionLost?.Invoke(port, why);
        }
    }
}

/// <summary>A Recipient_List entry for this PC, added by <paramref name="Owner"/> ("API", …), to remove on disconnect.</summary>
public sealed record Enrolment(BacnetAddress Device, uint Instance, ObjectIdentifier NotificationClass, Destination Entry, string Owner)
{
    public bool Same(Enrolment other) =>
        Device == other.Device && NotificationClass == other.NotificationClass && Entry.ProcessId == other.Entry.ProcessId
        && (Entry.Recipient.Mac ?? []).AsSpan().SequenceEqual(other.Entry.Recipient.Mac ?? []);
}
