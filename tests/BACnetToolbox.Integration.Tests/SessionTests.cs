using System.Net;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The shared session core (M10a) that the window, the CLI and the integration API use: one way to open a
/// datalink, and one connection with its client, COV and the devices heard. Loopback and a virtual bus only.
/// </summary>
public sealed class SessionTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);
    private static readonly ClientOptions Fast = new() { ApduTimeout = TimeSpan.FromSeconds(2), Retries = 1 };

    private static async Task<(LoopbackDevice Device, BipPort Port)> DeviceAndClientPortAsync(List<string> log)
    {
        var deviceUdp = LoopbackDevice.FreePort();
        var clientUdp = LoopbackDevice.FreePort();
        var device = await LoopbackDevice.StartAsync(deviceUdp, new IPEndPoint(IPAddress.Loopback, clientUdp), objectCount: 5);
        var port = await DatalinkFactory.OpenBipAsync(new BipPortOptions
        {
            LocalAddress = IPAddress.Loopback,
            Port = clientUdp,
            ReuseAddress = false,
            BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, deviceUdp),
        }, log.Add);
        return (device, port);
    }

    [Fact]
    public async Task A_session_discovers_reads_and_cancels_its_cov_subscriptions_on_disconnect()
    {
        var log = new List<string>();
        var (device, port) = await DeviceAndClientPortAsync(log);
        await using var _ = device;
        await using var session = new ToolboxSession();
        var heard = new List<uint>();
        var changes = new List<bool>();
        session.DeviceHeard += d => { lock (heard) { heard.Add(d.Instance); } };
        session.ConnectionChanged += changes.Add;
        session.Log += m => { lock (log) { log.Add(m); } };

        Assert.Contains(log, m => m.StartsWith("Using ", StringComparison.Ordinal));
        session.Attach(port, Fast);
        Assert.True(session.IsConnected);
        Assert.Same(port, session.Port);

        var found = await session.DiscoverAsync(null, null, TimeSpan.FromMilliseconds(500));
        var d = Assert.Single(found.Devices);
        Assert.Equal(1001u, d.Instance);
        Assert.Equal(1001u, Assert.Single(session.Devices).Instance);
        lock (heard)
        {
            Assert.Contains(1001u, heard);
        }

        var value = await session.Explorer!.ReadOneAsync(d.Address, Av1, PropertyIdentifier.PresentValue);
        Assert.Equal([BacnetValue.Real(1)], value.Value);

        await session.Monitor!.SubscribeAsync(d.Address, d.IAm.Device, Av1);
        Assert.Equal(1, device.CovSubscriberCount);

        await session.DisconnectAsync();
        Assert.False(session.IsConnected);
        Assert.Null(session.Explorer);
        Assert.Equal(0, device.CovSubscriberCount);
        Assert.Contains(log, m => m.StartsWith("COV subscriptions cancelled: 1", StringComparison.Ordinal));
        Assert.Equal([true, false], changes);

        // Disconnecting again does nothing; acting without a connection says to connect first.
        await session.DisconnectAsync();
        Assert.Equal([true, false], changes);
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => session.DiscoverAsync(null, null, TimeSpan.FromMilliseconds(10)));
        Assert.Equal(ToolboxSession.NotConnectedMessage, ex.Message);
    }

    [Fact]
    public async Task A_second_attach_is_refused_and_the_hook_runs_on_the_callers_thread_while_the_client_is_open()
    {
        var log = new List<string>();
        var (device, port) = await DeviceAndClientPortAsync(log);
        await using var _ = device;
        await using var session = new ToolboxSession();
        session.Attach(port, Fast);
        await using var other = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = 0, ReuseAddress = false });
        Assert.Throws<InvalidOperationException>(() => session.Attach(other, Fast));
        Assert.Same(port, session.Port);

        // With a COV subscription to cancel first, so the hook comes after real network awaits.
        var d = Assert.Single((await session.DiscoverAsync(null, null, TimeSpan.FromMilliseconds(300))).Devices);
        await session.Monitor!.SubscribeAsync(d.Address, d.IAm.Device, Av1);
        // The window calls from its UI thread; a context of our own stands in for the dispatcher.
        var context = new MarkedContext();
        var clientDuringHook = false;
        SynchronizationContext? hookContext = null;
        var previous = SynchronizationContext.Current;
        SynchronizationContext.SetSynchronizationContext(context);
        Task disconnect;
        try
        {
            disconnect = session.DisconnectAsync(() =>
            {
                clientDuringHook = session.Client is not null;
                hookContext = SynchronizationContext.Current;
                return Task.CompletedTask;
            });
        }
        finally
        {
            SynchronizationContext.SetSynchronizationContext(previous);
        }

        await disconnect;
        Assert.True(clientDuringHook);
        Assert.Same(context, hookContext);
        Assert.Null(session.Client);

        // A hook that throws still leaves the session disconnected and free to attach again.
        var port2 = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = 0, ReuseAddress = false });
        session.Attach(port2, Fast);
        await Assert.ThrowsAsync<IOException>(() => session.DisconnectAsync(() => throw new IOException("hook failed")));
        Assert.False(session.IsConnected);
    }

    [Fact]
    public async Task A_dead_mstp_line_is_reported_once_for_the_current_connection_only()
    {
        var line = new BreakableLine();
        var log = new List<string>();
        var port = await DatalinkFactory.StartMstpAsync(line, new MstpNodeOptions { Mac = 3, MaxMaster = 10, LowImpact = true }, log.Add);
        Assert.Contains(log, m => m.StartsWith("On test line:", StringComparison.Ordinal));

        await using var session = new ToolboxSession();
        var lost = new TaskCompletionSource<(IDatalinkPort, string)>(TaskCreationOptions.RunContinuationsAsynchronously);
        session.ConnectionLost += (p, why) => lost.TrySetResult((p, why));
        session.Attach(port, Fast);

        line.Break();
        var (lostPort, why) = await lost.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Same(port, lostPort);
        Assert.Contains("unplugged", why, StringComparison.Ordinal);

        // The front end disconnects; the session is then free for the next connection.
        await session.DisconnectAsync();
        Assert.False(session.IsConnected);
    }

    [Fact]
    public async Task A_master_alone_on_a_bus_says_so_after_joining()
    {
        var bus = new VirtualMstpBus();
        var log = new List<string>();
        await using var port = await DatalinkFactory.StartMstpAsync(bus.Attach("client"), new MstpNodeOptions { Mac = 1, MaxMaster = 4 }, log.Add);
        Assert.Contains(log, m => m.StartsWith("Joining virtual bus (client) as MS/TP master 1", StringComparison.Ordinal));
        Assert.Contains(log, m => m.Contains("sole master", StringComparison.Ordinal) || m.StartsWith("In the token ring", StringComparison.Ordinal));
    }

    [Fact]
    public void Addresses_and_the_local_interface_are_read_the_same_for_every_front_end()
    {
        Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:db8::10"), 47808), LinkAddress.ParseIpv6EndPoint("2001:db8::10", "--bbmd"));
        Assert.Equal(new IPEndPoint(IPAddress.Parse("2001:db8::10"), 47809), LinkAddress.ParseIpv6EndPoint("[2001:db8::10]:47809", "--bbmd"));
        Assert.Throws<ArgumentException>(() => LinkAddress.ParseIpv6EndPoint("10.0.0.1", "--bbmd"));
        Assert.Equal([12], LinkAddress.ParseMac("12"));
        Assert.Equal([0x0A, 0x00, 0x00, 0x01, 0xBA, 0xC0], LinkAddress.ParseMac("0A:00:00:01:BA:C0"));

        // A unicast target or BBMD needs no broadcast network, so "all interfaces" stands; a named one always stands.
        Assert.Equal(IPAddress.Any, DatalinkFactory.ResolveLocal(IPAddress.Any, unicastOnly: true, "with -i"));
        Assert.Equal(IPAddress.Loopback, DatalinkFactory.ResolveLocal(IPAddress.Loopback, unicastOnly: false, "with -i"));

        Assert.True(DatalinkFactory.IsPipeLine("pipe:bus"));
        Assert.True(DatalinkFactory.IsPipeLine(@"\\.\pipe\bus"));
        Assert.True(DatalinkFactory.IsAgentLine("agent:pi.local"));
        Assert.False(DatalinkFactory.IsAgentLine("COM3"));
    }

    /// <summary>Runs posted work on the thread pool with itself as the current context, like a UI dispatcher would.</summary>
    private sealed class MarkedContext : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state) => ThreadPool.QueueUserWorkItem(_ =>
        {
            var previous = Current;
            SetSynchronizationContext(this);
            try
            {
                d(state);
            }
            finally
            {
                SetSynchronizationContext(previous);
            }
        });
    }

    /// <summary>A line that works (silently) until <see cref="Break"/>, then fails as an unplugged adapter does.</summary>
    private sealed class BreakableLine : IOctetLine
    {
        private readonly TaskCompletionSource _broken = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public string Name => "test line";

        public int BaudRate => 38400;

        public TimestampSource TimestampSource => TimestampSource.SerialDriver;

        public void Break() => _broken.TrySetResult();

        public async IAsyncEnumerable<SerialChunk> ReadAsync([System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await _broken.Task.WaitAsync(cancellationToken);
            throw new IOException("The device was unplugged.");
#pragma warning disable CS0162 // makes this an iterator
            yield break;
#pragma warning restore CS0162
        }

        public void Write(ReadOnlySpan<byte> octets)
        {
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
