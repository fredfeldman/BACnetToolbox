using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Sc;
using Xunit.Abstractions;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// M9 BACnet/SC: nodes (the simulator and the client) talk through our own hub over TLS 1.3 with mutual
/// authentication; failover and return to the primary; each seeded certificate fault gets a clear diagnosis.
/// TLS runs over in-memory streams (<see cref="Pipes"/>) because antivirus web shields intercept TLS even on
/// 127.0.0.1 and drop the client certificate; <see cref="Real_tcp_works_or_the_interceptor_is_named"/> covers TCP.
/// </summary>
public sealed class ScTests(ITestOutputHelper output)
{
    private const uint Instance = 4101;

    /// <summary>One CA and a set of certificates for every test (ECDSA P-256 is quick, but not free).</summary>
    private static class Pki
    {
        public static readonly X509Certificate2 Ca = ScCertificates.CreateCa("SC test site CA");
        public static readonly X509Certificate2 OtherCa = ScCertificates.CreateCa("Some other site CA");
        public static readonly X509Certificate2 Hub = ScCertificates.CreateDevice(Ca, "hub");
        public static readonly X509Certificate2 Sim = ScCertificates.CreateDevice(Ca, "sim", uuid: Guid.NewGuid());
        public static readonly X509Certificate2 Client = ScCertificates.CreateDevice(Ca, "client");
        public static readonly X509Certificate2Collection Trust = [Ca];

        public static ScTlsOptions Tls(X509Certificate2 cert) => new(cert, Trust);
    }

    private static ScHub NewHub(X509Certificate2? cert = null, IPEndPoint? listen = null) =>
        new(new ScHubOptions { Tls = Pki.Tls(cert ?? Pki.Hub), Listen = listen ?? new IPEndPoint(IPAddress.Loopback, 0), ConnectWaitTimeout = TimeSpan.FromSeconds(3) });

    private static int _fakePort = 50000;

    /// <summary>Connect to a hub over a named pipe pair instead of TCP (TLS and WebSocket on top are unchanged).</summary>
    private static ScStreamConnector Pipes(params ScHub?[] hubs) => async (uri, ct) =>
    {
        var hub = hubs.First(h => h is not null && h.Uri == uri)!;
        await Task.Yield();
        var (server, client) = Duplex.Pair();
        try
        {
            hub.AcceptStream(server, new IPEndPoint(IPAddress.Loopback, Interlocked.Increment(ref _fakePort)));
        }
        catch
        {
            await server.DisposeAsync();
            await client.DisposeAsync();
            throw;
        }

        return (client, hub.LocalEndPoint);
    };

    private static ScPortOptions Node(ScHub primary, X509Certificate2 cert, ScHub? failover = null) => new()
    {
        Connector = Pipes(primary, failover),
        PrimaryHub = primary.Uri,
        FailoverHub = failover?.Uri,
        Tls = Pki.Tls(cert),
        ConnectWaitTimeout = TimeSpan.FromSeconds(3),
        MinimumReconnectTime = TimeSpan.FromMilliseconds(300),
        MaximumReconnectTime = TimeSpan.FromSeconds(1),
        DisconnectWaitTimeout = TimeSpan.FromMilliseconds(500),
    };

    private async Task<(SimulatedDevice Sim, ScPort Port)> StartSimAsync(ScPortOptions options)
    {
        var port = await ScPort.OpenAsync(options, m => output.WriteLine("sim: " + m));
        var profile = SimProfile.FromCounts("ai:2,av:2,bv:1", new SimDeviceOptions { Instance = Instance, AnnounceOnStart = false, TickInterval = TimeSpan.FromMilliseconds(50), Seed = 3 });
        var (objects, rules) = profile.Build();
        var sim = new SimulatedDevice(new NetworkLayer(port), profile.Device, objects);
        sim.Faults.AddRange(rules);
        await sim.StartAsync();
        return (sim, port);
    }

    private static BacnetClient Client(ScPort port) => new(new NetworkLayer(port), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(1500), Retries = 1 });

    private static async Task WaitForAsync(Func<bool> condition, string what, int ms = 8000)
    {
        var until = DateTime.UtcNow.AddMilliseconds(ms);
        while (!condition())
        {
            if (DateTime.UtcNow > until)
            {
                throw new Xunit.Sdk.XunitException($"Timed out waiting for {what}.");
            }

            await Task.Delay(25);
        }
    }

    [Fact]
    public async Task Client_reads_the_simulator_through_the_hub_with_tls13_mutual_auth()
    {
        await using var hub = NewHub();
        hub.Log += m => output.WriteLine("hub: " + m);
        await hub.StartAsync();
        var (sim, simPort) = await StartSimAsync(Node(hub, Pki.Sim));
        await using var _ = sim;
        var steps = new List<string>();
        var clientPort = await ScPort.OpenAsync(Node(hub, Pki.Client), steps.Add);
        await using var client = Client(clientPort);

        Assert.Contains(steps, s => s.StartsWith("TLS 1.3", StringComparison.Ordinal));
        Assert.Contains(steps, s => s.Contains("sub-protocol hub.bsc.bacnet.org", StringComparison.Ordinal));
        Assert.Equal(ScHubConnectionStatus.ConnectedToPrimary, clientPort.HubStatus);
        Assert.Equal(2, hub.Nodes.Count);
        Assert.Contains(hub.Nodes, n => n.Certificate == "sim" && n.Vmac == simPort.Vmac);

        // Who-Is goes out as a broadcast through the hub, the I-Am comes back the same way.
        var found = await client.ResolveAsync(Instance, TimeSpan.FromSeconds(3));
        Assert.Equal(simPort.Vmac.ToMac(), found.Address.Mac);
        var name = await client.ReadPropertyAsync(found.Address, new ObjectIdentifier(ObjectType.Device, Instance), PropertyIdentifier.ObjectName);
        Assert.Single(name);

        // A segmented answer (the whole object list, one element at a time, is small; read the property list of every object instead).
        var list = await client.ReadPropertyAsync(found.Address, new ObjectIdentifier(ObjectType.Device, Instance), PropertyIdentifier.ObjectList);
        Assert.Equal(6, list.Count);
    }

    [Fact]
    public async Task Failover_hub_takes_over_and_the_node_returns_to_the_primary()
    {
        await using var primary = NewHub();
        await using var failover = NewHub();
        primary.Log += m => output.WriteLine("primary: " + m);
        failover.Log += m => output.WriteLine("failover: " + m);
        await primary.StartAsync();
        await failover.StartAsync();
        var (sim, simPort) = await StartSimAsync(Node(primary, Pki.Sim, failover));
        await using var _ = sim;
        var clientPort = await ScPort.OpenAsync(Node(primary, Pki.Client, failover), m => output.WriteLine("client: " + m));
        await using var client = Client(clientPort);
        var device = await client.ResolveAsync(Instance, TimeSpan.FromSeconds(3));
        var pv = new ObjectIdentifier(ObjectType.AnalogValue, 1);

        // The primary crashes (TCP just dies): both nodes move to the failover hub and traffic flows again.
        await primary.StopAsync(graceful: false);
        await WaitForAsync(() => simPort.HubStatus == ScHubConnectionStatus.ConnectedToFailover && clientPort.HubStatus == ScHubConnectionStatus.ConnectedToFailover, "both nodes on the failover hub");
        Assert.Equal(2, failover.Nodes.Count);
        Assert.Single(await client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));

        // The primary comes back: both nodes return to it and leave the failover.
        await primary.StartAsync();
        await WaitForAsync(() => simPort.HubStatus == ScHubConnectionStatus.ConnectedToPrimary && clientPort.HubStatus == ScHubConnectionStatus.ConnectedToPrimary, "both nodes back on the primary");
        await WaitForAsync(() => failover.Nodes.Count == 0, "failover hub empty");
        Assert.Single(await client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));
        Assert.Contains(simPort.FailedConnections, f => f.Hub == primary.Uri);
    }

    [Fact]
    public async Task Expired_client_certificate_is_refused_and_explained()
    {
        await using var hub = NewHub();
        await hub.StartAsync();
        var expired = ScCertificates.CreateDevice(Pki.Ca, "old-controller", notBefore: DateTimeOffset.UtcNow.AddHours(-20), notAfter: DateTimeOffset.UtcNow.AddMinutes(-10));

        // Our own pre-check says so before we even connect.
        var findings = ScCertificates.Check(expired, Pki.Trust);
        Assert.Contains(findings, f => !f.Ok && f.Text.Contains("expired", StringComparison.Ordinal));

        var ex = await Assert.ThrowsAsync<ScNoHubException>(() => ScPort.OpenAsync(Node(hub, expired)));
        output.WriteLine(ex.Message);
        await WaitForAsync(() => hub.Refusals.Count > 0, "hub refusal");
        var refusal = hub.Refusals[0];
        output.WriteLine(refusal.Reason);
        Assert.Equal(ScConnectStep.Tls, refusal.Step);
        Assert.Equal(ScCertProblemKind.Expired, refusal.Certificate!.Kind);
        Assert.Contains("old-controller", refusal.Reason, StringComparison.Ordinal);
        Assert.Equal(ErrorCode.TlsClientCertificateExpired, refusal.Code);
        Assert.Contains("certificate", ex.Attempts[0].Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Hub_certificate_from_another_ca_is_named_as_the_wrong_ca()
    {
        var foreign = ScCertificates.CreateDevice(Pki.OtherCa, "rogue-hub");
        await using var hub = NewHub(foreign);
        await hub.StartAsync();
        var ex = await Assert.ThrowsAsync<ScNoHubException>(() => ScPort.OpenAsync(Node(hub, Pki.Client)));
        var attempt = Assert.Single(ex.Attempts);
        output.WriteLine(attempt.Message);
        Assert.Equal(ScConnectStep.Tls, attempt.Step);
        Assert.Equal(ScCertProblemKind.WrongCa, attempt.Certificate!.Kind);
        Assert.Contains("Some other site CA", attempt.Message, StringComparison.Ordinal);
        Assert.Contains("SC test site CA", attempt.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Clock_skew_is_recognised()
    {
        // The hub's certificate starts in an hour: by our clock it is not valid yet.
        var future = ScCertificates.CreateDevice(Pki.Ca, "hub-from-the-future", notBefore: DateTimeOffset.UtcNow.AddHours(1));
        await using var hub = NewHub(future);
        await hub.StartAsync();
        var ex = await Assert.ThrowsAsync<ScNoHubException>(() => ScPort.OpenAsync(Node(hub, Pki.Client)));
        var attempt = Assert.Single(ex.Attempts);
        output.WriteLine(attempt.Message);
        Assert.Equal(ScCertProblemKind.NotYetValid, attempt.Certificate!.Kind);
        Assert.Contains("clock skew", attempt.Message, StringComparison.Ordinal);

        // The same from the hub's side: its clock runs 2 hours behind ours, so our fresh certificate is "from the future".
        await using var slowHub = new ScHub(new ScHubOptions { Tls = Pki.Tls(Pki.Hub) with { Clock = () => DateTime.Now.AddHours(-2) }, Listen = new IPEndPoint(IPAddress.Loopback, 0), ConnectWaitTimeout = TimeSpan.FromSeconds(3) });
        await slowHub.StartAsync();
        await Assert.ThrowsAsync<ScNoHubException>(() => ScPort.OpenAsync(Node(slowHub, Pki.Client)));
        await WaitForAsync(() => slowHub.Refusals.Count > 0, "refusal");
        Assert.Equal(ScCertProblemKind.NotYetValid, slowHub.Refusals[0].Certificate!.Kind);
    }

    [Fact]
    public async Task Missing_client_certificate_is_refused()
    {
        await using var hub = NewHub();
        await hub.StartAsync();
        var (pipe, _) = await Pipes(hub)(hub.Uri, CancellationToken.None);

        // Trust the hub (our own test CA); just send no client certificate.
        await using var ssl = new SslStream(pipe, false, ScCertificates.Validator(Pki.Trust, peerIsServer: true, _ => { }));
        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost", EnabledSslProtocols = SslProtocols.Tls13 });
            await ssl.WriteAsync("GET / HTTP/1.1\r\n\r\n"u8.ToArray());
            _ = await ssl.ReadAtLeastAsync(new byte[16], 1, throwOnEndOfStream: false);
        }
        catch (Exception e) when (e is IOException or AuthenticationException)
        {
        }

        await WaitForAsync(() => hub.Refusals.Count > 0, "refusal");
        output.WriteLine(hub.Refusals[0].Reason);
        Assert.Equal(ScCertProblemKind.Missing, hub.Refusals[0].Certificate!.Kind);
    }

    [Fact]
    public async Task Duplicate_vmac_is_refused_with_node_duplicate_vmac()
    {
        await using var hub = NewHub();
        await hub.StartAsync();
        var vmac = Vmac.Random();
        await using var first = await ScPort.OpenAsync(Node(hub, Pki.Sim) with { Vmac = vmac });
        var ex = await Assert.ThrowsAsync<ScNoHubException>(() => ScPort.OpenAsync(Node(hub, Pki.Client) with { Vmac = vmac }));
        var attempt = Assert.Single(ex.Attempts);
        output.WriteLine(attempt.Message);
        Assert.Equal(ErrorCode.NodeDuplicateVmac, attempt.Code);
        Assert.Contains(vmac.ToString(), attempt.Message, StringComparison.Ordinal);
        Assert.Equal(ScHubConnectionStatus.ConnectedToPrimary, first.HubStatus);
    }

    [Fact]
    public async Task Duplicate_uuid_is_reported_by_the_hub()
    {
        await using var hub = NewHub();
        var duplicates = new ConcurrentQueue<Guid>();
        hub.DuplicateUuid += (uuid, _, _) => duplicates.Enqueue(uuid);
        hub.Log += m => output.WriteLine("hub: " + m);
        await hub.StartAsync();
        var uuid = Guid.NewGuid();
        await using var first = await ScPort.OpenAsync(Node(hub, Pki.Sim) with { DeviceUuid = uuid, MinimumReconnectTime = TimeSpan.FromSeconds(30) });
        await using var second = await ScPort.OpenAsync(Node(hub, Pki.Client) with { DeviceUuid = uuid, MinimumReconnectTime = TimeSpan.FromSeconds(30) });
        await WaitForAsync(() => !duplicates.IsEmpty, "duplicate UUID report");
        Assert.All(duplicates, d => Assert.Equal(uuid, d));

        // The hub keeps only one connection per UUID: the two devices push each other off.
        Assert.Single(hub.Nodes);
    }

    [Fact]
    public async Task Heartbeats_flow_and_unknown_must_understand_options_are_naked()
    {
        await using var hub = NewHub();
        await hub.StartAsync();
        var traffic = new ConcurrentQueue<ScTraffic>();
        await using var a = await ScPort.OpenAsync(Node(hub, Pki.Sim) with { HeartbeatTimeout = TimeSpan.FromMilliseconds(200) });
        a.Traffic += traffic.Enqueue;
        await WaitForAsync(() => traffic.Any(t => t.Message?.Function == ScFunction.HeartbeatAck), "a Heartbeat-ACK");
        Assert.Contains(traffic, t => t.Direction == ScDirection.Sent && t.Message!.Function == ScFunction.HeartbeatRequest);

        await using var b = await ScPort.OpenAsync(Node(hub, Pki.Client));
        var naks = new ConcurrentQueue<ScMessage>();
        b.MessageReceived += m =>
        {
            if (m.Result is { Nak: true })
            {
                naks.Enqueue(m);
            }
        };
        await b.SendMessageAsync(new ScMessage(ScFunction.EncapsulatedNpdu, b.NextMessageId())
        {
            Destination = a.Vmac,
            DestinationOptions = [new ScHeaderOption(9, MustUnderstand: true)],
            Payload = new byte[] { 0x01, 0x00 },
        });
        await WaitForAsync(() => !naks.IsEmpty, "a NAK");
        var nak = naks.Single();
        Assert.Equal(ErrorCode.HeaderNotUnderstood, nak.Result!.ErrorCode);
        Assert.Equal(a.Vmac, nak.Originating);
    }

    [Fact]
    public async Task Real_tcp_works_or_the_interceptor_is_named()
    {
        await using var hub = NewHub();
        await hub.StartAsync();
        try
        {
            await using var node = await ScPort.OpenAsync(Node(hub, Pki.Client) with { Connector = null });
            Assert.Equal(ScHubConnectionStatus.ConnectedToPrimary, node.HubStatus);
            output.WriteLine("TCP path works: no TLS interception on this PC.");
        }
        catch (ScNoHubException ex)
        {
            // On a PC with an antivirus web shield (the development PC has one), TLS is re-signed even on loopback.
            var attempt = Assert.Single(ex.Attempts);
            output.WriteLine(attempt.Message);
            Assert.Equal(ScCertProblemKind.Intercepted, attempt.Certificate?.Kind);
            Assert.Contains("intercepted", attempt.Message, StringComparison.Ordinal);
        }
    }

    // ---- direct connections ------------------------------------------------------------------

    /// <summary>Direct connections over in-memory streams: URI → the accepting port.</summary>
    private static ScStreamConnector DirectPipes(ConcurrentDictionary<Uri, ScPort> acceptors) => async (uri, ct) =>
    {
        await Task.Yield();
        var target = acceptors.TryGetValue(uri, out var p) ? p : throw new IOException($"nothing listens at {uri}");
        var (server, client) = Duplex.Pair();
        try
        {
            target.AcceptDirectStream(server, new IPEndPoint(IPAddress.Loopback, Interlocked.Increment(ref _fakePort)));
        }
        catch
        {
            await server.DisposeAsync();
            await client.DisposeAsync();
            throw;
        }

        return (client, new IPEndPoint(IPAddress.Loopback, 47808));
    };

    private sealed class DirectRig : IAsyncDisposable
    {
        public required ScHub Hub { get; init; }

        public required SimulatedDevice Sim { get; init; }

        public required ScPort SimPort { get; init; }

        public required ScPort ClientPort { get; init; }

        public required BacnetClient Client { get; init; }

        public required ConcurrentQueue<string> ClientLog { get; init; }

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await Sim.DisposeAsync();
            await Hub.DisposeAsync();
        }
    }

    private async Task<DirectRig> StartDirectAsync(bool simAccepts, TimeSpan? idle = null)
    {
        var hub = NewHub();
        await hub.StartAsync();
        var acceptors = new ConcurrentDictionary<Uri, ScPort>();
        var simUri = new Uri("wss://sim.direct.test:4443/");
        var (sim, simPort) = await StartSimAsync(Node(hub, Pki.Sim) with
        {
            DirectConnectAcceptUris = simAccepts ? [simUri] : [],
        });
        acceptors[simUri] = simPort;
        var log = new ConcurrentQueue<string>();
        var clientPort = await ScPort.OpenAsync(Node(hub, Pki.Client) with
        {
            DirectConnectInitiate = true,
            DirectConnector = DirectPipes(acceptors),
            DirectConnectIdleTimeout = idle ?? TimeSpan.FromMinutes(5),
            HeartbeatTimeout = TimeSpan.FromMilliseconds(300),
        }, m =>
        {
            log.Enqueue(m);
            output.WriteLine("client: " + m);
        });
        return new DirectRig { Hub = hub, Sim = sim, SimPort = simPort, ClientPort = clientPort, Client = Client(clientPort), ClientLog = log };
    }

    [Fact]
    public async Task Unicasts_move_to_a_direct_connection_and_survive_the_hub()
    {
        await using var rig = await StartDirectAsync(simAccepts: true);
        var hubNpdus = 0;
        rig.Hub.Traffic += t =>
        {
            if (t.Direction == ScDirection.Received && t.Message?.Function == ScFunction.EncapsulatedNpdu && t.Message.Destination is { IsBroadcast: false })
            {
                Interlocked.Increment(ref hubNpdus);
            }
        };

        // The first unicasts go through the hub; meanwhile the client resolves the sim's URI and connects directly.
        var device = await rig.Client.ResolveAsync(Instance, TimeSpan.FromSeconds(3));
        var pv = new ObjectIdentifier(ObjectType.AnalogValue, 1);
        Assert.Single(await rig.Client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));
        await WaitForAsync(() => rig.ClientPort.DirectConnections.Any(d => d.Vmac == rig.SimPort.Vmac) && rig.SimPort.DirectConnections.Any(d => d.Vmac == rig.ClientPort.Vmac), "a direct connection both ways");
        var link = rig.ClientPort.DirectConnections.Single();
        Assert.True(link.Initiated);
        Assert.Equal("sim", link.Certificate);
        Assert.False(rig.SimPort.DirectConnections.Single().Initiated);
        Assert.Equal("client", rig.SimPort.DirectConnections.Single().Certificate);

        // From now on unicasts skip the hub, in both directions.
        var before = Volatile.Read(ref hubNpdus);
        for (var i = 0; i < 5; i++)
        {
            Assert.Single(await rig.Client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));
        }

        Assert.Equal(before, Volatile.Read(ref hubNpdus));

        // The hub crashes: the direct connection still carries the reads.
        await rig.Hub.StopAsync(graceful: false);
        await WaitForAsync(() => rig.ClientPort.HubStatus == ScHubConnectionStatus.NoHubConnection, "hub connection lost");
        Assert.Single(await rig.Client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task A_node_that_does_not_accept_direct_connections_is_reached_through_the_hub()
    {
        await using var rig = await StartDirectAsync(simAccepts: false);
        var device = await rig.Client.ResolveAsync(Instance, TimeSpan.FromSeconds(3));
        var pv = new ObjectIdentifier(ObjectType.AnalogValue, 1);
        Assert.Single(await rig.Client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));
        await WaitForAsync(() => rig.ClientLog.Any(l => l.Contains("does not accept direct connections", StringComparison.Ordinal)), "the NAK to Address-Resolution");
        Assert.Empty(rig.ClientPort.DirectConnections);
        Assert.Single(await rig.Client.ReadPropertyAsync(device.Address, pv, PropertyIdentifier.PresentValue));
    }

    [Fact]
    public async Task Idle_direct_connections_are_closed_and_heartbeats_keep_them_checked()
    {
        await using var rig = await StartDirectAsync(simAccepts: true, idle: TimeSpan.FromSeconds(1.5));
        var heartbeats = new ConcurrentQueue<ScTraffic>();
        rig.ClientPort.Traffic += t =>
        {
            if (t.Peer.StartsWith("direct", StringComparison.Ordinal) && t.Message?.Function == ScFunction.HeartbeatAck)
            {
                heartbeats.Enqueue(t);
            }
        };
        var closed = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        rig.ClientPort.DirectDisconnected += (_, why) => closed.TrySetResult(why);

        var device = await rig.Client.ResolveAsync(Instance, TimeSpan.FromSeconds(3));
        await rig.Client.ReadPropertyAsync(device.Address, new ObjectIdentifier(ObjectType.AnalogValue, 1), PropertyIdentifier.PresentValue);
        await WaitForAsync(() => rig.ClientPort.DirectConnections.Count == 1, "a direct connection");
        Assert.Equal("idle", await closed.Task.WaitAsync(TimeSpan.FromSeconds(8)));
        Assert.NotEmpty(heartbeats);
        await WaitForAsync(() => rig.SimPort.DirectConnections.Count == 0, "the sim side closed too");
    }

    [Fact]
    public async Task Direct_connection_refuses_a_peer_with_our_own_vmac()
    {
        await using var hub = NewHub();
        await hub.StartAsync();
        var acceptors = new ConcurrentDictionary<Uri, ScPort>();
        var uri = new Uri("wss://a.direct.test/");
        var vmac = Vmac.Random();
        await using var a = await ScPort.OpenAsync(Node(hub, Pki.Sim) with { Vmac = vmac, DirectConnectAcceptUris = [uri] });
        acceptors[uri] = a;
        var log = new ConcurrentQueue<string>();
        a.Log += log.Enqueue;

        // A rogue node (same VMAC as a, so the hub would refuse it) dials a's direct URI.
        await using var b = await ScPort.OpenAsync(Node(hub, Pki.Client) with { DirectConnector = DirectPipes(acceptors) });
        var (stream, _) = await DirectPipes(acceptors)(uri, CancellationToken.None);
        var (ws, _, remote) = await ScWebSocket.ConnectAsync(uri, ScWebSocket.DirectProtocol, Pki.Tls(Pki.Client), TimeSpan.FromSeconds(3), connector: (_, _) => Task.FromResult((stream, new IPEndPoint(IPAddress.Loopback, 1))));
        await using var conn = new ScConnection(ws, remote, "rogue");
        await conn.SendAsync(ScMessage.ConnectRequest(9, new ScConnectPayload(vmac, Guid.NewGuid(), 1600, 1497)));
        var reply = await conn.ReceiveOneAsync(new CancellationTokenSource(3000).Token);
        Assert.Equal(ErrorCode.NodeDuplicateVmac, reply.Result!.ErrorCode);
        Assert.Empty(a.DirectConnections);
    }
}
