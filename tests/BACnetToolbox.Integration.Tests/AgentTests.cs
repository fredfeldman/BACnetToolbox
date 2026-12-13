using System.Net;
using System.Security.Cryptography.X509Certificates;
using BACnetToolbox.Agent;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The remote MS/TP agent on 127.0.0.1 over TLS, its line a virtual RS-485 bus with real master nodes:
/// passive streaming into the bus analyzer, token and certificate checks, and active mode carrying a client.
/// </summary>
public sealed class AgentTests
{
    private const string Token = "test-token-0123456789";
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    private static readonly Lazy<byte[]> Pfx = new(() => AgentConfig.NewCertificate("test agent"));

    private static AgentConfig Config(bool active = false) => new()
    {
        Name = "test agent",
        Listen = "127.0.0.1",
        Port = 0,
        Token = Token,
        Active = new AgentActiveConfig { Allowed = active, Mac = 9, MaxMaster = 10 },
    };

    private static AgentServer Serve(VirtualMstpBus bus, AgentConfig config, byte[]? pfx = null)
    {
        var server = new AgentServer(config, bus.Attach("agent"), X509CertificateLoader.LoadPkcs12(pfx ?? Pfx.Value, null));
        server.Start();
        return server;
    }

    private static string At(AgentServer s) => $"agent://127.0.0.1:{s.LocalEndPoint!.Port}";

    private static AgentClientOptions Client(AgentMode mode = AgentMode.Passive, string token = Token, string? fingerprint = null, string? known = null) =>
        new() { Token = token, Mode = mode, Fingerprint = fingerprint, KnownAgentsPath = known, AcceptIntercepted = true };

    // Pinning is checked against what this machine's client sees: an antivirus web shield may re-sign the agent's
    // certificate even on 127.0.0.1 (Norton does on the development PC). AcceptIntercepted lets the tests run there.

    [Fact]
    public void Messages_round_trip()
    {
        var w = new AgentWelcome(1, "pi", "/dev/ttyAMA0 @ 76800", 76800, TimestampSource.RemoteAgent, 638_000_000_000_000_000, true, 127, 501);
        Assert.Equal(w, AgentProtocol.DecodeWelcome(AgentProtocol.Encode(w)));
        var h = new AgentHello(1, "tökén", AgentMode.Active);
        Assert.Equal(h, AgentProtocol.DecodeHello(AgentProtocol.Encode(h)));
        var c = AgentProtocol.DecodeChunk(AgentProtocol.Encode(new AgentChunk(123_456_789, SerialLineErrors.Framing | SerialLineErrors.Break, true, [0x55, 0xFF, 0x00])));
        Assert.Equal((123_456_789L, SerialLineErrors.Framing | SerialLineErrors.Break, true), (c.Nanoseconds, c.Errors, c.Sent));
        Assert.Equal([0x55, 0xFF, 0x00], c.Octets);
        var (d, n) = AgentProtocol.DecodeSend(AgentProtocol.EncodeSend(null, [1, 2]));
        Assert.Null(d);
        Assert.Equal([1, 2], n);
        Assert.Equal((byte?)7, AgentProtocol.DecodeSend(AgentProtocol.EncodeSend(7, [1])).Destination);
        Assert.Equal(("pi", 47900), AgentConnection.ParseEndpoint("agent://pi"));
        Assert.Equal(("10.0.0.5", 5000), AgentConnection.ParseEndpoint("agent:10.0.0.5:5000"));
        Assert.Equal(("fe80::1", 47900), AgentConnection.ParseEndpoint("[fe80::1]"));
        Assert.Throws<InvalidDataException>(() => AgentProtocol.DecodeChunk([1, 2]));
    }

    [Fact]
    public async Task Passive_client_sees_the_token_ring_with_agent_timestamps()
    {
        var bus = new VirtualMstpBus(38400);
        await using var a = MstpPort.Start(bus.Attach("a"), new MstpNodeOptions { Mac = 1, MaxMaster = 4 });
        await using var b = MstpPort.Start(bus.Attach("b"), new MstpNodeOptions { Mac = 3, MaxMaster = 4 });
        await using var server = Serve(bus, Config());
        await using var agent = await AgentConnection.ConnectAsync(At(server), Client());
        Assert.Equal("test agent", agent.Welcome.Agent);
        Assert.Equal(agent.InterceptedBy is null, server.Fingerprint == agent.Fingerprint);
        Assert.Equal(38400, agent.Source.BaudRate);
        Assert.False(agent.Welcome.ActiveAllowed);

        var session = new MstpCaptureSession(agent.Source.BaudRate, agent.Source.TimestampSource);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await session.RunAsync(agent.Source, cts.Token);
        var report = session.Analyzer.Report();
        Assert.Equal([(byte)1, (byte)3], report.Ring.Order().ToArray());
        Assert.True(agent.ChunksReceived > 20);

        // Agent times map onto the agent's UTC clock (same machine here).
        Assert.InRange((agent.Clock.ToUtc(agent.Clock.AnchorTimestamp) - DateTime.UtcNow).Duration(), TimeSpan.Zero, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task Wrong_token_and_active_mode_not_allowed_are_refused()
    {
        var bus = new VirtualMstpBus();
        await using var server = Serve(bus, Config());
        var e = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => AgentConnection.ConnectAsync(At(server), Client(token: "not the token at all")));
        Assert.Contains("wrong token", e.Message, StringComparison.Ordinal);
        e = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => AgentConnection.ConnectAsync(At(server), Client(AgentMode.Active)));
        Assert.Contains("not allowed", e.Message, StringComparison.Ordinal);
        Assert.Equal(0, server.Clients);
    }

    [Fact]
    public async Task Certificates_are_pinned_on_first_use()
    {
        var known = Path.Combine(Directory.CreateTempSubdirectory("agents").FullName, "known-agents.json");
        var bus = new VirtualMstpBus();
        var config = Config();
        await using (var server = Serve(bus, config))
        {
            config = config with { Port = server.LocalEndPoint!.Port };
            await using var first = await AgentConnection.ConnectAsync(At(server), Client(known: known));
            Assert.True(first.FirstUse);
            Assert.Equal(server.Subject, first.CertificateSubject);
            if (first.InterceptedBy is null)
            {
                Assert.Equal(server.Fingerprint, first.Fingerprint);
            }
            else
            {
                // Without consent an intercepted connection is refused, with an explanation.
                var refused = await Assert.ThrowsAsync<AgentConnection.AuthenticationExceptionWithFingerprint>(() => AgentConnection.ConnectAsync(At(server), Client(known: known) with { AcceptIntercepted = false }));
                Assert.Contains("intercepted", refused.Message, StringComparison.Ordinal);
            }

            await using var again = await AgentConnection.ConnectAsync(At(server), Client(known: known));
            Assert.False(again.FirstUse);
            await Assert.ThrowsAsync<AgentConnection.AuthenticationExceptionWithFingerprint>(() => AgentConnection.ConnectAsync(At(server), Client(fingerprint: "00:11")));
        }

        // Reinstalled agent: new certificate on the same address.
        await using (var server = Serve(bus, config, AgentConfig.NewCertificate("reinstalled")))
        {
            var e = await Assert.ThrowsAsync<AgentConnection.AuthenticationExceptionWithFingerprint>(() => AgentConnection.ConnectAsync(At(server), Client(known: known)));
            Assert.Contains("has changed", e.Message, StringComparison.Ordinal);
            string current;
            await using (var probe = await AgentConnection.ConnectAsync(At(server), Client()))
            {
                current = probe.Fingerprint;
            }

            await using var pinned = await AgentConnection.ConnectAsync(At(server), Client(fingerprint: current, known: known));
        }
    }

    [Fact]
    public async Task Active_mode_carries_a_client_to_a_device_and_only_one_client_at_a_time()
    {
        var bus = new VirtualMstpBus(38400);
        await using var devicePort = MstpPort.Start(bus.Attach("device"), new MstpNodeOptions { Mac = 5, MaxMaster = 10 });
        await using var device = LoopbackDevice.On(devicePort, instance: 3003, objectCount: 20, options: new ServerOptions { MaxApduAccepted = 480 });
        await using var server = Serve(bus, Config(active: true));
        await using var watcher = await AgentConnection.ConnectAsync(At(server), Client());

        var agent = await AgentConnection.ConnectAsync(At(server), Client(AgentMode.Active));
        var logs = new List<string>();
        agent.Log += m => { lock (logs) { logs.Add(m); } };
        Assert.True(agent.Welcome.ActiveAllowed);
        Assert.Equal([9], agent.Port.LocalMac);
        var e = await Assert.ThrowsAsync<UnauthorizedAccessException>(() => AgentConnection.ConnectAsync(At(server), Client(AgentMode.Active)));
        Assert.Contains("another client", e.Message, StringComparison.Ordinal);

        await using (var client = new BacnetClient(new NetworkLayer(agent.Port), new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(3), Retries = 1 }))
        {
            var found = await client.ResolveAsync(3003, TimeSpan.FromSeconds(5));
            Assert.Equal([5], found.Address.Mac);
            Assert.Equal([BacnetValue.Real(1)], await client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));
        }

        // The passive watcher saw the agent's own node in the ring, its transmissions included.
        var session = new MstpCaptureSession(watcher.Source.BaudRate, watcher.Source.TimestampSource);
        using (var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1)))
        {
            await session.RunAsync(watcher.Source, cts.Token);
        }

        Assert.Contains((byte)9, session.Analyzer.Report().Ring);

        // When the active client leaves, its node leaves the ring and the slot is free again.
        await Task.Delay(100);
        for (var i = 0; i < 50 && server.Clients > 1; i++)
        {
            await Task.Delay(50);
        }

        await using var next = await AgentConnection.ConnectAsync(At(server), Client(AgentMode.Active));
        Assert.Equal([9], next.Port.LocalMac);
    }

    private static async Task<IReadOnlyCollection<byte>> RingSeenAsync(AgentConnection watcher, TimeSpan time)
    {
        var session = new MstpCaptureSession(watcher.Source.BaudRate, watcher.Source.TimestampSource);
        using (var cts = new CancellationTokenSource(time))
        {
            await session.RunAsync(watcher.Source, cts.Token);
        }

        return [.. session.Analyzer.Report().Ring];
    }

    [Fact]
    public async Task Low_impact_agent_node_joins_only_while_the_client_sends()
    {
        var bus = new VirtualMstpBus(38400);
        await using var devicePort = MstpPort.Start(bus.Attach("device"), new MstpNodeOptions { Mac = 5, MaxMaster = 10 });
        await using var device = LoopbackDevice.On(devicePort, instance: 3004, objectCount: 20, options: new ServerOptions { MaxApduAccepted = 480 });
        var config = Config(active: true) with { Active = new AgentActiveConfig { Allowed = true, Mac = 9, MaxMaster = 10, LowImpact = true, LeaveAfterSeconds = 1 } };
        await using var server = Serve(bus, config);
        await using var watcher = await AgentConnection.ConnectAsync(At(server), Client());
        await using var agent = await AgentConnection.ConnectAsync(At(server), Client(AgentMode.Active));
        var logs = new List<string>();
        agent.Log += m => { lock (logs) { logs.Add($"{DateTime.Now:ss.fff} {m}"); } };

        Assert.DoesNotContain((byte)9, await RingSeenAsync(watcher, TimeSpan.FromSeconds(1.5)));

        await using var client = new BacnetClient(new NetworkLayer(agent.Port), new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(3), Retries = 1 });
        var reading = Task.Run(async () =>
        {
            var found = await client.ResolveAsync(3004, TimeSpan.FromSeconds(5));
            for (var i = 0; i < 10; i++)
            {
                Assert.Equal([BacnetValue.Real(1)], await client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));
                await Task.Delay(100);
            }
        });
        var during = await RingSeenAsync(watcher, TimeSpan.FromSeconds(1.5));
        await reading;
        Assert.Contains((byte)9, during);

        // Idle for LeaveAfter: the agent's node hands the token on and the ring closes without it. (The watcher's
        // stream is drained meanwhile, so the last window is live traffic, not what was buffered.)
        await RingSeenAsync(watcher, TimeSpan.FromSeconds(2.5));
        var after = await RingSeenAsync(watcher, TimeSpan.FromSeconds(1));
        Assert.True(!after.Contains((byte)9), string.Join(" | ", logs) + " ring " + string.Join(",", after));
    }

    [Fact]
    public void Agent_config_checks_the_active_node()
    {
        var dir = Directory.CreateTempSubdirectory("bactb-agent-");
        try
        {
            var path = Path.Combine(dir.FullName, "agent.json");
            Config(active: true).Save(path);
            Assert.False(AgentConfig.Load(path).Active.LowImpact);

            (Config() with { Active = new AgentActiveConfig { Allowed = true, LowImpact = true, LeaveAfterSeconds = 2 } }).Save(path);
            var loaded = AgentConfig.Load(path);
            Assert.True(loaded.Active.ToNodeOptions(loaded.Baud).LowImpact);
            Assert.Equal(TimeSpan.FromSeconds(2), loaded.Active.ToNodeOptions(76800).LeaveAfter);
            Assert.Contains("\"lowImpact\": true", File.ReadAllText(path), StringComparison.Ordinal);

            (Config() with { Active = new AgentActiveConfig { Allowed = true, Mac = 20, MaxMaster = 10 } }).Save(path);
            Assert.Throws<InvalidDataException>(() => AgentConfig.Load(path));
            (Config() with { Active = new AgentActiveConfig { Allowed = true, LowImpact = true, LeaveAfterSeconds = 0 } }).Save(path);
            Assert.Throws<InvalidDataException>(() => AgentConfig.Load(path));
        }
        finally
        {
            dir.Delete(true);
        }
    }
}
