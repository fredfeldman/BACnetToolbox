using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// The simulator as an MS/TP master on a virtual RS-485 bus, a client node, and a listen-only bus analyzer
/// on the same bus: each MS/TP fault the simulator commits shows up in the analyzer's report.
/// </summary>
public sealed class MstpSimulatorTests
{
    private static readonly ObjectIdentifier Av1 = new(ObjectType.AnalogValue, 1);

    private sealed class Bus : IAsyncDisposable
    {
        private readonly CancellationTokenSource _stop = new();
        private readonly MstpCaptureSession _session = new(38400, Transport.Mstp.TimestampSource.SerialDriver);
        private Task? _capture;

        public VirtualMstpBus Wire { get; } = new(38400);

        public MstpPort SimPort { get; private set; } = null!;

        public MstpPort ClientPort { get; private set; } = null!;

        public SimulatedDevice Sim { get; private set; } = null!;

        public BacnetClient Client { get; private set; } = null!;

        public BacnetAddress SimAddress => new([SimPort.Options.Mac]);

        public static async Task<Bus> StartAsync(byte simMac = 2, byte clientMac = 1, byte simMaxMaster = 10, MstpFaults? faults = null, string objects = "av:2")
        {
            var b = new Bus();
            var tap = b.Wire.Attach("analyzer");
            b._capture = Task.Run(() => b._session.RunAsync(tap, b._stop.Token));
            b.SimPort = MstpPort.Start(b.Wire.Attach("sim"), new MstpNodeOptions { Mac = simMac, MaxMaster = simMaxMaster });
            b.SimPort.Faults = faults ?? new MstpFaults();
            var profile = SimProfile.FromCounts(objects, new SimDeviceOptions { Instance = 6001, MaxApduAccepted = 480, AnnounceOnStart = false });
            b.Sim = new SimulatedDevice(new NetworkLayer(b.SimPort), profile.Device, profile.Build().Objects);
            await b.Sim.StartAsync();
            b.ClientPort = MstpPort.Start(b.Wire.Attach("client"), new MstpNodeOptions { Mac = clientMac, MaxMaster = 10 });
            b.Client = new BacnetClient(new NetworkLayer(b.ClientPort), new ClientOptions { ApduTimeout = TimeSpan.FromSeconds(1), Retries = 2 });
            return b;
        }
        /// <summary>Read Present_Value <paramref name="count"/> times, counting the reads that worked.</summary>
        public async Task<int> ReadManyAsync(int count)
        {
            var ok = 0;
            for (var i = 0; i < count; i++)
            {
                try
                {
                    await Client.ReadPropertyAsync(SimAddress, Av1, PropertyIdentifier.PresentValue);
                    ok++;
                }
                catch (Exception ex) when (ex is TimeoutException or BacnetServiceException)
                {
                }
            }

            return ok;
        }

        public async Task<MstpBusReport> ReportAsync()
        {
            await _stop.CancelAsync();
            try
            {
                await _capture!;
            }
            catch (OperationCanceledException)
            {
            }

            _session.Complete();
            return _session.Analyzer.Report();
        }

        public async ValueTask DisposeAsync()
        {
            await Client.DisposeAsync();
            await Sim.DisposeAsync();
            if (!_stop.IsCancellationRequested)
            {
                await _stop.CancelAsync();
            }
        }
    }

    [Fact]
    public async Task Client_reads_and_writes_the_simulator_over_mstp()
    {
        await using var bus = await Bus.StartAsync(objects: "av:130,bo:1");
        var found = await bus.Client.ResolveAsync(6001, TimeSpan.FromSeconds(3));
        Assert.Equal([2], found.Address.Mac);
        Assert.Equal(480u, found.IAm.MaxApduLengthAccepted);
        await bus.Client.WritePropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue, [BacnetValue.Real(12.5f)], 8);
        Assert.Equal([BacnetValue.Real(12.5f)], await bus.Client.ReadPropertyAsync(found.Address, Av1, PropertyIdentifier.PresentValue));

        // 132 object identifiers: a segmented reply over MS/TP.
        Assert.Equal(132, (await bus.Client.ReadPropertyAsync(found.Address, bus.Sim.Id, PropertyIdentifier.ObjectList)).Count);
        var report = await bus.ReportAsync();
        Assert.Equal([1, 2], report.Ring.Order().ToArray());
        Assert.Equal(0, report.HeaderCrcErrors + report.DataCrcErrors + report.TruncatedFrames);
    }

    [Fact]
    public async Task Bad_header_crc_is_seen_by_the_analyzer()
    {
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { BadHeaderCrcEvery = 2 });
        await bus.ReadManyAsync(6);
        Assert.True((await bus.ReportAsync()).HeaderCrcErrors > 0);
    }

    [Fact]
    public async Task Bad_data_crc_is_seen_by_the_analyzer()
    {
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { BadDataCrcEvery = 2 });
        await bus.ReadManyAsync(6);
        var report = await bus.ReportAsync();
        Assert.True(report.DataCrcErrors > 0);
        Assert.True(report.Nodes.Single(n => n.Mac == 2).DataCrcErrors > 0);
    }

    [Fact]
    public async Task Truncated_frames_are_seen_by_the_analyzer()
    {
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { TruncateEvery = 2 });
        await bus.ReadManyAsync(6);
        Assert.True((await bus.ReportAsync()).TruncatedFrames > 0);
        Assert.True(bus.SimPort.FramesCorrupted > 0);
    }

    [Fact]
    public async Task A_dropped_token_is_regenerated_and_reported_lost()
    {
        // The simulator sends an I-Am on its token and then keeps the token: the station that passed it saw
        // activity, so nobody retries, and the lowest station regenerates it after Tno_token. (A node that drops
        // the token without sending anything is just a missed token: the passer retries and polls on.)
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { DropToken = true });
        for (var i = 0; i < 4; i++)
        {
            await bus.Client.WhoIsAsync(6001, 6001, TimeSpan.FromMilliseconds(700));
        }

        var report = await bus.ReportAsync();
        Assert.True(report.LostTokens > 0, $"{report.LostTokens} lost tokens");
        Assert.True(bus.Client.Devices.ContainsKey(6001));
    }

    [Fact]
    public async Task Token_passed_to_a_missing_station_is_seen_as_missed()
    {
        // Ring start-up (Tno_token) and a full poll sweep take over a second before the first wrong pass.
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { PassTokenTo = 7 });
        await Task.Delay(3000);
        var report = await bus.ReportAsync();
        Assert.True(report.Nodes.Any(n => n.Mac == 7 && n.MissedTokens > 0), string.Join("; ", report.Nodes.Select(n => $"{n.Mac}: missed {n.MissedTokens} sent {n.FramesSent} tokens {n.TokensSent}")) + " | " + string.Join(",", report.FramesByType.Select(kv => $"{kv.Key}={kv.Value}")) + " | " + string.Join(" / ", report.Events.Take(8).Select(e => e.Text)));
    }

    [Fact]
    public async Task Holding_the_token_breaks_the_usage_timeout()
    {
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { HoldToken = TimeSpan.FromMilliseconds(120) });
        await bus.ReadManyAsync(3);
        var report = await bus.ReportAsync();
        var sim = report.Nodes.Single(n => n.Mac == 2);
        Assert.True(sim.UsageDelay.Max >= 100 || sim.MissedTokens > 0, $"usage delay max {sim.UsageDelay.Max:0} ms, missed {sim.MissedTokens}");
    }

    [Fact]
    public async Task Reply_postponed_still_delivers_the_answer()
    {
        await using var bus = await Bus.StartAsync(faults: new MstpFaults { AlwaysPostpone = true });
        Assert.Equal(4, await bus.ReadManyAsync(4));
        Assert.True(bus.SimPort.RepliesPostponed >= 4);
        var report = await bus.ReportAsync();
        Assert.True(report.Nodes.Single(n => n.Mac == 2).RepliesPostponed >= 4);
    }

    [Fact]
    public async Task Max_master_too_low_starves_a_higher_station()
    {
        // The simulator (MAC 0) polls only up to 3, so it never finds the client at MAC 5 and keeps the token.
        await using var bus = await Bus.StartAsync(simMac: 0, clientMac: 5, simMaxMaster: 3);
        await Task.Delay(2000);
        var before = bus.ClientPort.TokensReceived;
        await Task.Delay(1000);
        Assert.True(bus.ClientPort.TokensReceived - before < 5, $"client got {bus.ClientPort.TokensReceived - before} tokens in 1 s");
        var report = await bus.ReportAsync();
        Assert.True(report.Nodes.Single(n => n.Mac == 0).HighestPolled <= 3);
    }

    [Fact]
    public async Task Duplicate_mac_is_reported_by_the_port()
    {
        await using var bus = await Bus.StartAsync();
        var log = new List<string>();
        await using var twin = MstpPort.Start(bus.Wire.Attach("twin"), new MstpNodeOptions { Mac = 2, MaxMaster = 10 });
        twin.Log += m =>
        {
            lock (log)
            {
                log.Add(m);
            }
        };
        await Task.Delay(1500);
        lock (log)
        {
            Assert.Contains(log, m => m.Contains("our MAC 2", StringComparison.Ordinal));
        }
    }
}
