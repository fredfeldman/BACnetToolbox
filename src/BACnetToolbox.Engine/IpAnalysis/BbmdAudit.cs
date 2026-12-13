using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Engine.IpAnalysis;

/// <summary>What one BBMD answered.</summary>
public sealed record BbmdState(IPEndPoint Address, IReadOnlyList<BdtEntry>? Bdt, IReadOnlyList<FdtEntry>? Fdt, string? BdtProblem, string? FdtProblem);

/// <summary>Devices that answered a Who-Is sent as a foreign device of one BBMD.</summary>
public sealed record BroadcastReach(IPEndPoint Bbmd, string? Problem, IReadOnlyList<(uint Instance, string Address)> Devices);

public sealed record BbmdAuditReport(IReadOnlyList<BbmdState> Bbmds, IReadOnlyList<IpFinding> Findings, IReadOnlyList<BroadcastReach> Reach);

/// <summary>
/// BBMD and foreign-device audit [§3.7 of the plan, 135 Annex J]: reads the BDT and FDT of each BBMD (read-only)
/// and checks that the BDTs agree, that each BBMD lists itself, the distribution masks, BBMDs sharing a subnet,
/// and foreign-device TTLs. The optional broadcast test registers as a foreign device with each BBMD in turn
/// (an FDT entry with a short TTL), sends a global Who-Is and lists who answers.
/// </summary>
public sealed class BbmdAudit(BipPort port, TimeSpan? timeout = null)
{
    private readonly TimeSpan _timeout = timeout ?? TimeSpan.FromSeconds(3);

    public event Action<string>? Progress;

    public async Task<BbmdAuditReport> RunAsync(IReadOnlyList<IPEndPoint> bbmds, bool broadcastTest = false, TimeSpan? listen = null, CancellationToken ct = default)
    {
        var states = new List<BbmdState>();
        foreach (var b in bbmds)
        {
            Progress?.Invoke($"reading the BDT and FDT of {b}");
            var (bdt, bdtProblem) = await QueryAsync(b, BvlcFunction.ReadBroadcastDistributionTable, BvlcFunction.ReadBroadcastDistributionTableAck, ct).ConfigureAwait(false);
            var (fdt, fdtProblem) = await QueryAsync(b, BvlcFunction.ReadForeignDeviceTable, BvlcFunction.ReadForeignDeviceTableAck, ct).ConfigureAwait(false);
            states.Add(new BbmdState(b, bdt?.BroadcastDistributionTable, fdt?.ForeignDeviceTable, bdtProblem, fdtProblem));
        }

        var findings = Check(states);
        var reach = new List<BroadcastReach>();
        if (broadcastTest)
        {
            foreach (var b in states.Where(s => s.Bdt is not null))
            {
                Progress?.Invoke($"broadcast test through {b.Address}");
                reach.Add(await ReachAsync(b.Address, listen ?? TimeSpan.FromSeconds(3), ct).ConfigureAwait(false));
            }

            findings.AddRange(CheckReach(reach));
        }

        return new BbmdAuditReport(states, [.. findings.OrderByDescending(f => f.Severity)], reach);
    }

    /// <summary>The checks on tables already read (also for tables from a capture or typed in).</summary>
    public static List<IpFinding> Check(IReadOnlyList<BbmdState> states)
    {
        var findings = new List<IpFinding>();
        var read = states.Where(s => s.Bdt is not null).ToDictionary(s => BipAddress.From(s.Address), s => s.Bdt!);
        foreach (var s in states)
        {
            var who = s.Address.ToString();
            if (s.Bdt is null)
            {
                findings.Add(new IpFinding(FindingSeverity.Problem, "bbmd-unreadable", $"{who}: no BDT ({s.BdtProblem}). Not a BBMD, unreachable, or it refuses BDT reads.", who));
                continue;
            }

            var self = BipAddress.From(s.Address);
            if (s.Bdt.Count == 0)
            {
                findings.Add(new IpFinding(FindingSeverity.Info, "bdt-empty", $"{who} has an empty BDT: it serves foreign devices only.", who));
            }
            else if (!s.Bdt.Any(e => e.Address == self))
            {
                findings.Add(new IpFinding(FindingSeverity.Warning, "bdt-no-self", $"{who} does not list itself in its BDT (the standard expects its own entry; some BBMDs then forward nothing).", who));
            }

            foreach (var e in s.Bdt.Where(e => e.Address != self))
            {
                // One-sided entries: broadcasts flow one way only.
                if (read.TryGetValue(e.Address, out var peerBdt) && !peerBdt.Any(p => p.Address == self))
                {
                    findings.Add(new IpFinding(FindingSeverity.Problem, "bdt-one-sided", $"{who} lists {e.Address}, but {e.Address} does not list {who}: broadcasts from {e.Address}'s subnet do not reach {who}'s.", $"{who}>{e.Address}"));
                }

                // The mask this BBMD uses for the peer should be the one the peer uses for itself.
                if (read.TryGetValue(e.Address, out peerBdt) && peerBdt.FirstOrDefault(p => p.Address == e.Address) is { Address.Port: > 0 } own && own.Mask != e.Mask)
                {
                    findings.Add(new IpFinding(FindingSeverity.Warning, "bdt-mask", $"{who} uses mask {Mask(e.Mask)} for {e.Address}, which uses {Mask(own.Mask)} for itself.", $"{who}>{e.Address}"));
                }

                if (e.Mask != Bbmd.DirectMask)
                {
                    findings.Add(new IpFinding(FindingSeverity.Info, "bdt-one-hop", $"{who} sends to {e.Address} as a directed broadcast (mask {Mask(e.Mask)}, one-hop): routers between them must forward directed broadcasts.", $"{who}>{e.Address}"));
                }
            }
        }

        // Do all readable BDTs list the same BBMDs?
        var sets = read.Select(r => (Bbmd: r.Key, Set: r.Value.Select(e => e.Address).ToHashSet())).ToList();
        if (sets.Count > 1 && sets.Any(s => !s.Set.SetEquals(sets[0].Set)))
        {
            var all = sets.SelectMany(s => s.Set).ToHashSet();
            foreach (var (bbmd, set) in sets.Where(s => !s.Set.SetEquals(all)))
            {
                findings.Add(new IpFinding(FindingSeverity.Warning, "bdt-differs", $"{bbmd}'s BDT lacks {string.Join(", ", all.Except(set))}, which other BBMDs list.", bbmd.ToString()));
            }
        }

        // Two BBMDs on one subnet: both put each forwarded broadcast on it (duplicates). Same IP, other port: separate B/IP networks.
        var entries = read.Values.SelectMany(b => b).DistinctBy(e => e.Address).ToList();
        foreach (var g in entries.GroupBy(e => SubnetOf(e)).Where(g => g.Select(e => e.Address.Ip).Distinct().Count() > 1))
        {
            findings.Add(new IpFinding(FindingSeverity.Warning, "bbmd-same-subnet", $"BBMDs {string.Join(" and ", g.Select(e => e.Address))} look like one subnet ({Ip(g.Key)}/{(g.First().Mask == Bbmd.DirectMask ? "24 assumed" : Mask(g.First().Mask))}): each forwarded broadcast would arrive twice.", Ip(g.Key)));
        }

        // Foreign devices.
        var fds = new Dictionary<BipAddress, List<IPEndPoint>>();
        foreach (var s in states.Where(s => s.Fdt is not null))
        {
            foreach (var f in s.Fdt!)
            {
                if (!fds.TryGetValue(f.Address, out var at))
                {
                    fds[f.Address] = at = [];
                }

                at.Add(s.Address);
                if (f.TimeToLive > 3600)
                {
                    findings.Add(new IpFinding(FindingSeverity.Info, "fd-long-ttl", $"Foreign device {f.Address} registered at {s.Address} for {f.TimeToLive} s: a stale entry would linger that long.", $"{s.Address}>{f.Address}"));
                }

                if (f.SecondsRemaining <= 30)
                {
                    findings.Add(new IpFinding(FindingSeverity.Warning, "fd-expiring", $"Foreign device {f.Address} at {s.Address} has {f.SecondsRemaining} s left (in its grace period): it did not re-register in time.", $"{s.Address}>{f.Address}"));
                }

                if (read.ContainsKey(f.Address))
                {
                    findings.Add(new IpFinding(FindingSeverity.Warning, "fd-is-bbmd", $"{f.Address} is a BBMD and also a foreign device of {s.Address}.", $"{s.Address}>{f.Address}"));
                }
            }
        }

        foreach (var (fd, at) in fds.Where(f => f.Value.Count > 1))
        {
            findings.Add(new IpFinding(FindingSeverity.Warning, "fd-twice", $"Foreign device {fd} is registered with {string.Join(" and ", at)}: it gets every broadcast twice.", fd.ToString()));
        }

        return findings;
    }

    private static IEnumerable<IpFinding> CheckReach(IReadOnlyList<BroadcastReach> reach)
    {
        var ok = reach.Where(r => r.Problem is null).ToList();
        foreach (var r in reach.Where(r => r.Problem is not null))
        {
            yield return new IpFinding(FindingSeverity.Problem, "broadcast-test", $"Broadcast test through {r.Bbmd}: {r.Problem}", r.Bbmd.ToString());
        }

        var all = ok.SelectMany(r => r.Devices.Select(d => d.Instance)).ToHashSet();
        foreach (var r in ok)
        {
            var missing = all.Except(r.Devices.Select(d => d.Instance)).Order().ToList();
            if (missing.Count > 0)
            {
                yield return new IpFinding(FindingSeverity.Problem, "broadcast-reach", $"A Who-Is through {r.Bbmd} does not reach device(s) {string.Join(", ", missing.Take(20))}{(missing.Count > 20 ? ", …" : "")} that answer through other BBMDs.", r.Bbmd.ToString(), null, missing.Count);
            }
        }
    }

    /// <summary>Register as a foreign device of <paramref name="bbmd"/> (60 s), send a global Who-Is, collect I-Ams.</summary>
    private async Task<BroadcastReach> ReachAsync(IPEndPoint bbmd, TimeSpan listen, CancellationToken ct)
    {
        BipPort fd;
        try
        {
            fd = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = port.LocalAddress.ToEndPoint().Address, Port = 0, ReuseAddress = false, ForeignDeviceBbmd = bbmd, ForeignDeviceTtl = 60 }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or TimeoutException or System.Net.Sockets.SocketException)
        {
            return new BroadcastReach(bbmd, "registration failed: " + ex.Message, []);
        }

        // The client owns the port from here and disposes it.
        await using (var client = new BacnetClient(new NetworkLayer(fd)))
        {
            var found = await client.WhoIsAsync(null, null, listen, cancellationToken: ct).ConfigureAwait(false);
            try
            {
                await fd.SendBvlcAsync(bbmd, new BvlcMessage(BvlcFunction.DeleteForeignDeviceTableEntry) { Address = fd.LocalAddress }, ct).ConfigureAwait(false);
            }
            catch (System.Net.Sockets.SocketException)
            {
                // The 60 s TTL ends the entry anyway.
            }

            return new BroadcastReach(bbmd, null, [.. found.Select(d => (d.IAm.Device.Instance, d.Address.ToString())).OrderBy(d => d.Instance)]);
        }
    }

    private async Task<(BvlcMessage? Reply, string? Problem)> QueryAsync(IPEndPoint to, BvlcFunction request, BvlcFunction ack, CancellationToken ct)
    {
        var replies = new ConcurrentQueue<BvlcMessage>();
        var arrived = new SemaphoreSlim(0);
        void OnBvlc(BvlcReceived r)
        {
            if (r.From.Equals(to) && (r.Message.Function == ack || r.Message.Function == BvlcFunction.Result))
            {
                replies.Enqueue(r.Message);
                arrived.Release();
            }
        }

        port.BvlcReceived += OnBvlc;
        try
        {
            await port.SendBvlcAsync(to, new BvlcMessage(request), ct).ConfigureAwait(false);
            if (!await arrived.WaitAsync(_timeout, ct).ConfigureAwait(false) || !replies.TryDequeue(out var reply))
            {
                return (null, "no answer");
            }

            return reply.Function == ack ? (reply, null) : (null, $"BVLC-Result {reply.ResultCode}");
        }
        finally
        {
            port.BvlcReceived -= OnBvlc;
            arrived.Dispose();
        }
    }

    private static uint SubnetOf(BdtEntry e) => e.Address.Ip & (e.Mask == Bbmd.DirectMask ? 0xFFFFFF00 : e.Mask);

    private static string Ip(uint ip)
    {
        Span<byte> b = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(b, ip);
        return new IPAddress(b).ToString();
    }

    private static string Mask(uint mask) => Ip(mask);
}
