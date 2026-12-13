using System.CommandLine;
using System.Diagnostics;
using System.Globalization;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Cli;

/// <summary><c>bactb mstp test|route</c>: commands that join the MS/TP bus as a master (they transmit).</summary>
internal static class MstpActiveCommands
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    // ---- test ----------------------------------------------------------------------------------

    public static Command Test()
    {
        var port = new Argument<string>("port") { Description = "Serial port of an RS-485 adapter (COM3, /dev/ttyUSB0) or pipe:NAME." };
        var to = new Option<byte>("--to") { Description = "MAC address of the station to test.", Required = true };
        var count = new Option<int>("--count", "-n") { Description = "Number of Test-Requests.", DefaultValueFactory = _ => 10 };
        var size = new Option<int>("--size") { Description = "Data octets per Test-Request (0–501).", DefaultValueFactory = _ => 64 };
        var cmd = new Command("test", "Join the bus as a master and send Test-Requests to a station; check each Test-Response echoes the pattern.") { port, to, count, size };
        foreach (var o in Connection.MstpNode)
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var n = p.GetValue(count);
            var length = Math.Clamp(p.GetValue(size), 0, 501);
            var target = p.GetValue(to);
            await using var mstp = await Connection.OpenMstpAsync(p, p.GetValue(port)!, null, ct);
            var ok = 0;
            var wrong = 0;
            var times = new List<double>();
            for (var i = 0; i < n && !ct.IsCancellationRequested; i++)
            {
                var pattern = Pattern(i, length);
                var sw = Stopwatch.StartNew();
                var answer = await mstp.TestAsync(target, pattern, TimeSpan.FromSeconds(2), ct);
                if (answer is null)
                {
                    Console.WriteLine($"#{i + 1}: no Test-Response");
                }
                else if (answer.AsSpan().SequenceEqual(pattern))
                {
                    ok++;
                    times.Add(sw.Elapsed.TotalMilliseconds);
                    Console.WriteLine($"#{i + 1}: ok, {answer.Length} octets, {sw.Elapsed.TotalMilliseconds:0} ms (includes waiting for our token)");
                }
                else
                {
                    wrong++;
                    Console.WriteLine($"#{i + 1}: Test-Response differs ({answer.Length} octets back, {length} sent)");
                }
            }

            Console.WriteLine();
            Console.WriteLine($"{ok}/{n} echoed correctly, {wrong} wrong, {n - ok - wrong} unanswered."
                + (times.Count > 0 ? string.Create(Inv, $" Round trip {times.Min():0}–{times.Max():0} ms, mean {times.Average():0} ms.") : ""));
            Console.WriteLine($"Ring: next station {mstp.NextStation}, {mstp.TokensReceived} tokens received{(mstp.SoleMaster ? ", sole master" : "")}.");
            if (ok == 0 && wrong == 0)
            {
                Console.Error.WriteLine("Note: answering Test-Request is optional in BACnet; some devices never do.");
                return Commands.NoResponse;
            }

            return wrong > 0 ? Commands.DeviceError : Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>A pattern that exercises the COBS-free path: preamble octets, all bits set and clear, a counter.</summary>
    private static byte[] Pattern(int run, int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (i % 4) switch { 0 => 0x55, 1 => 0xFF, 2 => 0x00, _ => (byte)(run + i) };
        }

        return data;
    }

    // ---- route ---------------------------------------------------------------------------------

    public static Command Route()
    {
        var port = new Argument<string>("port") { Description = "Serial port of an RS-485 adapter (COM3, /dev/ttyUSB0) or pipe:NAME." };
        var ipNet = new Option<ushort>("--ip-net") { Description = "Network number of the B/IP side.", Required = true };
        var mstpNet = new Option<ushort>("--mstp-net") { Description = "Network number of the MS/TP side.", Required = true };
        var duration = Durations.Until();
        var cmd = new Command("route", "Route between B/IP and an MS/TP trunk, joining the trunk as a master. Lets IP tools (YABE, a BMS) reach the MS/TP devices.")
        {
            port, ipNet, mstpNet, duration,
        };
        foreach (var o in Connection.MstpNode.Concat(Connection.Ip))
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } seconds)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(seconds));
            }

            await using var ip = await Connection.OpenBipAsync(p, ct);

            // A router has no local application to answer from: postpone at once, the reply follows on our token.
            await using var mstp = await Connection.OpenMstpAsync(p, p.GetValue(port)!, TimeSpan.Zero, ct);
            mstp.Log += m => Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss.fff} MS/TP: {m}");
            await using var router = new BacnetRouter([new RouterPort(ip, p.GetValue(ipNet)), new RouterPort(mstp, p.GetValue(mstpNet))]);
            router.Log += m => Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {m}");
            await router.AnnounceAsync(ct);
            Console.Error.WriteLine($"Routing network {p.GetValue(ipNet)} (B/IP) ↔ network {p.GetValue(mstpNet)} (MS/TP). Press Ctrl+C to stop.");

            var last = 0L;
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), stop.Token);
                    if (router.Forwarded != last)
                    {
                        last = router.Forwarded;
                        Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss} {router.Forwarded} forwarded, {router.Rejected} rejected; MS/TP next station {mstp.NextStation}, {mstp.TokensReceived} tokens, {mstp.RepliesPostponed} replies postponed");
                    }
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }

            Console.WriteLine($"Forwarded {router.Forwarded} messages, rejected {router.Rejected}. MS/TP: {mstp.TokensReceived} tokens, {mstp.RepliesPostponed} replies postponed, {mstp.ReplyTimeouts} reply timeouts.");
            return Commands.Ok;
        }));
        return cmd;
    }
}
