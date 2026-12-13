using System.CommandLine;
using System.Globalization;
using System.Net;
using System.Text;
using System.Threading.Channels;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.IpAnalysis;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Pcap;

using BACnetToolbox.Project.Reports;

namespace BACnetToolbox.Cli;

/// <summary><c>bactb ip …</c>: passive BACnet/IP capture (Npcap/libpcap), offline analysis and health checks.</summary>
internal static class IpCommands
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private static readonly Option<bool> PacketsOpt = new("--packets", "-P") { Description = "Print every BACnet packet, one line each." };
    private static readonly Option<string?> CsvOpt = new("--csv") { Description = "Write every BACnet packet to this CSV file." };
    private static readonly Option<bool> NoReportOpt = new("--no-report") { Description = "Do not print the report at the end." };

    public static Command Build()
    {
        var cmd = new Command("ip", "BACnet/IP analyzer: passive capture through Npcap, analysis of saved captures, health checks.");
        cmd.Add(Interfaces());
        cmd.Add(Capture());
        cmd.Add(Analyze());
        cmd.Add(Remote());
        return cmd;
    }

    // ---- interfaces -----------------------------------------------------------------------------

    private static Command Interfaces()
    {
        var cmd = new Command("interfaces", "List the capture devices of Npcap (Windows) or libpcap (Linux).");
        cmd.SetAction(_ =>
        {
            if (PcapCapture.Version(out var why) is not { } version)
            {
                Console.Error.WriteLine(why);
                return Commands.NoResponse;
            }

            Console.WriteLine(version);
            Formatting.Table(Console.Out, ["Name", "Description", "IPv4", "State"], PcapCapture.Devices().Select(d => (IReadOnlyList<string>)
            [
                d.Name, d.Description ?? "", string.Join(", ", d.Addresses), (d.Up ? "up" : "down") + (d.Loopback ? ", loopback" : ""),
            ]));
            return Commands.Ok;
        });
        return cmd;
    }

    // ---- capture --------------------------------------------------------------------------------

    private static Command Capture()
    {
        var device = new Option<string?>("--device") { Description = "Capture device: name, part of its description, or one of its IPv4 addresses (default: the adapter with the default gateway)." };
        var filter = new Option<string>("--filter") { Description = "Capture filter (BPF). Any UDP port carrying BVLC is decoded.", DefaultValueFactory = _ => "udp portrange 47808-47823" };
        var duration = Durations.Until();
        var pcap = new Option<string?>("--pcap") { Description = "Save the captured frames to this PCAPNG file (opens in Wireshark)." };
        var cmd = new Command("capture", "Capture BACnet/IP traffic passively (Npcap) and report on it. Traffic between other hosts is seen only on a span port, hub or TAP.")
        {
            device, filter, duration, pcap, MstpCommands.RotateOpt, MstpCommands.KeepOpt, PacketsOpt, CsvOpt, NoReportOpt, MstpCommands.ReportOpt,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            if (!PcapCapture.IsAvailable)
            {
                PcapCapture.Version(out var why);
                Console.Error.WriteLine(why);
                return Commands.NoResponse;
            }

            var dev = PcapCapture.Find(p.GetValue(device));
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } seconds)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(seconds));
            }

            var frames = Channel.CreateUnbounded<PcapFrame>(new UnboundedChannelOptions { SingleReader = true });
            await using var capture = PcapCapture.Start(dev, p.GetValue(filter)!);
            capture.FrameReceived += f => frames.Writer.TryWrite(f);
            capture.Failed += e => Console.Error.WriteLine("Capture: " + e);
            Console.Error.WriteLine($"Capturing on {dev.Description ?? dev.Name} ({string.Join(", ", dev.Addresses)}), filter \"{capture.Filter}\". Press Ctrl+C to stop.");

            using var writer = p.GetValue(pcap) is { } path ? PacketLog.Create(path, capture.LinkType, dev.Name, dev.Description, rotateMegabytes: p.GetValue(MstpCommands.RotateOpt), keepFiles: p.GetValue(MstpCommands.KeepOpt)) : null;
            using var csv = Csv(p.GetValue(CsvOpt));
            var reader = new BipPacketReader();
            var analyzer = new BipAnalyzer();
            var print = p.GetValue(PacketsOpt);
            try
            {
                await foreach (var f in frames.Reader.ReadAllAsync(stop.Token))
                {
                    writer?.WritePacket(f.TimestampUtc, f.Data);
                    Feed(reader, analyzer, f.TimestampUtc, f.LinkType, f.Data, print, csv);
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }

            var (received, dropped) = capture.Statistics();
            Console.Error.WriteLine($"Captured {capture.Frames} frames ({received} seen by the driver, {dropped} dropped)" + (writer is null ? "." : $"; saved to {PacketLog.Describe(writer, p.GetValue(pcap)!)}."));
            Finish(p, analyzer.Report(), $"capture on {dev.Description ?? dev.Name}");

            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- analyze --------------------------------------------------------------------------------

    private static Command Analyze()
    {
        var file = new Argument<string>("file") { Description = "A PCAPNG or pcap capture (Wireshark, tcpdump, bactb ip capture, the Pi sniffer's export)." };
        var cmd = new Command("analyze", "Analyze a saved BACnet/IP capture: transactions, per-device statistics and health checks.") { file, PacketsOpt, CsvOpt, NoReportOpt, MstpCommands.ReportOpt };
        cmd.SetAction((p, ct) => Commands.RunAsync(() =>
        {
            var reader = new BipPacketReader();
            var analyzer = new BipAnalyzer();
            using var csv = Csv(p.GetValue(CsvOpt));
            foreach (var f in CaptureReader.Read(p.GetValue(file)!))
            {
                Feed(reader, analyzer, f.TimestampUtc, f.LinkType, f.Data, p.GetValue(PacketsOpt), csv);
            }

            var report = analyzer.Report();
            Finish(p, report, Path.GetFileName(p.GetValue(file)!));

            return Task.FromResult(report.Bacnet > 0 ? Commands.Ok : Commands.NoResponse);
        }));
        return cmd;
    }

    // ---- remote (Pi sniffer) --------------------------------------------------------------------

    private static Command Remote()
    {
        var url = new Argument<string>("url") { Description = "The BACnetIpPacketSniffer, e.g. http://192.168.1.50:8000 (a bare host gets http:// and port 8000)." };
        var live = new Option<bool>("--live") { Description = "Follow the sniffer's live WebSocket feed instead of downloading its stored packets." };
        var duration = Durations.Until("With --live: stop after this long (default: until Ctrl+C).");
        var apiKey = new Option<string?>("--api-key") { Description = "Sent as X-API-Key, if the sniffer asks for one." };
        var pcap = new Option<string?>("--pcap") { Description = "Save the frames to this PCAPNG file." };
        var cmd = new Command("remote", "Analyze traffic from the Raspberry Pi BACnetIpPacketSniffer: its stored packets (pcap export) or, with --live, its live feed.")
        {
            url, live, duration, apiKey, pcap, PacketsOpt, CsvOpt, NoReportOpt, MstpCommands.ReportOpt,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var text = p.GetValue(url)!;
            if (!text.Contains("://", StringComparison.Ordinal))
            {
                text = "http://" + text + (text.Contains(':', StringComparison.Ordinal) ? "" : ":8000");
            }

            using var source = new PiSnifferSource(new Uri(text), p.GetValue(apiKey));
            source.Log += m => Console.Error.WriteLine(m);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } seconds)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(seconds));
            }

            PcapNgWriter? writer = null;
            ushort? writerLink = null;
            using var csv = Csv(p.GetValue(CsvOpt));
            var reader = new BipPacketReader();
            var analyzer = new BipAnalyzer();
            var print = p.GetValue(PacketsOpt);
            var frames = 0;
            void Take(CapturedPacket f)
            {
                frames++;
                if (p.GetValue(pcap) is { } path)
                {
                    // One interface per file: frames of another link type (mixed live layouts) are analyzed but not saved.
                    writerLink ??= f.LinkType;
                    writer ??= PcapNgWriter.Create(path, f.LinkType, "pi-sniffer", text);
                    if (f.LinkType == writerLink)
                    {
                        writer.WritePacket(f.TimestampUtc, f.Data);
                    }
                }

                Feed(reader, analyzer, f.TimestampUtc, f.LinkType, f.Data, print, csv);
            }

            try
            {
                if (p.GetValue(live))
                {
                    Console.Error.WriteLine($"Following {text}. Press Ctrl+C to stop.");
                    try
                    {
                        await foreach (var f in source.LiveAsync(stop.Token))
                        {
                            Take(f);
                        }
                    }
                    catch (OperationCanceledException) when (stop.IsCancellationRequested)
                    {
                    }

                    Console.Error.WriteLine($"{source.Received} live packets, {source.Undecodable} without raw octets.");
                }
                else
                {
                    foreach (var f in await source.ReadStoredAsync(stop.Token))
                    {
                        Take(f);
                    }

                    Console.Error.WriteLine($"{frames} stored frames from {text}.");
                }
            }
            catch (HttpRequestException ex)
            {
                Console.Error.WriteLine($"Cannot reach the sniffer at {text}: {ex.Message}");
                return Commands.NoResponse;
            }
            finally
            {
                writer?.Dispose();
            }

            Finish(p, analyzer.Report(), $"Pi sniffer {text}" + (p.GetValue(live) ? " (live)" : ""));

            return frames > 0 ? Commands.Ok : Commands.NoResponse;
        }));
        return cmd;
    }

    // ---- BBMD audit -----------------------------------------------------------------------------

    /// <summary><c>bactb bbmd-audit</c>: read and check BDTs/FDTs; optional end-to-end broadcast test.</summary>
    public static Command BbmdAudit()
    {
        var bbmds = new Argument<string[]>("bbmd") { Description = "BBMD addresses, e.g. 10.0.0.1 or 10.0.1.1:47808 (each BDT's peers are read too).", Arity = ArgumentArity.OneOrMore };
        var noFollow = new Option<bool>("--no-follow") { Description = "Read only the BBMDs given, not the peers in their BDTs." };
        var test = new Option<bool>("--broadcast-test")
        {
            Description = "Also register as a foreign device with each BBMD (60 s, deleted after) and send a global Who-Is through it, to see which devices each one reaches.",
        };
        var listen = new Option<double>("--listen") { Description = "Seconds to collect I-Am in the broadcast test.", DefaultValueFactory = _ => 3 };
        var cmd = new Command("bbmd-audit", "Read the BDT and FDT of BBMDs and check them: one-sided entries, masks, BBMDs on one subnet, foreign devices. Read-only unless --broadcast-test.")
        {
            bbmds, noFollow, test, listen, Connection.Interface, Connection.Timeout, MstpCommands.ReportOpt,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var local = p.GetValue(Connection.Interface) is { } ip ? IPAddress.Parse(ip) : IPAddress.Any;
            await using var port = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = local, Port = 0, ReuseAddress = false }, ct);
            var audit = new BbmdAudit(port, TimeSpan.FromMilliseconds(p.GetValue(Connection.Timeout)));
            audit.Progress += m => Console.Error.WriteLine("  " + m);

            var list = p.GetValue(bbmds)!.Select(b => BipAddress.Parse(b).ToEndPoint()).ToList();
            if (!p.GetValue(noFollow))
            {
                // Read the given BBMDs' BDTs and add every peer they name.
                var first = await audit.RunAsync(list, ct: ct);
                list = [.. list.Concat(first.Bbmds.SelectMany(b => b.Bdt ?? []).Select(e => e.Address.ToEndPoint())).DistinctBy(e => e.ToString())];
            }

            var report = await audit.RunAsync(list, p.GetValue(test), TimeSpan.FromSeconds(p.GetValue(listen)), ct);
            foreach (var b in report.Bbmds)
            {
                Console.WriteLine();
                Console.WriteLine($"BBMD {b.Address}:");
                Console.WriteLine(b.Bdt is null ? $"  BDT: {b.BdtProblem}" : "  BDT: " + (b.Bdt.Count == 0 ? "(empty)" : string.Join(", ", b.Bdt.Select(e => e.ToString()))));
                Console.WriteLine(b.Fdt is null ? $"  FDT: {b.FdtProblem}" : "  FDT: " + (b.Fdt.Count == 0 ? "(empty)" : string.Join(", ", b.Fdt.Select(f => $"{f.Address} TTL {f.TimeToLive} s, {f.SecondsRemaining} s left"))));
            }

            foreach (var r in report.Reach)
            {
                Console.WriteLine();
                Console.WriteLine($"Who-Is through {r.Bbmd}: " + (r.Problem ?? $"{r.Devices.Count} devices: {string.Join(", ", r.Devices.Select(d => d.Instance))}"));
            }

            Console.WriteLine();
            if (report.Findings.Count == 0)
            {
                Console.WriteLine("No problems found.");
            }

            foreach (var f in report.Findings)
            {
                Console.WriteLine($"{f.Severity,-8} {f.Text}");
            }

            if (p.GetValue(MstpCommands.ReportOpt) is { } reportPath)
            {
                HealthReports.Bbmd(report).Save(reportPath);
                Console.Error.WriteLine($"Report written to {reportPath}.");
            }

            return report.Bbmds.Any(b => b.Bdt is not null) ? Commands.Ok : Commands.NoResponse;
        }));
        return cmd;
    }

    // ---- shared ---------------------------------------------------------------------------------

    private static void Feed(BipPacketReader reader, BipAnalyzer analyzer, DateTime time, ushort linkType, byte[] data, bool print, StreamWriter? csv)
    {
        if (reader.Read(time, linkType, data) is not { } packet)
        {
            analyzer.CountOther();
            return;
        }

        analyzer.Add(packet);
        if (print)
        {
            Console.WriteLine($"{packet.TimestampUtc.ToLocalTime():HH:mm:ss.fff} {packet.Source,-21} → {packet.Destination,-21} {BipPacketText.Summary(packet)}");
        }

        csv?.WriteLine(string.Join(",", new[]
        {
            packet.Number.ToString(Inv), packet.TimestampUtc.ToString("O", Inv), packet.Source.ToString(), packet.Destination.ToString(), packet.Origin.ToString(),
            BipPacketText.Bvlc(packet), packet.Npdu?.Source?.ToString() ?? "", packet.Npdu?.Destination?.ToString() ?? "",
            packet.Npdu?.HopCount?.ToString(Inv) ?? "", BipPacketText.Kind(packet), packet.Apdu is { } a ? BipPacketText.InvokeOf(a) : "", Quote(BipPacketText.Summary(packet)), Quote(packet.Problem ?? ""),
        }));
    }

    private static StreamWriter? Csv(string? path)
    {
        if (path is null)
        {
            return null;
        }

        var w = new StreamWriter(path, false, new UTF8Encoding(false));
        w.WriteLine("number,time_utc,src,dst,origin,bvlc,snet_sadr,dnet_dadr,hop_count,pdu,invoke_id,summary,problem");
        return w;
    }

    private static string Quote(string s) => s.Contains(',', StringComparison.Ordinal) || s.Contains('"', StringComparison.Ordinal) ? "\"" + s.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"" : s;

    private static void Finish(ParseResult p, IpAnalysisReport report, string source)
    {
        if (p.GetValue(MstpCommands.ReportOpt) is { } path)
        {
            HealthReports.Ip(report, source).Save(path);
            Console.Error.WriteLine($"Report written to {path}.");
        }

        if (!p.GetValue(NoReportOpt))
        {
            Print(report);
        }
    }

    internal static void Print(IpAnalysisReport r)
    {
        var o = Console.Out;
        o.WriteLine();
        o.WriteLine($"{r.Packets} frames, {r.Bacnet} BACnet/IP, {r.Malformed} malformed" + (r.First is { } f ? $", {f.ToLocalTime():yyyy-MM-dd HH:mm:ss} for {r.Duration.TotalSeconds:0.0} s" : "") + ".");
        o.WriteLine();
        if (r.Findings.Count == 0)
        {
            o.WriteLine("Health checks: nothing found.");
        }
        else
        {
            o.WriteLine("Health checks:");
            foreach (var x in r.Findings)
            {
                o.WriteLine($"  {x.Severity,-8} {x.Text}" + (x.Count > 1 ? $" (×{x.Count})" : ""));
            }
        }

        if (r.Services.Count > 0)
        {
            o.WriteLine();
            o.WriteLine("Services: " + string.Join(", ", r.Services.Take(12).Select(s => $"{s.Key} {s.Value}")));
        }

        if (r.Broadcasters.Count > 0)
        {
            o.WriteLine();
            Formatting.Table(o, ["Broadcasts from", "Count", "Per minute"], r.Broadcasters.Take(10).Select(b => (IReadOnlyList<string>)[b.Source, b.Count.ToString(Inv), b.PerMinute.ToString("0.0", Inv)]));
        }

        var devices = r.Devices.Where(d => d.RequestsReceived > 0 || d.Instance is not null).ToList();
        if (devices.Count > 0)
        {
            o.WriteLine();
            Formatting.Table(o, ["Device", "Instance", "Requests", "Replies", "Timeouts", "Retries", "Errors", "Median ms", "COV"], devices.Take(40).Select(d => (IReadOnlyList<string>)
            [
                d.Address, d.Instance?.ToString(Inv) ?? "", d.RequestsReceived.ToString(Inv), d.Replies.ToString(Inv), d.Timeouts.ToString(Inv), d.Retries.ToString(Inv),
                d.Errors.Count == 0 ? "" : string.Join("; ", d.Errors.Select(e => $"{e.Key} {e.Value}")),
                d.LatencyMs.Count == 0 ? "" : d.LatencyMs.Order().ElementAt(d.LatencyMs.Count / 2).ToString("0.0", Inv), d.CovNotifications.ToString(Inv),
            ]));
        }
    }
}
