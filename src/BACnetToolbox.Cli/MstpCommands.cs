using System.CommandLine;
using System.Globalization;
using System.IO.Pipes;
using System.Threading.Channels;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;

using BACnetToolbox.Project.Reports;

namespace BACnetToolbox.Cli;

/// <summary><c>bactb mstp …</c>: passive MS/TP capture, offline analysis and generated sample traffic.</summary>
internal static class MstpCommands
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    private static readonly Option<bool> FramesOpt = new("--frames", "-f") { Description = "Print every frame as it is decoded." };
    private static readonly Option<string?> PcapOpt = new("--pcap") { Description = "Write frames to this PCAPNG file (link type 165; opens in Wireshark)." };
    internal static readonly Option<double?> RotateOpt = new("--rotate-mb") { Description = "With --pcap: a rolling log, a new file (NAME-0001.pcapng, …) every this many megabytes." };
    internal static readonly Option<int> KeepOpt = new("--keep") { Description = "With --rotate-mb: how many files to keep; the oldest is deleted.", DefaultValueFactory = _ => 10 };
    internal static readonly Option<string?> ReportOpt = new("--report") { Description = "Also write the report to this file: PDF if it ends in .pdf, otherwise HTML." };
    private static readonly Option<bool> QuietOpt = new("--no-report") { Description = "Do not print the bus report at the end." };

    public static Command Build()
    {
        var cmd = new Command("mstp", "MS/TP bus tools: listen-only capture, offline analysis, sample traffic, and (transmitting) link test and IP router.");
        cmd.Add(Ports());
        cmd.Add(Capture());
        cmd.Add(Analyze());
        cmd.Add(Simulate());
        cmd.Add(MstpActiveCommands.Test());
        cmd.Add(MstpActiveCommands.Route());
        cmd.Add(ExtcapCommand.Install());
        return cmd;
    }

    // ---- ports ---------------------------------------------------------------------------------

    private static Command Ports()
    {
        var cmd = new Command("ports", "List serial ports.");
        cmd.SetAction(_ =>
        {
            var names = SerialOctetSource.PortNames().Order(StringComparer.OrdinalIgnoreCase).ToList();
            Console.WriteLine(names.Count == 0 ? "No serial ports." : string.Join(Environment.NewLine, names));
            return Commands.Ok;
        });
        return cmd;
    }

    // ---- capture -------------------------------------------------------------------------------

    private static Command Capture()
    {
        var port = new Argument<string>("port") { Description = "Serial port of a listen-only RS-485 adapter, e.g. COM7 or /dev/ttyUSB0; agent://HOST for a remote MS/TP agent; or 'sim' for a simulated bus." };
        var baud = new Option<string>("--baud", "-b") { Description = "Baud rate, or 'auto' to try 9600–115200 and pick the one that decodes.", DefaultValueFactory = _ => "auto" };
        var probe = new Option<double>("--probe") { Description = "Seconds to listen at each rate when --baud auto.", DefaultValueFactory = _ => 3 };
        var duration = Durations.Until();
        var raw = new Option<string?>("--raw") { Description = "Also log the raw line octets (noise included) to this .bactbraw file for replay." };
        var pipe = new Option<string?>("--pipe") { Description = "Serve the capture live on this named pipe; start Wireshark with -k -i \\\\.\\pipe\\NAME." };
        var cmd = new Command("capture", "Listen to an MS/TP trunk without transmitting, decode every frame, and report on the bus.")
        {
            port, baud, probe, duration, PcapOpt, RotateOpt, KeepOpt, raw, pipe, FramesOpt, QuietOpt, ReportOpt, Connection.AgentToken, Connection.AgentFingerprint, Connection.AcceptIntercepted,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var portName = p.GetValue(port)!;
            var agent = Connection.IsAgent(portName) ? await Connection.ConnectAgentAsync(p, portName, AgentMode.Passive, ct) : null;
            await using var source = agent?.Source ?? await OpenSourceAsync(portName, p.GetValue(baud)!, TimeSpan.FromSeconds(p.GetValue(probe)), ct);
            if (source is null)
            {
                Console.Error.WriteLine("No rate decoded as MS/TP. Check the wiring (A/B may be swapped) and that the bus is running, or give --baud.");
                return Commands.NoResponse;
            }

            Console.Error.WriteLine($"Listening on {source.Name}. Press Ctrl+C to stop.");
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } seconds)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(seconds));
            }

            var clock = agent?.Clock ?? new CaptureClock();
            await using var output = new CaptureOutputs(p.GetValue(PcapOpt), p.GetValue(pipe), portName, source.BaudRate, clock, rotateMegabytes: p.GetValue(RotateOpt), keepFiles: p.GetValue(KeepOpt));
            var session = await RunCaptureAsync(source, output, p.GetValue(raw), clock, p.GetValue(FramesOpt), stop.Token);
            Finish(session, output, p.GetValue(QuietOpt), p.GetValue(ReportOpt), source.Name);
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>
    /// Open a capture source: <c>sim</c> for a simulated bus, else a serial port, detecting the baud rate when
    /// <paramref name="baudText"/> is "auto". Null if auto-detection found nothing.
    /// </summary>
    internal static async Task<IOctetSource?> OpenSourceAsync(string portName, string baudText, TimeSpan probe, CancellationToken ct, MstpTrafficOptions? simulation = null)
    {
        var auto = baudText.Equals("auto", StringComparison.OrdinalIgnoreCase);
        int rate;
        if (auto)
        {
            rate = 38400;
        }
        else if (!int.TryParse(baudText, NumberStyles.None, Inv, out rate) || rate <= 0)
        {
            throw new FormatException($"'{baudText}' is not a baud rate.");
        }

        if (portName.Equals("sim", StringComparison.OrdinalIgnoreCase))
        {
            // No detection needed: the simulated bus runs at whatever rate is asked (38400 for auto).
            return new SimulatedOctetSource((simulation ?? new MstpTrafficOptions { Seed = Environment.TickCount }) with { BaudRate = rate, Duration = Timeout.InfiniteTimeSpan });
        }

        if (auto)
        {
            if (await DetectBaudAsync(portName, probe, ct) is not { } found)
            {
                return null;
            }

            rate = found;
        }

        return SerialOctetSource.Open(portName, rate);
    }

    /// <summary>Feed <paramref name="source"/> through the analyzer into <paramref name="output"/> until it ends or <paramref name="ct"/> fires.</summary>
    internal static async Task<MstpCaptureSession> RunCaptureAsync(IOctetSource source, CaptureOutputs output, string? rawPath, CaptureClock clock, bool printFrames, CancellationToken ct)
    {
        await using var rawLog = rawPath is not null ? new OctetLogWriter(rawPath, source.BaudRate, source.TimestampSource, clock) : null;
        var session = new MstpCaptureSession(source.BaudRate, source.TimestampSource);
        Attach(session, output, printFrames, clock.AnchorTimestamp);
        try
        {
            await foreach (var chunk in source.ReadAsync(ct))
            {
                rawLog?.Write(chunk);
                session.Feed(chunk);
            }
        }
        catch (OperationCanceledException)
        {
        }

        session.Complete();
        return session;
    }

    private static async Task<int?> DetectBaudAsync(string portName, TimeSpan probe, CancellationToken ct)
    {
        BaudScore? best = null;
        foreach (var rate in MstpBaudDetector.StandardRates)
        {
            var octets = new List<byte>();
            await using (var source = SerialOctetSource.Open(portName, rate))
            {
                using var window = CancellationTokenSource.CreateLinkedTokenSource(ct);
                window.CancelAfter(probe);
                try
                {
                    await foreach (var chunk in source.ReadAsync(window.Token))
                    {
                        octets.AddRange(chunk.Octets);
                    }
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                }
            }

            ct.ThrowIfCancellationRequested();
            var score = MstpBaudDetector.Score(rate, octets.ToArray());
            Console.Error.WriteLine($"  {rate,6} baud: {score.ValidFrames} good frames, {score.BadFrames} bad, {score.NoiseOctets} noise octets of {score.Octets}");
            if (score.LooksRight && (best is null || score.Score > best.Score))
            {
                best = score;
            }
        }

        if (best is not null)
        {
            Console.Error.WriteLine($"Using {best.BaudRate} baud.");
        }

        return best?.BaudRate;
    }

    // ---- analyze -------------------------------------------------------------------------------

    private static Command Analyze()
    {
        var file = new Argument<string>("file") { Description = "A .pcapng/.pcap capture (link type 165) or a .bactbraw serial log." };
        var baud = new Option<int?>("--baud", "-b") { Description = "Baud rate of the trunk (timing estimates for pcap files; raw logs record it)." };
        var cmd = new Command("analyze", "Analyze a saved MS/TP capture: token ring, timing, errors and hints.") { file, baud, FramesOpt, PcapOpt, ReportOpt };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var path = p.GetValue(file)!;
            if (!File.Exists(path))
            {
                throw new FormatException($"{path} does not exist.");
            }

            MstpCaptureSession session;
            if (OctetLogSource.IsOctetLog(path))
            {
                await using var source = OctetLogSource.Open(path);
                var rate = p.GetValue(baud) ?? source.BaudRate;
                await using var output = new CaptureOutputs(p.GetValue(PcapOpt), null, Path.GetFileName(path), rate, source.Clock);
                session = new MstpCaptureSession(rate, source.TimestampSource);
                Attach(session, output, p.GetValue(FramesOpt), 0);
                await session.RunAsync(source, ct);
                Finish(session, output, false, p.GetValue(ReportOpt), Path.GetFileName(path));
                return Commands.Ok;
            }

            var packets = CaptureReader.Read(path).ToList();
            var mstp = packets.Where(x => x.LinkType == LinkTypes.BacnetMsTp).ToList();
            if (mstp.Count == 0)
            {
                Console.Error.WriteLine(packets.Count == 0 ? "The capture is empty." : $"No MS/TP packets (link type 165) among {packets.Count}.");
                return Commands.NoResponse;
            }

            var baudRate = p.GetValue(baud) ?? 38400;
            if (p.GetValue(baud) is null)
            {
                Console.Error.WriteLine("Assuming 38400 baud for timing estimates; give --baud for the real rate.");
            }

            var clock = new CaptureClock(mstp[0].TimestampUtc, 0);
            await using (var output = new CaptureOutputs(p.GetValue(PcapOpt), null, Path.GetFileName(path), baudRate, clock))
            {
                session = new MstpCaptureSession(baudRate, TimestampSource.SerialDriver);
                Attach(session, output, p.GetValue(FramesOpt), 0);
                foreach (var packet in mstp)
                {
                    // Packet timestamps mark the end of the frame.
                    session.Feed(packet.Data, clock.ToTimestamp(packet.TimestampUtc));
                }

                session.Complete();
                Finish(session, output, false, p.GetValue(ReportOpt), Path.GetFileName(path));
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- simulate ------------------------------------------------------------------------------

    private static Command Simulate()
    {
        var baud = new Option<int>("--baud", "-b") { DefaultValueFactory = _ => 38400, Description = "Baud rate." };
        var seconds = Durations.Length("Length of the generated capture.", 10);
        var masters = new Option<string>("--masters") { DefaultValueFactory = _ => "1,2,3,5", Description = "Master MAC addresses, comma separated." };
        var slaves = new Option<string?>("--slaves") { Description = "Slave MAC addresses, comma separated." };
        var maxMaster = new Option<byte>("--max-master") { DefaultValueFactory = _ => 127, Description = "Max_Master of every master." };
        var noisy = new Option<byte?>("--noisy") { Description = "Fault: frames from this node get bit errors." };
        var duplicate = new Option<byte?>("--duplicate") { Description = "Fault: two devices share this MAC." };
        var flaky = new Option<byte?>("--flaky") { Description = "Fault: this master misses tokens and drops out." };
        var slow = new Option<byte?>("--slow") { Description = "Fault: this node replies after 400 ms." };
        var lost = new Option<string?>("--lost-token") { Description = "Fault: the token is lost at these seconds, comma separated." };
        var seed = new Option<int>("--seed") { DefaultValueFactory = _ => 1, Description = "Random seed (same seed, same traffic)." };
        var raw = new Option<string?>("--raw") { Description = "Also write the line octets to this .bactbraw file." };
        var cmd = new Command("simulate", "Generate MS/TP traffic (optionally with faults), save it, and analyze it: sample captures for Wireshark and for learning the analyzer.")
        {
            baud, seconds, masters, slaves, maxMaster, noisy, duplicate, flaky, slow, lost, seed, PcapOpt, raw, FramesOpt, QuietOpt, ReportOpt,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var rate = p.GetValue(baud);
            var options = new MstpTrafficOptions
            {
                BaudRate = rate,
                Duration = TimeSpan.FromSeconds(p.GetValue(seconds)),
                Masters = ParseMacs(p.GetValue(masters)),
                Slaves = ParseMacs(p.GetValue(slaves)),
                MaxMaster = p.GetValue(maxMaster),
                NoisyNode = p.GetValue(noisy),
                DuplicateMac = p.GetValue(duplicate),
                FlakyNode = p.GetValue(flaky),
                SlowReplier = p.GetValue(slow),
                LostTokenAt = (p.GetValue(lost) ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries).Select(s => TimeSpan.FromSeconds(double.Parse(s, Inv))).ToList(),
                Seed = p.GetValue(seed),
            };
            var frames = MstpTrafficGenerator.Generate(options);
            var clock = new CaptureClock(DateTime.UtcNow, 0);
            await using var output = new CaptureOutputs(p.GetValue(PcapOpt), null, "simulated MS/TP", rate, clock);
            await using var rawLog = p.GetValue(raw) is { } rawPath ? new OctetLogWriter(rawPath, rate, TimestampSource.Exact, clock) : null;
            var session = new MstpCaptureSession(rate, TimestampSource.Exact);
            Attach(session, output, p.GetValue(FramesOpt), 0);
            foreach (var (octets, timestamp) in MstpTrafficGenerator.ToChunks(frames, rate, chunkSize: 32))
            {
                ct.ThrowIfCancellationRequested();
                var chunk = new SerialChunk(octets, timestamp, SerialLineErrors.None);
                rawLog?.Write(chunk);
                session.Feed(chunk);
            }

            session.Complete();
            Finish(session, output, p.GetValue(QuietOpt), p.GetValue(ReportOpt), "simulated bus");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static byte[] ParseMacs(string? text) =>
        (text ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(s => byte.Parse(s, Inv)).ToArray();

    // ---- shared --------------------------------------------------------------------------------

    private static void Attach(MstpCaptureSession session, CaptureOutputs output, bool printFrames, long t0)
    {
        session.FrameReceived += f =>
        {
            output.Write(f);
            if (printFrames)
            {
                Console.WriteLine(FrameLine(f, t0));
            }
        };
        if (printFrames)
        {
            session.NoiseReceived += n => Console.WriteLine($"{Seconds(n.End, t0)}  [noise] {n.Octets.Length} octets {Convert.ToHexString(n.Octets.AsSpan(0, Math.Min(16, n.Octets.Length)))}");
        }
    }

    private static void Finish(MstpCaptureSession session, CaptureOutputs output, bool quiet, string? reportPath, string source)
    {
        var report = session.Analyzer.Report();
        if (reportPath is not null)
        {
            HealthReports.Mstp(report, source).Save(reportPath);
            Console.Error.WriteLine($"Report written to {reportPath}.");
        }

        if (output.Packets > 0)
        {
            Console.Error.WriteLine($"Wrote {output.Packets} frames to {output.Description}.");
        }

        if (!quiet)
        {
            PrintReport(Console.Out, report);
        }
    }

    private static string Seconds(long timestamp, long t0) => CaptureClock.Milliseconds(timestamp - t0) is var ms ? (ms / 1000).ToString("0.000000", Inv).PadLeft(12) : "";

    public static string FrameLine(MstpCapturedFrame f, long t0)
    {
        var line = $"{Seconds(f.End, t0)}  {f}";
        if (f.IsValid && MstpFrame.CarriesNpdu(f.Frame!.FrameType))
        {
            line += "  " + MstpFrameText.NpduSummary(f.Frame.Data);
        }

        return line;
    }

    /// <summary>Print the MS/TP layer of a frame; returns its data (NPDU), or null if the frame is broken.</summary>
    public static void PrintReport(TextWriter o, MstpBusReport r)
    {
        o.WriteLine();
        o.WriteLine(string.Create(Inv, $"MS/TP bus report: {r.DurationSeconds:0.0} s at {r.BaudRate} baud, {r.Octets} octets, {r.ValidFrames} good frames, utilisation {100 * r.Utilisation:0.#}%"));
        o.WriteLine("Frames:  " + string.Join(", ", r.FramesByType.OrderBy(kv => (byte)kv.Key).Select(kv => $"{MstpFrame.Describe(kv.Key)} {kv.Value}")));
        o.WriteLine($"Errors:  header CRC {r.HeaderCrcErrors}, data CRC {r.DataCrcErrors}, truncated {r.TruncatedFrames}, too long {r.TooLongFrames}, UART {r.LineErrors}, noise octets {r.NoiseOctets}");
        if (r.Ring.Count > 0)
        {
            o.WriteLine($"Token ring: {string.Join(" → ", r.Ring)} → {r.Ring[0]}" + (r.RingChanges > 0 ? $"   ({r.RingChanges} changes)" : ""));
        }

        o.WriteLine($"Token loop: {r.TokenLoop}");
        PrintHistogram(o, r.TokenLoop);
        if (r.HighestMaster is { } hm)
        {
            o.WriteLine(string.Create(Inv, $"Max_Master: highest master {hm}, polled up to {r.HighestPolled?.ToString(Inv) ?? "—"}, {100 * r.PollOverhead:0.#}% of the time waiting on unanswered polls") + (r.SuggestedMaxMaster is { } s ? $" → suggest {s}" : ""));
        }

        o.WriteLine($"Lost tokens: {r.LostTokens}");
        o.WriteLine();
        Formatting.Table(o, ["MAC", "Role", "Frames", "Tokens", "Missed", "Hold avg", "Use max", "PFM ans", "Req", "Replies", "Reply avg/max", "Late", "Errors", "CRC", "Drops"], r.Nodes.Select(n => (IReadOnlyList<string>)
        [
            n.Mac.ToString(Inv),
            n.Role == MstpNodeRole.Unknown ? "?" : n.Role.ToString().ToLowerInvariant(),
            n.FramesSent.ToString(Inv),
            n.TokensSent.ToString(Inv),
            n.MissedTokens.ToString(Inv),
            Ms(n.TokenHold.Count, n.TokenHold.Mean),
            Ms(n.UsageDelay.Count, n.UsageDelay.Max),
            n.TimesPolled == 0 ? "—" : $"{n.PollReplies}/{n.TimesPolled}",
            n.RequestsSent.ToString(Inv),
            n.RepliesSent.ToString(Inv),
            n.ReplyLatency.Count == 0 ? "—" : string.Create(Inv, $"{n.ReplyLatency.Mean:0.0}/{n.ReplyLatency.Max:0.0}"),
            n.LateReplies.ToString(Inv),
            n.ErrorsOnItsTurn.ToString(Inv),
            n.DataCrcErrors.ToString(Inv),
            n.DropOuts.ToString(Inv),
        ]));

        var events = r.Events.Where(e => e.Kind != "line-error").ToList();
        if (events.Count > 0)
        {
            o.WriteLine();
            o.WriteLine($"Events ({events.Count}{(events.Count > 15 ? ", last 15" : "")}):");
            var t0 = r.Events[0].Timestamp;
            foreach (var e in events.TakeLast(15))
            {
                o.WriteLine($"  {e.Kind,-14} {e.Text}");
            }
        }

        if (r.Hints.Count > 0)
        {
            o.WriteLine();
            o.WriteLine("Hints:");
            foreach (var h in r.Hints)
            {
                o.WriteLine($"  - {h}");
            }
        }
    }

    private static string Ms(int count, double value) => count == 0 ? "—" : value.ToString("0.0", Inv) + " ms";

    private static void PrintHistogram(TextWriter o, TimingStats stats)
    {
        if (stats.Count < 10 || stats.Max - stats.Min < 0.5)
        {
            return;
        }

        const int Bins = 8;
        var low = stats.Min;
        var width = (stats.Percentile(99) - low) / Bins;
        if (width <= 0)
        {
            return;
        }

        var counts = new int[Bins + 1];
        foreach (var v in stats.Samples)
        {
            counts[Math.Min(Bins, (int)((v - low) / width))]++;
        }

        var peak = counts.Max();
        for (var i = 0; i <= Bins; i++)
        {
            var label = i < Bins ? string.Create(Inv, $"{low + (i * width),7:0.0}–{low + ((i + 1) * width),-7:0.0}") : string.Create(Inv, $"{low + (Bins * width),7:0.0}+       ");
            o.WriteLine($"  {label} ms {new string('#', (int)Math.Ceiling(40.0 * counts[i] / peak)),-40} {counts[i]}");
        }
    }

    /// <summary>The PCAPNG file and/or live Wireshark pipe a capture is written to.</summary>
    internal sealed class CaptureOutputs : IAsyncDisposable
    {
        private readonly CaptureClock _clock;
        private readonly IPacketWriter? _file;
        private readonly NamedPipeServerStream? _pipe;
        private readonly Channel<PipePacket>? _pipeQueue;
        private readonly Task? _pipeTask;
        private long _pipePackets;
        private long _pipeDropped;

        private sealed record PipePacket(DateTime When, byte[] Raw, PacketMarks Flags, string? Comment);

        public CaptureOutputs(string? pcapPath, string? pipeName, string interfaceName, int baud, CaptureClock clock, Stream? stream = null, double? rotateMegabytes = null, int keepFiles = 10)
        {
            _clock = clock;
            var parts = new List<string>();
            if (stream is not null)
            {
                // A stream the caller opened (Wireshark's extcap FIFO); written in line, like a file.
                _file = new PcapNgWriter(stream, LinkTypes.BacnetMsTp, interfaceName, $"BACnet MS/TP at {baud} baud", (ulong)baud);
                parts.Add("Wireshark");
            }
            else if (pcapPath is not null)
            {
                _file = PacketLog.Create(pcapPath, LinkTypes.BacnetMsTp, interfaceName, $"BACnet MS/TP at {baud} baud", (ulong)baud, rotateMegabytes, keepFiles);
                parts.Add(PacketLog.Describe(_file, pcapPath));
            }

            if (pipeName is not null)
            {
                _pipe = new NamedPipeServerStream(pipeName, PipeDirection.Out, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);

                // The capture loop never writes to the pipe itself: a stalled or paused Wireshark would
                // stop it draining the serial port. Frames queue here and are dropped (and counted) when full.
                _pipeQueue = Channel.CreateBounded<PipePacket>(new BoundedChannelOptions(4096)
                {
                    FullMode = BoundedChannelFullMode.DropWrite,
                    SingleReader = true,
                    SingleWriter = true,
                });
                _pipeTask = Task.Run(() => PumpPipeAsync(_pipe, _pipeQueue.Reader, interfaceName, baud));
                Console.Error.WriteLine($@"Waiting for Wireshark: wireshark -k -i \\.\pipe\{pipeName}");
                parts.Add($"pipe {pipeName}");
            }

            Description = string.Join(" and ", parts);
        }

        public string Description { get; }

        /// <summary>Frames written: to the file if there is one, else to the pipe.</summary>
        public long Packets => _file?.Packets ?? Interlocked.Read(ref _pipePackets);

        private async Task PumpPipeAsync(NamedPipeServerStream pipe, ChannelReader<PipePacket> queue, string interfaceName, int baud)
        {
            try
            {
                await pipe.WaitForConnectionAsync().ConfigureAwait(false);
                await using var writer = new PcapNgWriter(pipe, LinkTypes.BacnetMsTp, interfaceName, $"BACnet MS/TP at {baud} baud", (ulong)baud, leaveOpen: true);
                Console.Error.WriteLine("Wireshark connected to the pipe.");
                await foreach (var p in queue.ReadAllAsync().ConfigureAwait(false))
                {
                    writer.WritePacket(p.When, p.Raw, p.Flags, p.Comment);
                    Interlocked.Increment(ref _pipePackets);
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                Console.Error.WriteLine("Wireshark closed the pipe.");
            }
            finally
            {
                // Nothing reads the queue any more; later frames are dropped by Write.
                _pipeQueue!.Writer.TryComplete();
            }
        }

        public void Write(MstpCapturedFrame f)
        {
            if (_file is null && _pipeQueue is null)
            {
                return;
            }

            var flags = PacketMarks.Inbound | f.Status switch
            {
                MstpFrameStatus.BadHeaderCrc or MstpFrameStatus.BadDataCrc => PacketMarks.CrcError,
                MstpFrameStatus.Truncated => PacketMarks.PacketTooShort,
                MstpFrameStatus.TooLong => PacketMarks.PacketTooLong,
                _ => PacketMarks.None,
            };
            var comment = f.IsValid ? null : f.Status + (f.Error is null ? "" : $": {f.Error}");
            var when = _clock.ToUtc(f.End);
            _file?.WritePacket(when, f.Raw, flags, comment);
            if (_pipeQueue is not null && _pipeTask is { IsCompleted: false } && !_pipeQueue.Writer.TryWrite(new PipePacket(when, f.Raw, flags, comment)))
            {
                Interlocked.Increment(ref _pipeDropped);
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (_file is not null)
            {
                await _file.DisposeAsync().ConfigureAwait(false);
            }

            if (_pipe is not null && _pipeQueue is not null && _pipeTask is not null)
            {
                // Let Wireshark take what is queued, but don't hang on a stalled reader.
                _pipeQueue.Writer.TryComplete();
                await _pipeTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                await _pipe.DisposeAsync().ConfigureAwait(false);
                await _pipeTask.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                if (Interlocked.Read(ref _pipeDropped) is > 0 and var dropped)
                {
                    Console.Error.WriteLine($"{dropped} frames were not sent to Wireshark because it was not keeping up.");
                }
            }
        }
    }
}
