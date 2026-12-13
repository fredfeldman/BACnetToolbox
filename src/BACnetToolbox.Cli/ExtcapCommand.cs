using System.CommandLine;
using System.Globalization;
using System.IO.Pipes;
using System.Reflection;
using System.Text;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Cli;

/// <summary>
/// <c>bactb extcap</c>: the Wireshark extcap protocol, so MS/TP ports appear in Wireshark's interface list
/// ("BACnet MS/TP on COM7") and capture straight into it. Wireshark runs this through the launcher that
/// <c>bactb mstp extcap-install</c> puts in its extcap folder.
/// </summary>
internal static class ExtcapCommand
{
    public const string InterfacePrefix = "bactb-mstp-";
    public const string SimulatedInterface = InterfacePrefix + "sim";
    public const string LauncherName = "bactb-mstp";

    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
    private static readonly int[] Rates = [9600, 19200, 38400, 57600, 76800, 115200];

    public static Command Build()
    {
        var interfaces = new Option<bool>("--extcap-interfaces") { Description = "List the interfaces." };
        var version = new Option<string?>("--extcap-version") { Description = "Wireshark's version (ignored)." };
        var iface = new Option<string?>("--extcap-interface") { Description = "Interface to work on." };
        var dlts = new Option<bool>("--extcap-dlts") { Description = "List the link types of --extcap-interface." };
        var config = new Option<bool>("--extcap-config") { Description = "List the options of --extcap-interface." };
        var capture = new Option<bool>("--capture") { Description = "Capture from --extcap-interface into --fifo." };
        var fifo = new Option<string?>("--fifo") { Description = "Pipe or FIFO Wireshark reads the capture from." };
        var filter = new Option<string?>("--extcap-capture-filter") { Description = "Capture filter (not supported; ignored)." };
        var baud = new Option<string>("--baud") { DefaultValueFactory = _ => "auto", Description = "Baud rate, or auto." };
        var raw = new Option<string?>("--raw") { Description = "Also log raw line octets to this .bactbraw file." };
        var masters = new Option<string>("--masters") { DefaultValueFactory = _ => "1,2,3,5", Description = "Simulated bus: master MACs." };
        var duplicate = new Option<string?>("--duplicate") { Description = "Simulated bus: two devices share this MAC." };
        var noisy = new Option<string?>("--noisy") { Description = "Simulated bus: this node's frames get bit errors." };
        var flaky = new Option<string?>("--flaky") { Description = "Simulated bus: this master misses tokens." };
        var cmd = new Command("extcap", "Wireshark extcap interface for MS/TP capture (Wireshark runs this; install it with 'bactb mstp extcap-install').")
        {
            interfaces, version, iface, dlts, config, capture, fifo, filter, baud, raw, masters, duplicate, noisy, flaky,
        };

        // Wireshark adds options of its own (--extcap-control-in/out, --debug, …) that we don't use.
        cmd.TreatUnmatchedTokensAsErrors = false;
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            if (p.GetValue(interfaces))
            {
                Console.Out.Write(Interfaces());
                return Commands.Ok;
            }

            var name = p.GetValue(iface);
            var port = name is not null && name.StartsWith(InterfacePrefix, StringComparison.Ordinal) ? name[InterfacePrefix.Length..] : null;
            if (port is null)
            {
                throw new ArgumentException($"Unknown or missing --extcap-interface '{name}'.");
            }

            if (p.GetValue(dlts))
            {
                Console.Out.Write($"dlt {{number={LinkTypesMsTp}}}{{name=BACnet MS/TP}}{{display=BACnet MS/TP}}\n");
                return Commands.Ok;
            }

            if (p.GetValue(config))
            {
                Console.Out.Write(Config(name == SimulatedInterface));
                return Commands.Ok;
            }

            if (!p.GetValue(capture))
            {
                throw new ArgumentException("Nothing to do: give --extcap-interfaces, --extcap-dlts, --extcap-config or --capture.");
            }

            var fifoPath = p.GetValue(fifo) ?? throw new ArgumentException("--capture needs --fifo.");
            var simulation = new MstpTrafficOptions
            {
                Masters = ParseMacs(p.GetValue(masters)),
                DuplicateMac = ParseMac(p.GetValue(duplicate)),
                NoisyNode = ParseMac(p.GetValue(noisy)),
                FlakyNode = ParseMac(p.GetValue(flaky)),
                Seed = Environment.TickCount,
            };
            await using var source = await MstpCommands.OpenSourceAsync(port, p.GetValue(baud)!, TimeSpan.FromSeconds(3), ct, simulation);
            if (source is null)
            {
                Console.Error.WriteLine($"No baud rate decoded as MS/TP on {port}. Check the wiring (A/B may be swapped) and that the bus is running, or choose a rate.");
                return Commands.NoResponse;
            }

            var clock = new CaptureClock();
            await using var stream = OpenFifo(fifoPath);
            await using var output = new MstpCommands.CaptureOutputs(null, null, name!, source.BaudRate, clock, stream);
            try
            {
                await MstpCommands.RunCaptureAsync(source, output, p.GetValue(raw), clock, printFrames: false, ct);
            }
            catch (IOException)
            {
                // Wireshark stopped the capture and closed its end of the FIFO: a normal end.
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    private const int LinkTypesMsTp = 165;

    /// <summary>The <c>--extcap-interfaces</c> answer: one interface per serial port, plus the simulated bus.</summary>
    internal static string Interfaces()
    {
        var sb = new StringBuilder();
        var version = typeof(ExtcapCommand).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.0.0";
        sb.Append(Inv, $"extcap {{version={version}}}{{display=BACnet Tool Box MS/TP capture}}\n");
        foreach (var port in SerialOctetSource.PortNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            sb.Append(Inv, $"interface {{value={InterfacePrefix}{port}}}{{display=BACnet MS/TP on {port} (listen-only)}}\n");
        }

        sb.Append(Inv, $"interface {{value={SimulatedInterface}}}{{display=BACnet MS/TP simulated bus (BACnet Tool Box)}}\n");
        return sb.ToString();
    }

    /// <summary>The <c>--extcap-config</c> answer: the options Wireshark shows in the interface's settings dialog.</summary>
    internal static string Config(bool simulated)
    {
        var sb = new StringBuilder();
        sb.Append("arg {number=0}{call=--baud}{display=Baud rate}{type=selector}{tooltip=Line speed of the trunk. Auto-detect listens 3 s at each standard rate.}\n");
        if (!simulated)
        {
            sb.Append("value {arg=0}{value=auto}{display=Auto-detect}{default=true}\n");
        }

        foreach (var rate in Rates)
        {
            sb.Append(Inv, $"value {{arg=0}}{{value={rate}}}{{display={rate}}}{{default={(simulated && rate == 38400 ? "true" : "false")}}}\n");
        }

        if (simulated)
        {
            sb.Append("arg {number=1}{call=--masters}{display=Masters}{type=string}{default=1,2,3,5}{tooltip=MAC addresses of the simulated masters, comma separated}\n");
            sb.Append("arg {number=2}{call=--duplicate}{display=Fault: duplicate MAC}{type=string}{tooltip=Two devices share this MAC (empty for none)}{group=Faults}\n");
            sb.Append("arg {number=3}{call=--noisy}{display=Fault: noisy node}{type=string}{tooltip=Frames from this node get bit errors (empty for none)}{group=Faults}\n");
            sb.Append("arg {number=4}{call=--flaky}{display=Fault: flaky master}{type=string}{tooltip=This master misses tokens and drops out (empty for none)}{group=Faults}\n");
        }
        else
        {
            sb.Append("arg {number=1}{call=--raw}{display=Raw octet log}{type=fileselect}{mustexist=false}{tooltip=Optional: also save every line octet, noise included, to a .bactbraw file for 'bactb mstp analyze'}\n");
        }

        return sb.ToString();
    }

    /// <summary>Open the FIFO Wireshark created: a named pipe on Windows, a FIFO file elsewhere.</summary>
    private static Stream OpenFifo(string path)
    {
        const string PipePrefix = @"\\.\pipe\";
        if (path.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase))
        {
            var pipe = new NamedPipeClientStream(".", path[PipePrefix.Length..], PipeDirection.Out);
            pipe.Connect(TimeSpan.FromSeconds(10));
            return pipe;
        }

        return new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite);
    }

    private static byte[] ParseMacs(string? text) =>
        (text ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(s => byte.Parse(s, Inv)).ToArray();

    private static byte? ParseMac(string? text) => string.IsNullOrWhiteSpace(text) ? null : byte.Parse(text.Trim(), Inv);

    // ---- install -------------------------------------------------------------------------------

    /// <summary><c>bactb mstp extcap-install</c>: put a launcher for <c>bactb extcap</c> in Wireshark's personal extcap folder.</summary>
    public static Command Install()
    {
        var dir = new Option<string?>("--dir") { Description = "Extcap folder (default: Wireshark's personal extcap folder)." };
        var remove = new Option<bool>("--uninstall") { Description = "Remove the launcher instead." };
        var cmd = new Command("extcap-install", "Make MS/TP ports appear in Wireshark's interface list (installs a small launcher in Wireshark's personal extcap folder).") { dir, remove };
        cmd.SetAction((p, ct) => Commands.RunAsync(() =>
        {
            var folder = p.GetValue(dir) ?? PersonalExtcapFolder();
            var path = Path.Combine(folder, OperatingSystem.IsWindows() ? LauncherName + ".cmd" : LauncherName);
            if (p.GetValue(remove))
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                    Console.WriteLine($"Removed {path}. Restart Wireshark.");
                }
                else
                {
                    Console.WriteLine($"Nothing to remove: {path} does not exist.");
                }

                return Task.FromResult(Commands.Ok);
            }

            Directory.CreateDirectory(folder);
            File.WriteAllText(path, Launcher(), new UTF8Encoding(false));
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute | UnixFileMode.GroupRead | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
            }

            Console.WriteLine($"Installed {path}.");
            Console.WriteLine("Restart Wireshark (or press F5 in its interface list): MS/TP ports show as 'BACnet MS/TP on …', plus a simulated bus.");
            Console.WriteLine("The launcher runs this copy of bactb; run extcap-install again if you move it.");
            return Task.FromResult(Commands.Ok);
        }));
        return cmd;
    }

    /// <summary>Wireshark's personal extcap folder: under its config folder on Windows, ~/.local/lib/wireshark/extcap elsewhere.</summary>
    internal static string PersonalExtcapFolder()
    {
        if (OperatingSystem.IsWindows())
        {
            var config = Environment.GetEnvironmentVariable("WIRESHARK_CONFIG_DIR") is { Length: > 0 } custom
                ? custom
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Wireshark");
            return Path.Combine(config, "extcap");
        }

        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".local", "lib", "wireshark", "extcap");
    }

    /// <summary>A script that runs this bactb (apphost, or dotnet + dll) with "extcap" and Wireshark's arguments.</summary>
    internal static string Launcher()
    {
        var process = Environment.ProcessPath ?? throw new InvalidOperationException("Cannot tell where bactb is installed.");
        var dll = typeof(ExtcapCommand).Assembly.Location;
        var viaDotnet = Path.GetFileNameWithoutExtension(process).Equals("dotnet", StringComparison.OrdinalIgnoreCase);
        if (OperatingSystem.IsWindows())
        {
            var target = viaDotnet ? $"\"{process}\" \"{dll}\"" : $"\"{process}\"";
            return $"@echo off\r\nrem BACnet Tool Box MS/TP extcap for Wireshark (bactb mstp extcap-install).\r\n{target} extcap %*\r\n";
        }

        var unixTarget = viaDotnet ? $"'{process}' '{dll}'" : $"'{process}'";
        return $"#!/bin/sh\n# BACnet Tool Box MS/TP extcap for Wireshark (bactb mstp extcap-install).\nexec {unixTarget} extcap \"$@\"\n";
    }
}
