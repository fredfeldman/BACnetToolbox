using System.Globalization;
using BACnetToolbox.Agent;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;

// bactb-agent: the remote MS/TP agent. Commands: init, run (default), fingerprint.
var command = args.Length > 0 && !args[0].StartsWith('-') ? args[0] : "run";
string Option(string name, string fallback)
{
    var i = Array.IndexOf(args, name);
    return i >= 0 && i + 1 < args.Length ? args[i + 1] : fallback;
}

var configPath = Option("--config", OperatingSystem.IsLinux() ? "/etc/bactb-agent/agent.json" : "agent.json");
try
{
    switch (command)
    {
        case "init":
            return Init(configPath, Option("--line", "/dev/ttyAMA0"), int.Parse(Option("--baud", "38400"), CultureInfo.InvariantCulture), args.Contains("--force"));
        case "fingerprint":
            using (var cert = AgentConfig.Load(configPath).LoadCertificate())
            {
                Console.WriteLine(AgentConnection.FingerprintOf(cert));
            }

            return 0;
        case "run":
            return await RunAsync(AgentConfig.Load(configPath));
        default:
            Console.Error.WriteLine("""
                bactb-agent: remote MS/TP agent of BACnet Tool Box.
                  bactb-agent init [--config agent.json] [--line /dev/ttyAMA0] [--baud 38400] [--force]
                      Write a configuration with a new token and TLS certificate; print both for the app.
                  bactb-agent run [--config agent.json]
                      Serve the line (passive by default; active mode only if "active": {"allowed": true};
                      add "lowImpact": true to keep the agent's node out of the token ring while idle).
                  bactb-agent fingerprint [--config agent.json]
                """);
            return 3;
    }
}
catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or System.Text.Json.JsonException or FormatException)
{
    Console.Error.WriteLine(ex.Message);
    return 3;
}

static int Init(string path, string line, int baud, bool force)
{
    if (File.Exists(path) && !force)
    {
        Console.Error.WriteLine($"{path} exists; pass --force to replace it (clients will need the new token and fingerprint).");
        return 3;
    }

    var dir = Path.GetDirectoryName(Path.GetFullPath(path))!;
    Directory.CreateDirectory(dir);
    var config = new AgentConfig { Line = line, Baud = baud, Token = AgentConfig.NewToken() };
    var pfx = Path.Combine(dir, config.Certificate);
    File.WriteAllBytes(pfx, AgentConfig.NewCertificate(config.Name));
    config.Save(path);
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(pfx, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    using var cert = (config with { BaseDirectory = dir }).LoadCertificate();
    Console.WriteLine($"Wrote {path} and {pfx}.");
    Console.WriteLine($"Token:       {config.Token}");
    Console.WriteLine($"Fingerprint: {AgentConnection.FingerprintOf(cert)}");
    Console.WriteLine("Give both to the app: bactb mstp capture agent://<this-host> --agent-token <token> --fingerprint <fingerprint>");
    return 0;
}

static async Task<int> RunAsync(AgentConfig config)
{
    IOctetSource line;
    if (config.Line.Equals("sim", StringComparison.OrdinalIgnoreCase))
    {
        line = new SimulatedOctetSource(new MstpTrafficOptions { BaudRate = config.Baud, Duration = Timeout.InfiniteTimeSpan, Seed = Environment.TickCount });
    }
    else if (OperatingSystem.IsLinux())
    {
        line = LinuxSerialLine.Open(config.Line, config.Baud, writable: config.Active.Allowed, config.Rs485, TimeSpan.FromMicroseconds(config.RxLatencyUs));
    }
    else
    {
        // Windows/macOS: for trying the agent out with a USB adapter; timestamps are only as good as the driver's.
        line = config.Active.Allowed ? SerialOctetLine.Open(config.Line, config.Baud) : SerialOctetSource.Open(config.Line, config.Baud);
    }

    using var cert = config.LoadCertificate();
    await using var server = new AgentServer(config, line, cert);
    server.Log += m => Console.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {m}");
    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        stop.Cancel();
    };
    AppDomain.CurrentDomain.ProcessExit += (_, _) => stop.Cancel();
    server.Start();
    try
    {
        await Task.Delay(Timeout.Infinite, stop.Token);
    }
    catch (OperationCanceledException)
    {
    }

    return 0;
}
