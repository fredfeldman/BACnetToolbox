using System.CommandLine;
using System.Globalization;
using System.Net;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Protocol;
using BACnetToolbox.Scripting;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Cli;

/// <summary><c>bactb clone</c>, <c>emulate</c>, <c>diff</c>, <c>learn</c> and site runs (<c>sim --project</c>): device emulation (M6b).</summary>
internal static class EmulationCommands
{
    private static readonly CultureInfo Inv = CultureInfo.InvariantCulture;

    public static IEnumerable<Command> Build() => [Clone(), Emulate(), Diff(), Learn()];

    // ---- clone ----------------------------------------------------------------------------------

    private static Command Clone()
    {
        var device = new Argument<uint>("device") { Description = "Device instance to clone." };
        var output = new Option<string?>("--out", "-o") { Description = "Profile file to write (default device-<instance>.bacdev.json)." };
        var only = new Option<string?>("--only") { Description = "Clone only these objects (comma-separated, e.g. ai:1,av:3); the Device object is always cloned." };
        var noProbe = new Option<bool>("--no-probe") { Description = "Do not probe the errors for an unknown object, property and service." };
        var probeWrites = new Option<bool>("--probe-writes")
        {
            Description = "Find writable properties by writing each property's own value back to it. These are REAL WRITES: only on a device you may change, never on a live site without permission.",
        };
        var probeCov = new Option<bool>("--probe-cov")
        {
            Description = "Learn the COV limits (object types, indefinite and confirmed subscriptions, longest lifetime, how many fit) by subscribing. These are REAL SUBSCRIPTIONS (60 s, cancelled at once): only with permission.",
        };
        var covMax = new Option<int>("--cov-max") { Description = "Most subscriptions made while counting how many fit (with --probe-cov).", DefaultValueFactory = _ => 256 };
        var samples = new Option<int>("--latency-samples") { Description = "Extra reads made to measure reply times.", DefaultValueFactory = _ => 20 };
        var cmd = new Command("clone", "Clone a device into an editable .bacdev.json profile: every object and property in the device's order, errors exactly as given, I-Am settings, reply times. Read-only unless --probe-writes or --probe-cov.")
        {
            device, output, only, noProbe, probeWrites, probeCov, covMax, samples, Connection.Address, Connection.Dnet, Connection.Dadr,
        };
        AddGlobal(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            var instance = p.GetValue(device);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            var found = await client.ResolveAsync(instance, client.Options.ApduTimeout * 2, address, ct);
            var cloner = new DeviceCloner(client);
            var last = DateTime.MinValue;
            cloner.Progress += msg =>
            {
                if (DateTime.UtcNow - last > TimeSpan.FromSeconds(1))
                {
                    last = DateTime.UtcNow;
                    Console.Error.WriteLine($"  {msg}");
                }
            };
            var profile = await cloner.CloneAsync(found, new CloneOptions
            {
                ProbeErrors = !p.GetValue(noProbe),
                ProbeWrites = p.GetValue(probeWrites),
                ProbeCov = p.GetValue(probeCov),
                MaxCovProbe = p.GetValue(covMax),
                LatencySamples = p.GetValue(samples),
                Only = p.GetValue(only) is { } list ? list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(BacnetParse.ParseObject).ToHashSet() : null,
            }, ct);
            var path = p.GetValue(output) ?? $"device-{instance}{DeviceProfile.Extension}";
            profile.Save(path);
            var props = profile.Objects.Sum(o => o.Properties.Count);
            var errors = profile.Objects.Sum(o => o.Properties.Count(x => x.Error is not null));
            var raw = profile.Objects.Sum(o => o.Properties.Count(x => x.Raw is not null));
            Console.WriteLine($"Wrote {path}: device {instance} \"{profile.Name}\", {profile.Objects.Count} objects, {props} properties ({errors} errors, {raw} raw).");
            if (LatencySummary.Of(profile.Behaviour?.LatencyMs) is { } lat)
            {
                Console.WriteLine($"Reply time: {lat}.");
            }

            if (profile.Behaviour?.Cov is { } cov)
            {
                Console.WriteLine($"COV: {(cov.ObjectTypes is [] ? "no object types" : string.Join(", ", cov.ObjectTypes ?? []))}"
                    + $"; indefinite {(cov.Indefinite is null ? "accepted" : $"refused ({cov.Indefinite})")}"
                    + $"; confirmed {(cov.Confirmed is null ? "accepted" : $"refused ({cov.Confirmed})")}"
                    + (cov.MaxLifetime is { } ml ? $"; lifetime up to {ml} s" : "")
                    + (cov.MaxSubscriptions is { } ms ? (cov.Full is null ? $"; took all {ms} subscriptions tried" : $"; {ms} subscriptions free") : "") + ".");
            }

            foreach (var note in profile.Source?.Notes ?? [])
            {
                Console.WriteLine($"Note: {note}");
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- emulate --------------------------------------------------------------------------------

    private static Command Emulate()
    {
        var file = new Argument<string>("profile") { Description = "A .bacdev.json profile (from clone, learn or by hand)." };
        var replay = new Option<string?>("--replay") { Description = "Answer recorded requests with their recorded replies: first (others from the objects) or only." };
        var instance = new Option<uint?>("--instance") { Description = "Run under another instance number (to run beside the original)." };
        var name = new Option<string?>("--name") { Description = "Device object name (with --instance)." };
        var noLatency = new Option<bool>("--no-latency") { Description = "Reply at once instead of with the recorded reply times." };
        var duration = Durations.Until();
        var quiet = new Option<bool>("--quiet", "-q") { Description = "Do not log faults and restarts." };
        var cmd = new Command("emulate", "Run a device from a profile: same objects, properties, errors, services and reply times as the original. It answers on the network: do not run it on a live site without permission.")
        {
            file, replay, instance, name, noLatency, duration, quiet, AllowScripts,
        };
        AddGlobal(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var profile = DeviceProfile.Load(p.GetValue(file)!);
            if (p.GetValue(instance) is { } newInstance)
            {
                profile = profile.Renumber(newInstance, p.GetValue(name));
            }

            if (p.GetValue(noLatency) && profile.Behaviour is { } b)
            {
                b.LatencyMs = null;
            }

            var mode = p.GetValue(replay)?.ToLowerInvariant() switch
            {
                null => ReplayMode.Off,
                "first" => ReplayMode.First,
                "only" => ReplayMode.Only,
                var other => throw new FormatException($"--replay {other}: use first or only."),
            };
            if (mode != ReplayMode.Off && profile.Replay is not { Count: > 0 })
            {
                throw new FormatException("The profile has no recorded replies to replay (learn it from a capture).");
            }

            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } seconds)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(seconds));
            }

            IDatalinkPort port;
            if (p.GetValue(Connection.Mstp) is { } line)
            {
                var mstp = await Connection.OpenMstpAsync(p, line, null, ct);
                if (profile.Behaviour?.PostponeReplies == true)
                {
                    mstp.Faults = new MstpFaults { AlwaysPostpone = true };
                }

                port = mstp;
            }
            else
            {
                port = await Connection.OpenBipAsync(p, ct, simulator: true);
            }

            await using var sim = profile.CreateDevice(new NetworkLayer(port), mode);
            if (!p.GetValue(quiet))
            {
                sim.Log += msg => Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {msg}");
            }

            await sim.StartAsync(ct);
            await using var script = await StartScriptAsync(sim, profile, p.GetValue(AllowScripts));
            var lat = LatencySummary.Of(sim.Behaviour.LatencyMs);
            Console.Error.WriteLine($"Emulating device {profile.Device.Instance} \"{profile.Name}\" on {port.Name}: {sim.Objects.Count} objects"
                + (lat is null ? ", no reply delay" : $", reply time {lat}") + (mode == ReplayMode.Off ? "" : $", replaying {profile.Replay!.Count} recorded replies ({mode.ToString().ToLowerInvariant()})") + ".");
            Console.Error.WriteLine("Press Ctrl+C to stop.");
            await WaitAsync(() => $"{sim.RequestsReceived} requests", stop.Token);
            Console.WriteLine($"Served {sim.RequestsReceived} requests.");
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>Scripts run with the tool's rights, so a profile's script runs only when the user says so.</summary>
    internal static readonly Option<bool> AllowScripts = new("--allow-scripts")
    {
        Description = "Run the C# scripts of the profiles (they run with your rights: only for profiles you trust). Edits to a script file apply live.",
    };

    private static void Stamp(string msg) => Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {msg}");

    private static async Task<ProfileScript?> StartScriptAsync(SimulatedDevice device, DeviceProfile profile, bool allowed)
    {
        if (!profile.HasScript)
        {
            return null;
        }

        if (!allowed)
        {
            Stamp($"Device {device.Id.Instance} has a script ({profile.ScriptFile ?? "inline"}): not run. Scripts run with your rights; add --allow-scripts for a profile you trust.");
            return null;
        }

        return await ProfileScript.StartAsync(device, profile, Stamp);
    }

    // ---- diff -----------------------------------------------------------------------------------

    private static Command Diff()
    {
        var left = new Argument<string>("left") { Description = "Profile of the original (e.g. from clone)." };
        var right = new Argument<string>("right") { Description = "Profile to compare (e.g. a clone of the emulation)." };
        var ignorePv = new Option<bool>("--ignore-present-value") { Description = "Leave out Present_Value and what follows it (for inputs that move)." };
        var ignoreInstance = new Option<bool>("--ignore-instance") { Description = "The instance numbers differ on purpose (emulation run beside the original)." };
        var noLatency = new Option<bool>("--no-latency") { Description = "Do not compare reply times." };
        var cmd = new Command("diff", "Compare two device profiles side by side: I-Am settings, behaviour, objects, property order, values octet by octet, errors and reply times. Exit code 1 when they differ.")
        {
            left, right, ignorePv, ignoreInstance, noLatency,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(() =>
        {
            var a = DeviceProfile.Load(p.GetValue(left)!);
            var b = DeviceProfile.Load(p.GetValue(right)!);
            var diffs = ProfileDiff.Compare(a, b, new DiffOptions { IgnorePresentValue = p.GetValue(ignorePv), IgnoreInstance = p.GetValue(ignoreInstance), CompareLatency = !p.GetValue(noLatency) });
            Console.WriteLine($"{p.GetValue(left)}: device {a.Device.Instance}, {a.Objects.Count} objects, reply time {LatencySummary.Of(a.Behaviour?.LatencyMs)?.ToString() ?? "unknown"}");
            Console.WriteLine($"{p.GetValue(right)}: device {b.Device.Instance}, {b.Objects.Count} objects, reply time {LatencySummary.Of(b.Behaviour?.LatencyMs)?.ToString() ?? "unknown"}");
            if (diffs.Count == 0)
            {
                Console.WriteLine("No differences.");
                return Task.FromResult(Commands.Ok);
            }

            var rows = diffs.Select(d => (IReadOnlyList<string>)[d.Kind.ToString(), d.Where, d.Left, d.Right]).ToList();
            Formatting.Table(Console.Out, ["Difference", "Where", "Left", "Right"], rows);
            Console.WriteLine($"{diffs.Count} differences.");
            return Task.FromResult(Commands.DeviceError);
        }));
        return cmd;
    }

    // ---- learn ----------------------------------------------------------------------------------

    private static Command Learn()
    {
        var file = new Argument<string>("capture") { Description = "A .pcapng/.pcap capture: B/IP (Ethernet, raw IP, Linux cooked), BACnet/Ethernet or MS/TP." };
        var output = new Option<string>("--out", "-o") { Description = "Folder for the learned profiles (one device-<instance>.bacdev.json each).", DefaultValueFactory = _ => "." };
        var device = new Option<uint[]>("--device") { Description = "Only these device instances (repeatable).", AllowMultipleArgumentsPerToken = true };
        var cmd = new Command("learn", "Learn device profiles from a capture: values, errors, writable properties and reply times the traffic shows, and every request/reply pair for replay (bactb emulate --replay).")
        {
            file, output, device,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(() =>
        {
            var path = p.GetValue(file)!;
            var learner = new CaptureLearner();
            foreach (var packet in CaptureReader.Read(path))
            {
                learner.Add(packet.TimestampUtc, packet.LinkType, packet.Data);
            }

            var wanted = p.GetValue(device) is { Length: > 0 } d ? d.ToHashSet() : null;
            var folder = p.GetValue(output)!;
            Directory.CreateDirectory(folder);
            var profiles = learner.Profiles(Path.GetFileName(path)).Where(x => wanted is null || wanted.Contains(x.Device.Instance)).ToList();
            var s = learner.Summary();
            Console.WriteLine($"{s.Frames} frames, {s.BacnetFrames} BACnet, {s.Requests} confirmed requests, {s.Replies} replies ({s.SegmentedReassembled} segmented), {s.Unanswered} unanswered.");
            foreach (var profile in profiles)
            {
                var target = Path.Combine(folder, $"device-{profile.Device.Instance}{DeviceProfile.Extension}");
                profile.Save(target);
                var complete = profile.Objects.Count(o => o.Partial != true);
                Console.WriteLine($"Wrote {target}: {profile.Objects.Count} objects ({complete} complete), {profile.Objects.Sum(o => o.Properties.Count)} properties, {profile.Replay?.Count ?? 0} replies for replay"
                    + (LatencySummary.Of(profile.Behaviour?.LatencyMs) is { } lat ? $", reply time {lat}" : "") + (profile.Behaviour?.PostponeReplies == true ? ", uses Reply-Postponed" : "") + ".");
            }

            foreach (var note in s.Notes.Take(20))
            {
                Console.WriteLine($"Note: {note}");
            }

            return Task.FromResult(profiles.Count > 0 ? Commands.Ok : Commands.NoResponse);
        }));
        return cmd;
    }

    // ---- site -----------------------------------------------------------------------------------

    /// <summary><c>bactb sim --project site.json</c>: every router, network and device of an emulated site, headless.</summary>
    public static async Task<int> RunSiteAsync(ParseResult p, string path, double? seconds, bool quiet, CancellationToken ct)
    {
        var allowScripts = p.GetValue(AllowScripts);
        var scripts = new List<ProfileScript>();
        var site = SiteProject.Load(path);
        var folder = Path.GetDirectoryName(Path.GetFullPath(path))!;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        if (seconds is { } s)
        {
            stop.CancelAfter(TimeSpan.FromSeconds(s));
        }

        var local = p.GetValue(Connection.Interface) is { } ip ? IPAddress.Parse(ip) : IPAddress.Loopback;
        if (p.GetValue(Connection.Interface) is null)
        {
            Console.Error.WriteLine("No --interface: the site serves 127.0.0.1 (this PC) only. Add -i <address> to serve a network.");
        }

        await using var runner = await SiteRunner.StartAsync(site, folder, async (udp, token) =>
        {
            // A BBMD needs its port to itself: peers and foreign devices send to its own address.
            var bbmd = site.Routers.Any(r => r.Port == udp && r.Bbmd is not null);
            var port = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = local, Port = udp, ReuseAddress = !bbmd && !p.GetValue(Connection.Exclusive) }, token);
            return (IDatalinkPort)port;
        }, ReplayMode.Off, quiet ? null : Stamp, async (device, profile) =>
        {
            if (await StartScriptAsync(device, profile, allowScripts) is { } script)
            {
                scripts.Add(script);
            }
        }, ct);

        Console.Error.WriteLine($"Site \"{site.Name ?? Path.GetFileName(path)}\": {runner.Devices.Count} devices behind {runner.Routers.Count} routers" + (runner.Bbmds.Count > 0 ? $", {runner.Bbmds.Count} BBMDs" : "") + $", started in {runner.StartTime.TotalSeconds:0.0} s. Press Ctrl+C to stop.");
        await WaitAsync(() => string.Create(Inv, $"{runner.RequestsReceived} requests, {runner.Routers.Sum(r => r.Forwarded)} forwarded")
            + (runner.Bbmds.Count == 0 ? "" : string.Create(Inv, $", BBMDs: {runner.Bbmds.Sum(b => b.Fdt.Count)} foreign devices, {runner.Bbmds.Sum(b => b.Forwarded)} broadcasts forwarded")), stop.Token);
        Console.WriteLine($"Served {runner.RequestsReceived} requests; routers forwarded {runner.Routers.Sum(r => r.Forwarded)} messages.");
        foreach (var script in scripts)
        {
            await script.DisposeAsync();
        }

        return Commands.Ok;
    }

    private static async Task WaitAsync(Func<string> status, CancellationToken stop)
    {
        var last = "";
        try
        {
            while (!stop.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(10), stop);
                var now = status();
                if (now != last)
                {
                    last = now;
                    Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss} {now}");
                }
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }

    private static void AddGlobal(Command cmd)
    {
        foreach (var o in Connection.Global)
        {
            cmd.Add(o);
        }
    }
}
