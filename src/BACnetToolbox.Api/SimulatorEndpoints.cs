using System.Globalization;
using System.Net;
using System.Text.Json;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Simulated devices and emulated sites started through the API (M17, PLAN §3.20): what <c>bactb sim</c>,
/// <c>bactb emulate</c> and <c>bactb sim --project</c> do, owned by the API and stopped with it. On loopback nothing
/// leaves the PC, so the read level is enough; on any other interface they answer the network, so starting, changing
/// and stopping them is device control. Profile scripts never run here: a script runs with the tool's rights.
/// </summary>
internal static class SimulatorEndpoints
{
    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var sims = server.Simulators;

        api.MapGet("/simulators", () => sims.All().Select(s => s.View()));

        api.MapGet("/simulators/{id}", (string id) => sims.Get(id).View(withLog: true));

        api.MapGet("/simulators/{id}/profile", (string id) => Results.Text(sims.Get(id).ProfileJson(), "application/json"));

        api.MapPost("/simulators", async (SimulatorRequest? body, HttpContext ctx) =>
        {
            body ??= new SimulatorRequest();
            var at = Interface(body.Interface);
            var level = LevelFor(at);
            var plan = server.Prepare(ctx, level, $"start a simulated device on {at}", () => Plan(body));
            var port = Port(body.Port);
            var action = $"start {plan.Kind} {plan.Instance} \"{plan.Name}\" on {at}:{(port == 0 ? "a free port" : port.ToString(CultureInfo.InvariantCulture))}, {plan.Objects} objects"
                + (plan.Rules.Count > 0 ? $", faults: {string.Join("; ", plan.Rules)}" : "") + (plan.IpFaults.Any ? $", B/IP faults: {plan.IpFaults}" : "")
                + (level == ApiLevel.DeviceControl ? " (it answers devices and BMS front ends on that network)" : "");
            var sim = await server.ChangeAsync(ctx, level, action, body.Confirm, () => sims.StartAsync(plan, at, port, level, ApiServer.ClientName(ctx)));
            return Results.Created($"{ApiServer.BasePath}/simulators/{sim.Id}", sim.View());
        });

        api.MapPut("/simulators/{id}/faults", async (string id, SimulatorFaultsRequest body, HttpContext ctx) =>
        {
            var sim = sims.Get(id);
            var (rules, ip, iamSegmentation) = server.Prepare(ctx, sim.Level, $"change the faults of {id}", () =>
                (body.Faults?.Select(FaultRule.Parse).ToList(), body.IpFaults is null ? null : BipFaults.Parse([body.IpFaults]),
                 body.IamSegmentation is { } s ? (Segmentation?)BacnetParse.ParseEnum<Segmentation>(s) : null));
            var changes = new List<string>();
            if (rules is not null)
            {
                changes.Add(rules.Count == 0 ? "no request faults" : $"faults: {string.Join("; ", rules)}");
            }

            if (ip is not null)
            {
                changes.Add($"B/IP faults: {ip}");
            }

            if (body.Offline is { } off)
            {
                changes.Add(off ? "off line" : "on line");
            }

            if (body.IamMaxApdu is { } m)
            {
                changes.Add(m == 0 ? "I-Am Max_APDU real" : $"I-Am Max_APDU {m}");
            }

            if (body.IamSegmentation is not null)
            {
                changes.Add($"I-Am segmentation {body.IamSegmentation}");
            }

            if (changes.Count == 0)
            {
                throw new ArgumentException("Nothing to change: give faults, ipFaults, offline, iamMaxApdu or iamSegmentation.");
            }

            await server.ChangeAsync(ctx, sim.Level, $"set {id} (device {sim.Instance}): {string.Join(", ", changes)}", body.Confirm, () =>
            {
                sim.SetFaults(rules, ip, body.Offline, body.IamMaxApdu, iamSegmentation, body.IamSegmentation is not null);
                return Task.FromResult(true);
            });
            return Results.Ok(sim.View());
        });

        api.MapPut("/simulators/{id}/objects/{obj}/properties/{property}", async (string id, string obj, string property, SimulatorValueRequest body, HttpContext ctx) =>
        {
            var sim = sims.Get(id);
            return Results.Ok(await SetValueAsync(server, ctx, sim.Device, sim.Level, $"{id} (device {sim.Instance})", obj, property, body));
        });

        api.MapDelete("/simulators/{id}", async (string id, bool? confirm, HttpContext ctx) =>
        {
            var sim = sims.Get(id);
            await server.ChangeAsync(ctx, sim.Level, $"stop {id} (device {sim.Instance} on {sim.Address})", confirm == true, async () =>
            {
                await sims.StopAsync(id).ConfigureAwait(false);
                return true;
            });
            return Results.Ok(sim.View());
        });

        api.MapGet("/sites", () => sims.Sites().Select(s => s.View()));

        api.MapGet("/sites/{id}", (string id) => sims.Site(id).View(withLog: true));

        api.MapPost("/sites", async (SiteRequest? body, HttpContext ctx) =>
        {
            body ??= new SiteRequest();
            var at = Interface(body.Interface);
            var level = LevelFor(at);
            var (site, profiles) = server.Prepare(ctx, level, $"start an emulated site on {at}", () => Site(body));
            var action = $"start emulated site \"{site.Name ?? "site"}\" on {at}: {site.DeviceCount} devices behind {site.Routers.Count} router(s) on UDP {string.Join(", ", site.Routers.Select(r => r.Port == 0 ? "a free port" : r.Port.ToString(CultureInfo.InvariantCulture)))}"
                + (site.Routers.Any(r => r.Bbmd is not null) ? ", with BBMDs" : "")
                + (level == ApiLevel.DeviceControl ? " (they answer devices and BMS front ends on that network)" : "");
            var running = await server.ChangeAsync(ctx, level, action, body.Confirm, () => sims.StartSiteAsync(site, profiles, at, level, ApiServer.ClientName(ctx)));
            return Results.Created($"{ApiServer.BasePath}/sites/{running.Id}", running.View());
        });

        api.MapPut("/sites/{id}/devices/{instance}/objects/{obj}/properties/{property}", async (string id, uint instance, string obj, string property, SimulatorValueRequest body, HttpContext ctx) =>
        {
            var site = sims.Site(id);
            var device = site.Runner.Devices.FirstOrDefault(d => d.Device.Id.Instance == instance) ?? throw new KeyNotFoundException($"{id} has no device {instance}.");
            return Results.Ok(await SetValueAsync(server, ctx, device, site.Level, $"device {instance} of {id}", obj, property, body));
        });

        api.MapDelete("/sites/{id}", async (string id, bool? confirm, HttpContext ctx) =>
        {
            var site = sims.Site(id);
            await server.ChangeAsync(ctx, site.Level, $"stop {id} (\"{site.Name}\", {site.Runner.Devices.Count} devices)", confirm == true, async () =>
            {
                await sims.StopSiteAsync(id).ConfigureAwait(false);
                return true;
            });
            return Results.Ok(site.View());
        });
    }

    private static ApiLevel LevelFor(IPAddress at) => IPAddress.IsLoopback(at) ? ApiLevel.Read : ApiLevel.DeviceControl;

    private static int Port(int? port) => port is null or (>= 0 and <= 65535) ? port ?? 0 : throw new ArgumentException("port is 0 (a free one) to 65535.");

    /// <summary>Set a property inside a simulated device, as its own program would; present-value stops its function.</summary>
    private static async Task<PropertyView> SetValueAsync(ApiServer server, HttpContext ctx, SimulatedDevice device, ApiLevel level, string where, string obj, string property, SimulatorValueRequest body)
    {
        var (oid, pid, value) = server.Prepare(ctx, level, $"set a value in {where}", () =>
        {
            var oid = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
            var pid = BacnetParse.ParseProperty(Uri.UnescapeDataString(property));
            if (device.Find(oid) is null)
            {
                throw new KeyNotFoundException($"{where} has no object {oid}.");
            }

            var (text, type) = ChangeEndpoints.ValueText(body.Value, body.Type);
            return (oid, pid, BacnetParse.ParseValue(text, type, oid, pid));
        });
        await server.ChangeAsync(ctx, level, $"set {oid} {BacnetNames.Of(pid)} = {value} inside {where}", body.Confirm, () =>
        {
            if (pid == PropertyIdentifier.PresentValue)
            {
                device.SetFunction(oid, null);
            }

            device.SetProperty(oid, pid, [value]);
            return Task.FromResult(true);
        });
        var (read, error) = device.ReadValue(oid, pid);
        return new PropertyView(BacnetNames.Of(pid), null, read?.Select(v => ApiJson.Value(oid, pid, v)).ToList(), error is null ? null : new BacnetErrorView(BacnetNames.Of(error.Class), BacnetNames.Of(error.Code)));
    }

    /// <summary>The interface, always named: one IPv4 address of this PC (127.0.0.1 for this PC only).</summary>
    private static IPAddress Interface(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            throw new ArgumentException("Name the interface: \"interface\": \"127.0.0.1\" for this PC only, or one of GET /networks (that needs device control).");
        }

        if (!IPAddress.TryParse(text.Trim(), out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
        {
            throw new ArgumentException($"interface {text}: give one IPv4 address of this PC, e.g. 127.0.0.1.");
        }

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.Broadcast))
        {
            throw new ArgumentException("interface: name one address, not all of them.");
        }

        return ip;
    }

    private static DeviceProfile Emulation(JsonElement json, string what)
    {
        if (json.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException($"{what} is a device profile's JSON object (.bacdev.json from bactb clone or learn).");
        }

        DeviceProfile profile;
        try
        {
            profile = DeviceProfile.Parse(json.GetRawText());
        }
        catch (InvalidDataException ex)
        {
            throw new FormatException($"{what}: {ex.Message}");
        }

        // A script runs with the tool's rights; a script file is a path on this PC.
        if (profile.HasScript)
        {
            throw new ArgumentException($"{what} has a script (script or scriptFile). Scripts never run through the API; use bactb emulate --allow-scripts on this PC, or remove it.");
        }

        if (profile.Objects.Count > ApiSimulators.MaxObjects)
        {
            throw new ArgumentException($"{what}: at most {ApiSimulators.MaxObjects} objects ({profile.Objects.Count} given).");
        }

        return profile;
    }

    private static SimPlan Plan(SimulatorRequest body)
    {
        var given = new[] { body.Profile is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) }, body.Emulation is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) }, !string.IsNullOrWhiteSpace(body.Objects) }.Count(g => g);
        if (given > 1)
        {
            throw new ArgumentException("Give one of objects (e.g. \"ai:2,av:1\"), profile (bactb sim --save) or emulation (a .bacdev.json device profile).");
        }

        if (body.Instance is { } i && i >= ObjectIdentifier.MaxInstance)
        {
            throw new ArgumentException($"instance is 0 to {ObjectIdentifier.MaxInstance - 1}.");
        }

        var extra = (body.Faults ?? []).Select(FaultRule.Parse).ToList();
        var ipFaults = BipFaults.Parse(body.IpFaults is { } f ? [f] : []);
        return body.Emulation is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) } e ? EmulationPlan(body, Emulation(e, "emulation"), extra, ipFaults) : SimulatorPlan(body, extra, ipFaults);
    }

    private static SimPlan EmulationPlan(SimulatorRequest body, DeviceProfile profile, List<FaultRule> extra, BipFaults ipFaults)
    {
        if (body.Unconfigured || body.Serial is not null || body.Password is not null || body.MaxApdu is not null || body.Segmentation is not null || body.AllowDeleteAll)
        {
            throw new ArgumentException("An emulation answers as its profile does: unconfigured, serial, password, maxApdu, segmentation and allowDeleteAll are for simulators.");
        }

        var replay = body.Replay?.Trim().ToLowerInvariant() switch
        {
            null or "" or "off" => ReplayMode.Off,
            "first" => ReplayMode.First,
            "only" => ReplayMode.Only,
            var other => throw new ArgumentException($"replay {other}: off, first or only."),
        };
        if (replay != ReplayMode.Off && profile.Replay is not { Count: > 0 })
        {
            throw new ArgumentException("The profile has no recorded replies to replay (learn it from a capture).");
        }

        if (body.Instance is { } instance)
        {
            profile = profile.Renumber(instance, body.Name);
        }

        if (body.NoLatency && profile.Behaviour is { } b)
        {
            b.LatencyMs = null;
        }

        _ = profile.Faults?.Select(FaultRule.Parse).ToList();
        var toAsker = body.IamToAsker ?? true;
        return new SimPlan("emulated device", profile.Device.Instance, profile.Name ?? "Emulated device", profile.Objects.Count, extra, ipFaults,
            n => profile.CreateDevice(n, replay, adjust: o => o with { IAmToAsker = toAsker }),
            (instance, faults, ip) =>
            {
                var copy = profile.Copy();
                copy.Faults = [.. faults];
                return copy.ToJson();
            });
    }

    private static SimPlan SimulatorPlan(SimulatorRequest body, List<FaultRule> extra, BipFaults ipFaults)
    {
        if (body.Replay is not null || body.NoLatency)
        {
            throw new ArgumentException("replay and noLatency are for emulation profiles.");
        }

        var spec = body.Profile is { ValueKind: JsonValueKind.Object } profile
            ? profile.Deserialize<SimProfile>(SimProfile.Json) ?? throw new ArgumentException("profile is empty.")
            : body.Profile is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) }
                ? throw new ArgumentException("profile is a simulator profile's JSON object (bactb sim --save writes one).")
                : SimProfile.FromCounts(string.IsNullOrWhiteSpace(body.Objects) ? ApiSimulators.DefaultObjects : body.Objects, new SimDeviceOptions());
        var device = spec.Device with
        {
            Instance = body.Instance ?? spec.Device.Instance,
            Name = body.Name ?? spec.Device.Name,
            Password = body.Password ?? spec.Device.Password,
            IAmToAsker = body.IamToAsker ?? true,
            MaxApduAccepted = body.MaxApdu ?? spec.Device.MaxApduAccepted,
            Segmentation = body.Segmentation is { } s ? BacnetParse.ParseEnum<Segmentation>(s) : spec.Device.Segmentation,
            Unconfigured = body.Unconfigured || spec.Device.Unconfigured,
            SerialNumber = body.Serial ?? spec.Device.SerialNumber,
            AllowDeleteAll = body.AllowDeleteAll || spec.Device.AllowDeleteAll,
        };
        if (device.Instance >= ObjectIdentifier.MaxInstance)
        {
            throw new ArgumentException($"instance is 0 to {ObjectIdentifier.MaxInstance - 1}.");
        }

        if (device.MaxApduAccepted is < 50 or > 1476)
        {
            throw new ArgumentException("maxApdu is 50 to 1476 on B/IP.");
        }

        if (spec.Objects.Count > ApiSimulators.MaxObjects)
        {
            throw new ArgumentException($"At most {ApiSimulators.MaxObjects} objects in a simulator ({spec.Objects.Count} given).");
        }

        spec = spec with { Device = device, MstpFaults = null };
        var (_, own) = spec.Build();
        var ip = BipFaults.Parse(new[] { spec.IpFaults, body.IpFaults }.Where(x => !string.IsNullOrWhiteSpace(x)).Cast<string>());
        return new SimPlan("simulated device", device.Instance, device.Name, spec.Objects.Count + 1, [.. own, .. extra], ip,
            n =>
            {
                var (objects, _) = spec.Build();
                return new SimulatedDevice(n, spec.Device, objects);
            },
            (instance, faults, ipNow) => JsonSerializer.Serialize(spec with
            {
                Device = spec.Device with { Password = null, Instance = instance },
                Faults = faults,
                IpFaults = ipNow,
            }, SimProfile.Json));
    }

    /// <summary>The site and its profiles by name; checked whole before anything is opened.</summary>
    private static (SiteProject Site, Dictionary<string, DeviceProfile> Profiles) Site(SiteRequest body)
    {
        if (body.Site is not { ValueKind: JsonValueKind.Object } json)
        {
            throw new ArgumentException("site is a site.json object: routers, their networks and the device profiles on them.");
        }

        var site = JsonSerializer.Deserialize<SiteProject>(json.GetRawText(), SiteProject.Json) ?? throw new ArgumentException("site is empty.");
        if (site.Routers.Count is 0 or > ApiSimulators.MaxRouters)
        {
            throw new ArgumentException($"A site has 1 to {ApiSimulators.MaxRouters} routers ({site.Routers.Count} given).");
        }

        if (site.DeviceCount is 0 or > ApiSimulators.MaxSiteDevices)
        {
            throw new ArgumentException($"A site has 1 to {ApiSimulators.MaxSiteDevices} devices ({site.DeviceCount} given).");
        }

        foreach (var r in site.Routers)
        {
            _ = Port(r.Port);
            foreach (var n in r.Networks.Where(n => n.Kind.ToLowerInvariant() is not ("virtual" or "mstp")))
            {
                throw new ArgumentException($"Network {n.Network}: kind '{n.Kind}' should be virtual or mstp (both run inside this PC).");
            }
        }

        var names = site.Routers.SelectMany(r => r.Networks).SelectMany(n => n.Devices.Concat(n.Copies.Select(c => c.Profile))).Distinct(StringComparer.Ordinal).ToList();
        var given = body.Profiles ?? new Dictionary<string, JsonElement>();
        var profiles = new Dictionary<string, DeviceProfile>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            profiles[name] = given.TryGetValue(name, out var p) ? Emulation(p, $"profiles[\"{name}\"]")
                : throw new ArgumentException($"The site names \"{name}\" but profiles has no such entry: send each profile's JSON under the name the site uses.");
        }

        return (site, profiles);
    }
}

/// <summary>What starting one simulated or emulated device needs, checked before anything is opened.</summary>
internal sealed record SimPlan(string Kind, uint Instance, string Name, int Objects, List<FaultRule> Rules, BipFaults IpFaults,
    Func<NetworkLayer, SimulatedDevice> Create, Func<uint, IReadOnlyList<string>, string?, string> Profile);

/// <summary>The API's simulators (sim-1 …) and emulated sites (site-1 …). They stop when the API stops.</summary>
public sealed class ApiSimulators : IAsyncDisposable
{
    public const string DefaultObjects = "ai:2,av:2,bi:1,bv:1,msv:1";
    public const int MaxSimulators = 16;
    public const int MaxObjects = 5000;
    public const int MaxSites = 4;
    public const int MaxRouters = 16;
    public const int MaxSiteDevices = 500;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, ApiSimulator> _sims = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ApiSite> _sites = new(StringComparer.Ordinal);
    private readonly Action<string> _log;
    private int _next;
    private int _nextSite;

    internal ApiSimulators(Action<string> log) => _log = log;

    public IReadOnlyList<ApiSimulator> All()
    {
        lock (_lock)
        {
            return [.. _sims.Values.OrderBy(s => s.Number)];
        }
    }

    public IReadOnlyList<ApiSite> Sites()
    {
        lock (_lock)
        {
            return [.. _sites.Values.OrderBy(s => s.Number)];
        }
    }

    public ApiSimulator Get(string id)
    {
        lock (_lock)
        {
            return _sims.TryGetValue(id, out var s) ? s : throw new KeyNotFoundException($"No simulator '{id}': GET /simulators lists them.");
        }
    }

    public ApiSite Site(string id)
    {
        lock (_lock)
        {
            return _sites.TryGetValue(id, out var s) ? s : throw new KeyNotFoundException($"No site '{id}': GET /sites lists them.");
        }
    }

    internal async Task<ApiSimulator> StartAsync(SimPlan plan, IPAddress at, int port, ApiLevel level, string client)
    {
        int number;
        lock (_lock)
        {
            if (_sims.Count >= MaxSimulators)
            {
                throw new InvalidOperationException($"{MaxSimulators} simulators are running already: stop one first.");
            }

            number = ++_next;
        }

        // Port 0: a free port to itself, so its address is the one to discover it at. A named port is shared, as the app's simulator is.
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = at, Port = port, ReuseAddress = port != 0 }).ConfigureAwait(false);
        var faulty = new FaultyBipPort(bip, plan.IpFaults);
        SimulatedDevice? device = null;
        try
        {
            device = plan.Create(new NetworkLayer(faulty));
            device.Faults.AddRange(plan.Rules);
            var sim = new ApiSimulator($"sim-{number}", number, plan.Kind, device, faulty, plan.Profile, level, at, port, client);
            device.Log += sim.AddLog;
            await device.StartAsync().ConfigureAwait(false);
            lock (_lock)
            {
                _sims[sim.Id] = sim;
            }

            _log($"API: {sim.Id} is {plan.Kind} {sim.Instance} on {sim.Address}.");
            return sim;
        }
        catch
        {
            // The device's network layer owns the port once it exists.
            if (device is not null)
            {
                await device.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                await faulty.DisposeAsync().ConfigureAwait(false);
            }

            throw;
        }
    }

    internal async Task<ApiSite> StartSiteAsync(SiteProject site, Dictionary<string, DeviceProfile> profiles, IPAddress at, ApiLevel level, string client)
    {
        int number;
        lock (_lock)
        {
            if (_sites.Count >= MaxSites)
            {
                throw new InvalidOperationException($"{MaxSites} sites are running already: stop one first.");
            }

            number = ++_nextSite;
        }

        var id = $"site-{number}";
        var ports = new List<BipPort>();
        var log = new LogRing();
        var runner = await SiteRunner.StartAsync(site, name => profiles[name], async (udp, token) =>
        {
            // A BBMD needs its port to itself: peers and foreign devices send to its own address. So does port 0.
            var bbmd = site.Routers.Any(r => r.Port == udp && r.Bbmd is not null);
            var port = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = at, Port = udp, ReuseAddress = udp != 0 && !bbmd }, token).ConfigureAwait(false);
            ports.Add(port);
            return (IDatalinkPort)port;
        }, ReplayMode.Off, log.Add, (device, _) =>
        {
            var instance = device.Device.Id.Instance;
            device.Log += line => log.Add($"device {instance}: {line}");
            return Task.CompletedTask;
        }, adjust: o => o with { IAmToAsker = true }).ConfigureAwait(false);
        var running = new ApiSite(id, number, site.Name ?? "site", runner, [.. ports.Select(p => p.LocalAddress.ToString())], log, level, at, client);
        lock (_lock)
        {
            _sites[id] = running;
        }

        _log($"API: {id} is site \"{running.Name}\": {runner.Devices.Count} devices, routers at {string.Join(", ", running.Routers)}.");
        return running;
    }

    internal async Task StopAsync(string id)
    {
        ApiSimulator? sim;
        lock (_lock)
        {
            _sims.Remove(id, out sim);
        }

        if (sim is not null)
        {
            await sim.DisposeAsync().ConfigureAwait(false);
        }
    }

    internal async Task StopSiteAsync(string id)
    {
        ApiSite? site;
        lock (_lock)
        {
            _sites.Remove(id, out site);
        }

        if (site is not null)
        {
            await site.Runner.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Stop one from the app (the person at the app, not a client).</summary>
    public Task StopAnyAsync(string id) => id.StartsWith("site-", StringComparison.Ordinal) ? StopSiteAsync(id) : StopAsync(id);

    public async ValueTask DisposeAsync()
    {
        foreach (var sim in All())
        {
            await StopAsync(sim.Id).ConfigureAwait(false);
        }

        foreach (var site in Sites())
        {
            await StopSiteAsync(site.Id).ConfigureAwait(false);
        }
    }
}

/// <summary>The last log lines of a simulator or site.</summary>
internal sealed class LogRing
{
    private const int Lines = 50;
    private readonly Queue<string> _lines = new();

    public void Add(string line)
    {
        lock (_lines)
        {
            _lines.Enqueue($"{DateTime.Now:HH:mm:ss.fff} {line}");
            while (_lines.Count > Lines)
            {
                _lines.Dequeue();
            }
        }
    }

    public string[] ToArray()
    {
        lock (_lines)
        {
            return [.. _lines];
        }
    }
}

/// <summary>One simulated or emulated device started through the API.</summary>
public sealed class ApiSimulator : IAsyncDisposable
{
    private readonly LogRing _log = new();
    private readonly FaultyBipPort _port;
    private readonly Func<uint, IReadOnlyList<string>, string?, string> _profile;

    internal ApiSimulator(string id, int number, string kind, SimulatedDevice device, FaultyBipPort port, Func<uint, IReadOnlyList<string>, string?, string> profile, ApiLevel level, IPAddress at, int listen, string client)
    {
        (Id, Number, Kind, Device, _port, _profile, Level, Interface, ListenPort, StartedBy) = (id, number, kind, device, port, profile, level, at, listen, client);
        StartedUtc = DateTime.UtcNow;
    }

    public string Id { get; }

    internal int Number { get; }

    /// <summary>"simulated device" or "emulated device".</summary>
    public string Kind { get; }

    public SimulatedDevice Device { get; }

    /// <summary>Read on loopback, device control anywhere else: what starting, changing and stopping it needs.</summary>
    public ApiLevel Level { get; }

    public IPAddress Interface { get; }

    public int ListenPort { get; }

    public string StartedBy { get; }

    public DateTime StartedUtc { get; }

    public uint Instance => Device.Device.Id.Instance;

    /// <summary>Where it sends from: the address a client discovers it at.</summary>
    public string Address => _port.Inner.LocalAddress.ToString();

    internal void AddLog(string line) => _log.Add(line);

    internal void SetFaults(List<FaultRule>? rules, BipFaults? ip, bool? offline, uint? iamMaxApdu, Segmentation? iamSegmentation, bool setSegmentation)
    {
        if (rules is not null)
        {
            Device.RunLocked(() =>
            {
                Device.Faults.Clear();
                Device.Faults.AddRange(rules);
            });
        }

        if (ip is not null)
        {
            _port.Faults = ip;
        }

        if (iamMaxApdu is not null || setSegmentation)
        {
            Device.DeviceFaults = Device.DeviceFaults with
            {
                IAmMaxApdu = iamMaxApdu is null ? Device.DeviceFaults.IAmMaxApdu : iamMaxApdu == 0 ? null : iamMaxApdu,
                IAmSegmentation = setSegmentation ? iamSegmentation : Device.DeviceFaults.IAmSegmentation,
            };
        }

        if (offline is { } off)
        {
            Device.Offline = off;
        }
    }

    private List<string> Faults()
    {
        List<string> faults = [];
        Device.RunLocked(() => faults.AddRange(Device.Faults.Select(f => f.ToString())));
        return faults;
    }

    /// <summary>The profile it was started from, with its fault rules now; never a password or a script.</summary>
    internal string ProfileJson() => _profile(Instance, Faults(), _port.Faults.Any ? _port.Faults.ToString() : null);

    internal SimulatorView View(bool withLog = false)
    {
        var d = Device.DeviceFaults;
        return new SimulatorView(Id, Kind, Instance, Device.Device.Get(PropertyIdentifier.ObjectName) is [BacnetValue.CharacterStringValue n] ? n.Value.Value : Device.Options.Name,
            Address, Interface.ToString(), ListenPort, ApiEndpoints.Name(Level), StartedBy, StartedUtc,
            Device.Objects.Count, Device.RequestsReceived, Device.FaultsInjected, Device.CovSubscriptionCount, Device.CovNotificationsSent,
            Faults(), _port.Faults.Any ? _port.Faults.ToString() : null, d.Offline, d.IAmMaxApdu, d.IAmSegmentation is { } s ? BacnetNames.Of(s) : null, _port.FramesCorrupted,
            withLog ? _log.ToArray() : null);
    }

    public async ValueTask DisposeAsync()
    {
        // Its network layer closes the port.
        await Device.DisposeAsync().ConfigureAwait(false);
    }
}

/// <summary>An emulated site started through the API.</summary>
public sealed class ApiSite
{
    private readonly LogRing _log;

    internal ApiSite(string id, int number, string name, SiteRunner runner, IReadOnlyList<string> routers, LogRing log, ApiLevel level, IPAddress at, string client)
    {
        (Id, Number, Name, Runner, Routers, _log, Level, Interface, StartedBy) = (id, number, name, runner, routers, log, level, at, client);
        StartedUtc = DateTime.UtcNow;
    }

    public string Id { get; }

    internal int Number { get; }

    public string Name { get; }

    public SiteRunner Runner { get; }

    /// <summary>Each router's B/IP address, in the site's order.</summary>
    public IReadOnlyList<string> Routers { get; }

    public ApiLevel Level { get; }

    public IPAddress Interface { get; }

    public string StartedBy { get; }

    public DateTime StartedUtc { get; }

    internal SiteView View(bool withLog = false) => new(Id, Name, Interface.ToString(), ApiEndpoints.Name(Level), StartedBy, StartedUtc,
        [.. Routers.Select((a, i) => new SiteRouterView(a, i < Runner.Routers.Count ? Runner.Routers[i].Forwarded : 0))],
        [.. Runner.Devices.Select(d => new SiteDeviceView(d.Device.Id.Instance, d.Device.Get(PropertyIdentifier.ObjectName) is [BacnetValue.CharacterStringValue n] ? n.Value.Value : "", d.RequestsReceived))],
        Runner.RequestsReceived, withLog ? _log.ToArray() : null);
}
