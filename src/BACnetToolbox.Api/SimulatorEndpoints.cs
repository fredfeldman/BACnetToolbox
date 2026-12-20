using System.Globalization;
using System.Net;
using System.Text.Json;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport.Bip;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Simulated devices started through the API (M17, PLAN §3.20): what <c>bactb sim</c> does, owned by the API and
/// stopped with it. On loopback nothing leaves the PC, so the read level is enough; on any other interface the
/// simulator answers the network, so starting, changing and stopping it is device control.
/// </summary>
internal static class SimulatorEndpoints
{
    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var sims = server.Simulators;

        api.MapGet("/simulators", () => sims.All().Select(s => s.View()));

        api.MapGet("/simulators/{id}", (string id) => sims.Get(id).View(withLog: true));

        api.MapGet("/simulators/{id}/profile", (string id) => Results.Text(JsonSerializer.Serialize(sims.Get(id).Profile(), SimProfile.Json), "application/json"));

        api.MapPost("/simulators", async (SimulatorRequest? body, HttpContext ctx) =>
        {
            body ??= new SimulatorRequest();
            var at = Interface(body.Interface);
            var level = IPAddress.IsLoopback(at) ? ApiLevel.Read : ApiLevel.DeviceControl;
            var (spec, rules, ipFaults) = server.Prepare(ctx, level, $"start a simulated device on {at}", () => Spec(body));
            var port = body.Port ?? 0;
            if (port is < 0 or > 65535)
            {
                throw new ArgumentException("port is 0 (a free one) to 65535.");
            }

            var action = $"start simulated device {spec.Device.Instance} \"{spec.Device.Name}\" on {at}:{(port == 0 ? "a free port" : port.ToString(CultureInfo.InvariantCulture))}, {spec.Objects.Count} objects"
                + (rules.Count > 0 ? $", faults: {string.Join("; ", rules)}" : "") + (ipFaults.Any ? $", B/IP faults: {ipFaults}" : "")
                + (level == ApiLevel.DeviceControl ? " (it answers devices and BMS front ends on that network)" : "");
            var sim = await server.ChangeAsync(ctx, level, action, body.Confirm, () => sims.StartAsync(spec, rules, ipFaults, at, port, level, ApiServer.ClientName(ctx)));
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
            var (oid, pid, value) = server.Prepare(ctx, sim.Level, $"set a value in {id}", () =>
            {
                var oid = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
                var pid = BacnetParse.ParseProperty(Uri.UnescapeDataString(property));
                if (sim.Device.Find(oid) is null)
                {
                    throw new KeyNotFoundException($"{id} has no object {oid}.");
                }

                var (text, type) = ChangeEndpoints.ValueText(body.Value, body.Type);
                return (oid, pid, BacnetParse.ParseValue(text, type, oid, pid));
            });
            await server.ChangeAsync(ctx, sim.Level, $"set {oid} {BacnetNames.Of(pid)} = {value} inside {id} (device {sim.Instance})", body.Confirm, () =>
            {
                // A value set from outside stays: the object stops following its function (sine, ramp …).
                if (pid == PropertyIdentifier.PresentValue)
                {
                    sim.Device.SetFunction(oid, null);
                }

                sim.Device.SetProperty(oid, pid, [value]);
                return Task.FromResult(true);
            });
            var (read, error) = sim.Device.ReadValue(oid, pid);
            return Results.Ok(new PropertyView(BacnetNames.Of(pid), null, read?.Select(v => ApiJson.Value(oid, pid, v)).ToList(), error is null ? null : new BacnetErrorView(BacnetNames.Of(error.Class), BacnetNames.Of(error.Code))));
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

    private static (SimProfile Spec, List<FaultRule> Rules, BipFaults IpFaults) Spec(SimulatorRequest body)
    {
        if (body.Profile is { } p && !string.IsNullOrWhiteSpace(body.Objects))
        {
            throw new ArgumentException("Give objects (e.g. \"ai:2,av:1\") or profile (a profile's JSON), not both.");
        }

        var spec = body.Profile is { ValueKind: JsonValueKind.Object } profile
            ? profile.Deserialize<SimProfile>(SimProfile.Json) ?? throw new ArgumentException("profile is empty.")
            : body.Profile is { ValueKind: not (JsonValueKind.Null or JsonValueKind.Undefined) }
                ? throw new ArgumentException("profile is a profile's JSON object (bactb sim --save writes one).")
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

        spec = spec with
        {
            Device = device,
            Faults = [.. spec.Faults, .. body.Faults ?? []],
            IpFaults = string.Join(' ', new[] { spec.IpFaults, body.IpFaults }.Where(f => !string.IsNullOrWhiteSpace(f))) is { Length: > 0 } ip ? ip : null,
            MstpFaults = null,
        };
        if (spec.Objects.Count > ApiSimulators.MaxObjects)
        {
            throw new ArgumentException($"At most {ApiSimulators.MaxObjects} objects in a simulator ({spec.Objects.Count} given).");
        }

        var (_, rules) = spec.Build();
        return (spec, rules, BipFaults.Parse(spec.IpFaults is { } f ? [f] : []));
    }
}

/// <summary>The API's simulators, by id (sim-1, sim-2 …). They stop when the API stops.</summary>
public sealed class ApiSimulators : IAsyncDisposable
{
    public const string DefaultObjects = "ai:2,av:2,bi:1,bv:1,msv:1";
    public const int MaxSimulators = 16;
    public const int MaxObjects = 5000;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, ApiSimulator> _sims = new(StringComparer.Ordinal);
    private readonly Action<string> _log;
    private int _next;

    internal ApiSimulators(Action<string> log) => _log = log;

    public IReadOnlyList<ApiSimulator> All()
    {
        lock (_lock)
        {
            return [.. _sims.Values.OrderBy(s => s.Number)];
        }
    }

    public ApiSimulator Get(string id)
    {
        lock (_lock)
        {
            return _sims.TryGetValue(id, out var s) ? s : throw new KeyNotFoundException($"No simulator '{id}': GET /simulators lists them.");
        }
    }

    internal async Task<ApiSimulator> StartAsync(SimProfile spec, List<FaultRule> rules, BipFaults ipFaults, IPAddress at, int port, ApiLevel level, string client)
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
        var faulty = new FaultyBipPort(bip, ipFaults);
        var (objects, _) = spec.Build();
        SimulatedDevice? device = null;
        try
        {
            device = new SimulatedDevice(new NetworkLayer(faulty), spec.Device, objects);
            device.Faults.AddRange(rules);
            var sim = new ApiSimulator($"sim-{number}", number, device, faulty, spec, level, at, port, client);
            device.Log += sim.AddLog;
            await device.StartAsync().ConfigureAwait(false);
            lock (_lock)
            {
                _sims[sim.Id] = sim;
            }

            _log($"API: {sim.Id} is device {sim.Instance} on {sim.Address}.");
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

    public async ValueTask DisposeAsync()
    {
        foreach (var sim in All())
        {
            await StopAsync(sim.Id).ConfigureAwait(false);
        }
    }
}

/// <summary>One simulator started through the API.</summary>
public sealed class ApiSimulator : IAsyncDisposable
{
    private const int LogLines = 50;
    private readonly Queue<string> _log = new();
    private readonly FaultyBipPort _port;
    private readonly SimProfile _spec;

    internal ApiSimulator(string id, int number, SimulatedDevice device, FaultyBipPort port, SimProfile spec, ApiLevel level, IPAddress at, int listen, string client)
    {
        (Id, Number, Device, _port, _spec, Level, Interface, ListenPort, StartedBy) = (id, number, device, port, spec, level, at, listen, client);
        StartedUtc = DateTime.UtcNow;
    }

    public string Id { get; }

    internal int Number { get; }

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

    internal void AddLog(string line)
    {
        lock (_log)
        {
            _log.Enqueue($"{DateTime.Now:HH:mm:ss.fff} {line}");
            while (_log.Count > LogLines)
            {
                _log.Dequeue();
            }
        }
    }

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

    /// <summary>The profile it was started from, with its fault rules now; never the stand-in password.</summary>
    internal SimProfile Profile()
    {
        List<string> faults = [];
        Device.RunLocked(() => faults.AddRange(Device.Faults.Select(f => f.ToString())));
        return _spec with
        {
            Device = _spec.Device with { Password = null, Instance = Instance },
            Faults = faults,
            IpFaults = _port.Faults.Any ? _port.Faults.ToString() : null,
        };
    }

    internal SimulatorView View(bool withLog = false)
    {
        List<string> faults = [];
        Device.RunLocked(() => faults.AddRange(Device.Faults.Select(f => f.ToString())));
        string[]? log = null;
        if (withLog)
        {
            lock (_log)
            {
                log = [.. _log];
            }
        }

        var d = Device.DeviceFaults;
        return new SimulatorView(Id, Instance, Device.Options.Name, Address, Interface.ToString(), ListenPort, ApiEndpoints.Name(Level), StartedBy, StartedUtc,
            Device.Objects.Count, Device.RequestsReceived, Device.FaultsInjected, Device.CovSubscriptionCount, Device.CovNotificationsSent,
            faults, _port.Faults.Any ? _port.Faults.ToString() : null, d.Offline, d.IAmMaxApdu, d.IAmSegmentation is { } s ? BacnetNames.Of(s) : null, _port.FramesCorrupted, log);
    }

    public async ValueTask DisposeAsync()
    {
        // Its network layer closes the port.
        await Device.DisposeAsync().ConfigureAwait(false);
    }
}
