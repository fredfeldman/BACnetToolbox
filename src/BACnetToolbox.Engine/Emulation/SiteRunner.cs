using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Mstp;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Bip;
using BACnetToolbox.Transport.Mstp;
using BACnetToolbox.Transport.Virtual;

namespace BACnetToolbox.Engine.Emulation;

/// <summary>Several devices made from one profile: instances <see cref="FirstInstance"/>, +1, …</summary>
public sealed class SiteCopies
{
    /// <summary>The template <c>.bacdev.json</c>, relative to the site folder.</summary>
    public string Profile { get; set; } = "";

    public int Count { get; set; } = 1;

    public uint FirstInstance { get; set; } = 1;

    /// <summary>Device name; {n} is the copy number from 1, {instance} the instance. Null: the template's name and the instance.</summary>
    public string? Name { get; set; }
}

/// <summary>A network behind a router: an in-memory LAN, or a virtual MS/TP trunk with real token passing.</summary>
public sealed class SiteNetwork
{
    public ushort Network { get; set; }

    /// <summary>virtual (default) or mstp.</summary>
    public string Kind { get; set; } = "virtual";

    /// <summary>MS/TP trunks: baud rate of the virtual bus.</summary>
    public int Baud { get; set; } = 38400;

    /// <summary>Device profiles on this network, relative to the site folder.</summary>
    public List<string> Devices { get; set; } = [];

    public List<SiteCopies> Copies { get; set; } = [];
}

/// <summary>
/// A router's B/IP port as a BBMD. On one PC each router's UDP port acts as its own IP subnet (broadcasts to one
/// port do not reach the others), so BBMDs on different ports with each other in their BDTs join those subnets,
/// and a BMS front end elsewhere can register as a foreign device and see the whole site.
/// </summary>
public sealed class SiteBbmd
{
    /// <summary>
    /// Peer BBMDs: "47809" (another port of this PC), "10.0.0.5:47808", or with a mask for one-hop (directed
    /// broadcast) distribution, "10.0.0.5:47808/255.255.255.0". The default mask 255.255.255.255 sends to the peer itself.
    /// </summary>
    public List<string> Peers { get; set; } = [];

    public bool AcceptForeignDevices { get; set; } = true;

    public int MaxForeignDevices { get; set; } = 128;

    /// <summary>Accept Write-Broadcast-Distribution-Table (default: NAK, as many BBMDs do).</summary>
    public bool AcceptBdtWrites { get; set; }

    /// <summary>The BBMD options for a port at <paramref name="self"/>.</summary>
    public BbmdOptions ToOptions(BipAddress self) => new()
    {
        Bdt = [.. Peers.Select(p => ParsePeer(p, self))],
        AcceptForeignDevices = AcceptForeignDevices,
        MaxForeignDevices = MaxForeignDevices,
        AcceptBdtWrites = AcceptBdtWrites,
    };

    public static BdtEntry ParsePeer(string text, BipAddress self)
    {
        var parts = text.Split('/', 2, StringSplitOptions.TrimEntries);
        var mask = Bbmd.DirectMask;
        if (parts.Length == 2)
        {
            mask = IPAddress.TryParse(parts[1], out var m) && m.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? BinaryPrimitives.ReadUInt32BigEndian(m.GetAddressBytes())
                : throw new FormatException($"BBMD peer '{text}': the mask should look like 255.255.255.0.");
        }

        if (ushort.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out var port))
        {
            return new BdtEntry(self with { Port = port }, mask);
        }

        return IPEndPoint.TryParse(parts[0], out var ep) && ep.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? new BdtEntry(BipAddress.From(new IPEndPoint(ep.Address, ep.Port == 0 ? BipAddress.DefaultPort : ep.Port)), mask)
            : throw new FormatException($"BBMD peer '{text}' should be a port (47809), an address (10.0.0.5:47808) or address/mask.");
    }
}

/// <summary>A router between the IP network and its own networks.</summary>
public sealed class SiteRouter
{
    public string? Name { get; set; }

    /// <summary>UDP port of the router's B/IP side (each router needs its own).</summary>
    public int Port { get; set; } = 47808;

    /// <summary>Make the router's B/IP port a BBMD (it then needs the UDP port to itself).</summary>
    public SiteBbmd? Bbmd { get; set; }

    public List<SiteNetwork> Networks { get; set; } = [];
}

/// <summary>
/// An emulated site as JSON (<c>site.json</c> in a folder of <c>.bacdev.json</c> files): routers on the IP
/// network, each with in-memory or MS/TP networks of devices; a router's B/IP port can be a BBMD.
/// </summary>
public sealed class SiteProject
{
    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower) },
    };

    [JsonPropertyName("$schema")]
    public string? Schema { get; set; } = "https://bacnet-toolbox.local/schemas/site-1.json";

    public int FormatVersion { get; set; } = 1;

    public string? Name { get; set; }

    /// <summary>Network number of the B/IP network the routers share.</summary>
    public ushort IpNetwork { get; set; } = 1;

    /// <summary>Devices send I-Am when started (spread over <see cref="AnnounceSpreadSeconds"/>).</summary>
    public bool Announce { get; set; } = true;

    public double AnnounceSpreadSeconds { get; set; } = 2;

    public List<SiteRouter> Routers { get; set; } = [];

    public static SiteProject Load(string path)
    {
        var site = JsonSerializer.Deserialize<SiteProject>(File.ReadAllText(path), Json) ?? throw new InvalidDataException($"{path} is empty.");
        return site.FormatVersion is 1 ? site : throw new InvalidDataException($"Site format version {site.FormatVersion} is newer than this tool reads (1).");
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));

    public int DeviceCount => Routers.Sum(r => r.Networks.Sum(n => n.Devices.Count + n.Copies.Sum(c => c.Count)));
}

/// <summary>Runs a <see cref="SiteProject"/>: routers, networks and every device, until disposed.</summary>
public sealed class SiteRunner : IAsyncDisposable
{
    private readonly List<SimulatedDevice> _devices = [];
    private readonly List<BacnetRouter> _routers = [];
    private readonly List<Bbmd> _bbmds = [];
    private readonly List<IAsyncDisposable> _ports = [];
    private readonly Dictionary<string, DeviceProfile> _templates = [];
    private Func<SimulatedDevice, DeviceProfile, Task>? _started;
    private Func<string, DeviceProfile> _load = null!;
    private Func<SimDeviceOptions, SimDeviceOptions>? _adjust;

    private SiteRunner()
    {
    }

    public IReadOnlyList<SimulatedDevice> Devices => _devices;

    public IReadOnlyList<BacnetRouter> Routers => _routers;

    public IReadOnlyList<Bbmd> Bbmds => _bbmds;

    public TimeSpan StartTime { get; private set; }

    public long RequestsReceived => _devices.Sum(d => d.RequestsReceived);

    public event Action<string>? Log;

    /// <summary>
    /// Start a site. <paramref name="openIp"/> opens the B/IP port for a router's UDP port. Profiles are read
    /// once per file and copied per device.
    /// </summary>
    public static Task<SiteRunner> StartAsync(SiteProject site, string folder, Func<int, CancellationToken, Task<IDatalinkPort>> openIp, ReplayMode replay = ReplayMode.Off, Action<string>? log = null, Func<SimulatedDevice, DeviceProfile, Task>? started = null, CancellationToken cancellationToken = default) =>
        StartAsync(site, name => DeviceProfile.Load(Path.Combine(folder, name)), openIp, replay, log, started, null, cancellationToken);

    /// <summary>
    /// Start a site whose profiles come from <paramref name="profile"/>, by the name the site gives them (the API
    /// sends them with the site, so nothing is read from disk). Each name is asked for once.
    /// </summary>
    public static async Task<SiteRunner> StartAsync(SiteProject site, Func<string, DeviceProfile> profile, Func<int, CancellationToken, Task<IDatalinkPort>> openIp, ReplayMode replay = ReplayMode.Off, Action<string>? log = null, Func<SimulatedDevice, DeviceProfile, Task>? started = null, Func<SimDeviceOptions, SimDeviceOptions>? adjust = null, CancellationToken cancellationToken = default)
    {
        var runner = new SiteRunner { _started = started, _load = profile, _adjust = adjust };
        if (log is not null)
        {
            runner.Log += log;
        }

        var sw = Stopwatch.StartNew();
        try
        {
            var instances = new HashSet<uint>();
            foreach (var r in site.Routers)
            {
                var ip = await openIp(r.Port, cancellationToken).ConfigureAwait(false);
                runner._ports.Add(ip);
                if (r.Bbmd is { } b)
                {
                    var bip = ip as BipPort ?? throw new InvalidDataException($"Router on port {r.Port}: a BBMD needs a B/IP port.");
                    var bbmd = bip.EnableBbmd(b.ToOptions(bip.LocalAddress));
                    bbmd.Log += msg => runner.Log?.Invoke(msg);
                    runner._bbmds.Add(bbmd);
                    runner.Log?.Invoke($"BBMD on {bip.LocalAddress}: BDT {string.Join(", ", bbmd.Bdt.Select(e => e.Address))}; foreign devices {(b.AcceptForeignDevices ? $"up to {b.MaxForeignDevices}" : "refused")}");
                }
                var routerPorts = new List<RouterPort> { new(ip, site.IpNetwork) };
                foreach (var net in r.Networks)
                {
                    var profiles = runner.Expand(net).ToList();
                    foreach (var p in profiles.Where(p => !instances.Add(p.Device.Instance)))
                    {
                        throw new InvalidDataException($"Device instance {p.Device.Instance} is in the site twice.");
                    }

                    routerPorts.Add(new RouterPort(await runner.StartNetworkAsync(net, profiles, replay, site.Announce ? site.AnnounceSpreadSeconds : null, cancellationToken).ConfigureAwait(false), net.Network));
                }

                var router = new BacnetRouter(routerPorts);
                runner._routers.Add(router);
                await router.AnnounceAsync(cancellationToken).ConfigureAwait(false);
                runner.Log?.Invoke($"Router {r.Name ?? r.Port.ToString(CultureInfo.InvariantCulture)} on {ip.Name}: networks {string.Join(", ", r.Networks.Select(n => $"{n.Network} ({n.Kind})"))}");
            }
        }
        catch
        {
            await runner.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        runner.StartTime = sw.Elapsed;
        return runner;
    }

    private IEnumerable<DeviceProfile> Expand(SiteNetwork net)
    {
        foreach (var file in net.Devices)
        {
            yield return Template(file);
        }

        foreach (var c in net.Copies)
        {
            var template = Template(c.Profile);
            for (var i = 0; i < c.Count; i++)
            {
                var instance = c.FirstInstance + (uint)i;
                var name = (c.Name ?? $"{template.Name ?? "Device"} {{instance}}")
                    .Replace("{n}", (i + 1).ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal)
                    .Replace("{instance}", instance.ToString(CultureInfo.InvariantCulture), StringComparison.Ordinal);
                yield return template.Renumber(instance, name);
            }
        }
    }

    private DeviceProfile Template(string name)
    {
        if (!_templates.TryGetValue(name, out var p))
        {
            _templates[name] = p = _load(name);
        }

        return p;
    }

    private async Task<IDatalinkPort> StartNetworkAsync(SiteNetwork net, List<DeviceProfile> profiles, ReplayMode replay, double? spreadSeconds, CancellationToken ct)
    {
        IDatalinkPort routerSide;
        Func<int, DeviceProfile, IDatalinkPort> attach;
        switch (net.Kind.ToLowerInvariant())
        {
            case "virtual":
                var lan = new VirtualLan($"net {net.Network}");
                routerSide = lan.Attach(0);
                attach = (i, _) => lan.Attach((ushort)(i + 1));
                break;
            case "mstp":
                if (profiles.Count > 126)
                {
                    throw new InvalidDataException($"MS/TP network {net.Network} has {profiles.Count} devices; a trunk takes at most 126 besides the router.");
                }

                var bus = new VirtualMstpBus(net.Baud);
                var maxMaster = (byte)Math.Min(127, profiles.Count + 1);
                routerSide = MstpPort.Start(bus.Attach("router"), new MstpNodeOptions { Mac = 0, MaxMaster = maxMaster });
                attach = (i, p) =>
                {
                    var port = MstpPort.Start(bus.Attach($"device {p.Device.Instance}"), new MstpNodeOptions { Mac = (byte)(i + 1), MaxMaster = maxMaster });
                    if (p.Behaviour?.PostponeReplies == true)
                    {
                        port.Faults = new MstpFaults { AlwaysPostpone = true };
                    }

                    return port;
                };
                break;
            default:
                throw new InvalidDataException($"Network {net.Network}: kind '{net.Kind}' should be virtual or mstp.");
        }

        _ports.Add(routerSide);
        for (var i = 0; i < profiles.Count; i++)
        {
            var p = profiles[i];
            // With announcing on, the runner spreads the I-Ams out below instead of 200 at once.
            var device = p.CreateDevice(new NetworkLayer(attach(i, p)), replay, announce: false, adjust: _adjust);
            _devices.Add(device);
            await device.StartAsync(ct).ConfigureAwait(false);
            if (_started is not null)
            {
                await _started(device, p).ConfigureAwait(false);
            }
        }

        if (spreadSeconds is { } spread)
        {
            var mine = _devices.TakeLast(profiles.Count).ToList();
            _ = Task.Run(async () =>
            {
                for (var i = 0; i < mine.Count; i++)
                {
                    await Task.Delay(TimeSpan.FromSeconds(spread / Math.Max(1, mine.Count)), CancellationToken.None).ConfigureAwait(false);
                    await mine[i].AnnounceAsync(CancellationToken.None).ConfigureAwait(false);
                }
            }, CancellationToken.None);
        }

        Log?.Invoke($"Network {net.Network} ({net.Kind}): {profiles.Count} devices");
        return routerSide;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var d in _devices)
        {
            await d.DisposeAsync().ConfigureAwait(false);
        }

        foreach (var r in _routers)
        {
            await r.DisposeAsync().ConfigureAwait(false);
        }

        foreach (var p in _ports)
        {
            await p.DisposeAsync().ConfigureAwait(false);
        }
    }
}
