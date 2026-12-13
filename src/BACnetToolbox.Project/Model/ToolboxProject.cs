using System.Globalization;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Project.Model;

/// <summary>
/// A project file (<c>.bactbproj</c>, JSON) [PLAN §3.11]: the connection settings of every tab, the discovered site,
/// the COV watch list, the simulator setup and the test sequences, so a site visit can be picked up again.
/// <para>
/// It never holds a secret. There is no field for a DCC/Reinitialize password, an SC certificate password, an
/// agent token or a Pi sniffer API key, and <see cref="Save"/> refuses text that looks like a private key. Write
/// and DCC tests and "accept intercepted TLS" are not stored either: each is a decision for the run at hand.
/// File paths inside the project folder are stored relative to it, so the folder can be moved.
/// </para>
/// </summary>
public sealed class ToolboxProject
{
    public const string Extension = ".bactbproj";
    public const int CurrentFormat = 1;

    public int Format { get; set; } = CurrentFormat;

    public string Name { get; set; } = "";

    public string Notes { get; set; } = "";

    public DateTimeOffset? Saved { get; set; }

    public ConnectionSettings Connection { get; set; } = new();

    public ScSettings Sc { get; set; } = new();

    public MstpSettings Mstp { get; set; } = new();

    public IpCaptureSettings IpCapture { get; set; } = new();

    public SiteSnapshot Site { get; set; } = new();

    public List<WatchItem> Watch { get; set; } = [];

    public SimulatorSettings Simulator { get; set; } = new();

    public TestSettings Testing { get; set; } = new();

    // ---- files ---------------------------------------------------------------------------------

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, // keep → and Ω readable; the file is not HTML
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    public static ToolboxProject Load(string path)
    {
        var p = Parse(File.ReadAllText(path));
        p.ResolvePaths(Path.GetDirectoryName(Path.GetFullPath(path))!);
        return p;
    }

    public static ToolboxProject Parse(string json)
    {
        ToolboxProject? p;
        try
        {
            p = JsonSerializer.Deserialize<ToolboxProject>(json, Json);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"Not a BACnet Tool Box project: {ex.Message}", ex);
        }

        if (p is null)
        {
            throw new InvalidDataException("Not a BACnet Tool Box project: the file is empty.");
        }

        if (p.Format > CurrentFormat)
        {
            throw new InvalidDataException($"This project was saved by a newer BACnet Tool Box (format {p.Format}; this version reads {CurrentFormat}).");
        }

        return p;
    }

    /// <summary>Save, with paths inside the project folder made relative. Throws if anything looks like a secret.</summary>
    public void Save(string path)
    {
        var full = Path.GetFullPath(path);
        var copy = Parse(ToJson()); // work on a copy so the caller keeps absolute paths
        copy.Saved = DateTimeOffset.Now;
        copy.RelativizePaths(Path.GetDirectoryName(full)!);
        var json = copy.ToJson();
        CheckForSecrets(json);
        var temp = full + ".tmp";
        File.WriteAllText(temp, json);
        File.Move(temp, full, overwrite: true);
        Saved = copy.Saved;
    }

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    /// <summary>Refuse to write private keys or certificates into a project file.</summary>
    public static void CheckForSecrets(string json)
    {
        string[] markers = ["PRIVATE KEY-----", "BEGIN CERTIFICATE", "BEGIN ENCRYPTED"];
        if (markers.Any(m => json.Contains(m, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("The project contains what looks like a key or certificate. Projects never hold keys: keep them in their own files and give the path.");
        }
    }

    private IEnumerable<(Func<string> Get, Action<string> Set)> Paths()
    {
        yield return (() => Sc.CertificatePath, v => Sc.CertificatePath = v);
        yield return (() => Sc.CaPath, v => Sc.CaPath = v);
        yield return (() => Mstp.SavePath, v => Mstp.SavePath = v);
        yield return (() => IpCapture.SavePath, v => IpCapture.SavePath = v);
        yield return (() => Simulator.ProfilePath, v => Simulator.ProfilePath = v);
        yield return (() => Testing.PicsPath, v => Testing.PicsPath = v);
        yield return (() => Testing.EdePath, v => Testing.EdePath = v);
        foreach (var s in Testing.Sequences)
        {
            yield return (() => s.Path, v => s.Path = v);
        }
    }

    private void RelativizePaths(string folder)
    {
        foreach (var (get, set) in Paths())
        {
            var v = get();
            if (string.IsNullOrWhiteSpace(v) || !Path.IsPathFullyQualified(v))
            {
                continue;
            }

            var rel = Path.GetRelativePath(folder, v);
            if (!rel.StartsWith("..", StringComparison.Ordinal) && !Path.IsPathFullyQualified(rel))
            {
                set(rel);
            }
        }
    }

    private void ResolvePaths(string folder)
    {
        foreach (var (get, set) in Paths())
        {
            var v = get();
            if (!string.IsNullOrWhiteSpace(v) && !Path.IsPathRooted(v))
            {
                set(Path.GetFullPath(Path.Combine(folder, v)));
            }
        }
    }
}

/// <summary>The top bar: datalink, interface, port, BBMD and the Who-Is settings.</summary>
public sealed class ConnectionSettings
{
    public string Datalink { get; set; } = "B/IP";

    /// <summary>The interface's address (or "All interfaces").</summary>
    public string Interface { get; set; } = "";

    public string Port { get; set; } = "47808";

    public string Bbmd { get; set; } = "";

    /// <summary>MS/TP line: a serial port, pipe:NAME or agent:HOST[:PORT]. Never opened until Connect.</summary>
    public string MstpLine { get; set; } = "";

    public string MstpBaud { get; set; } = "38400";

    public string MstpMac { get; set; } = "3";

    public string MstpMaxMaster { get; set; } = "127";

    /// <summary>"Master" or "Low-impact master".</summary>
    public string MstpRole { get; set; } = "Low-impact master";

    public string WhoIsLow { get; set; } = "";

    public string WhoIsHigh { get; set; } = "";

    public string DiscoverSeconds { get; set; } = "3";

    public bool ConfirmWrites { get; set; } = true;
}

/// <summary>BACnet/SC settings: hubs and certificate paths, never the certificate password.</summary>
public sealed class ScSettings
{
    public string PrimaryHub { get; set; } = "";

    public string FailoverHub { get; set; } = "";

    public string CertificatePath { get; set; } = "";

    public string CaPath { get; set; } = "";

    public string Vmac { get; set; } = "";

    public string Uuid { get; set; } = "";

    public bool DirectInitiate { get; set; }

    public string DirectListen { get; set; } = "";

    public string DirectUris { get; set; } = "";
}

/// <summary>The MS/TP analyzer's sources: serial port, baud rate, agent address and pinned fingerprint (never the token).</summary>
public sealed class MstpSettings
{
    public string SerialPort { get; set; } = "";

    public int BaudRate { get; set; } = 38400;

    public string AgentAddress { get; set; } = "";

    public string AgentFingerprint { get; set; } = "";

    public string SavePath { get; set; } = "";

    /// <summary>Rolling log: a new file every this many megabytes (empty: one file).</summary>
    public string RotateMegabytes { get; set; } = "";

    public string KeepFiles { get; set; } = "10";
}

/// <summary>The IP analyzer: capture filter, Pi sniffer URL (never its API key) and where to save.</summary>
public sealed class IpCaptureSettings
{
    public string CaptureDevice { get; set; } = "";

    public string CaptureFilter { get; set; } = "";

    public string SnifferUrl { get; set; } = "";

    public string SavePath { get; set; } = "";

    /// <summary>Rolling log: a new file every this many megabytes (empty: one file).</summary>
    public string RotateMegabytes { get; set; } = "";

    public string KeepFiles { get; set; } = "10";
}

/// <summary>A COV subscription to make again: device, object and its settings.</summary>
public sealed class WatchItem
{
    public uint Device { get; set; }

    public string Object { get; set; } = "";

    public string Name { get; set; } = "";

    public uint Lifetime { get; set; } = 300;

    public bool Confirmed { get; set; }

    /// <summary>A property watched with SubscribeCOVProperty (e.g. "high-limit"); empty: SubscribeCOV.</summary>
    public string Property { get; set; } = "";

    /// <summary>Array index of <see cref="Property"/>, if one element is watched.</summary>
    public uint? Index { get; set; }

    /// <summary>COV increment asked for with SubscribeCOVProperty.</summary>
    public float? Increment { get; set; }
}

/// <summary>The simulator tab's setup (never its DCC password).</summary>
public sealed class SimulatorSettings
{
    public string Instance { get; set; } = "1234";

    public string DeviceName { get; set; } = "Simulated device";

    public string ObjectCounts { get; set; } = "";

    public string ProfilePath { get; set; } = "";

    public string Port { get; set; } = "47808";

    /// <summary>Run the simulated device on MS/TP instead of B/IP.</summary>
    public bool OnMstp { get; set; }

    /// <summary>Serial port name or pipe:NAME.</summary>
    public string MstpLine { get; set; } = "";

    public string MstpBaud { get; set; } = "38400";

    public string MstpMac { get; set; } = "1";

    public string MstpMaxMaster { get; set; } = "127";

    /// <summary>Master, Low-impact master or Slave.</summary>
    public string MstpRole { get; set; } = "Master";
}

/// <summary>Testing tab settings and saved sequences. Write and DCC tests are opted into per run, so not stored.</summary>
public sealed class TestSettings
{
    public string TestObject { get; set; } = "";

    public string MaxObjects { get; set; } = "500";

    public string WaitSeconds { get; set; } = "4";

    public string PicsPath { get; set; } = "";

    public string EdePath { get; set; } = "";

    public List<SavedSequence> Sequences { get; set; } = [];

    public SoakSettings Soak { get; set; } = new();
}

public sealed class SavedSequence
{
    public string Name { get; set; } = "";

    /// <summary>The file it came from, if any.</summary>
    public string Path { get; set; } = "";

    public string Text { get; set; } = "";

    public string Variables { get; set; } = "";
}

public sealed class SoakSettings
{
    public string Duration { get; set; } = "10m";

    public string Interval { get; set; } = "1s";

    public string Points { get; set; } = "";

    public string Cov { get; set; } = "";

    public string MinSuccess { get; set; } = "99";
}

/// <summary>What discovery found: routers and devices, with whatever was read about each.</summary>
public sealed class SiteSnapshot
{
    public DateTimeOffset? Taken { get; set; }

    public List<KnownRouter> Routers { get; set; } = [];

    public List<SiteDevice> Devices { get; set; } = [];
}

public sealed class KnownRouter
{
    /// <summary>MAC in hex (B/IP: 6 octets, address and port).</summary>
    public string Mac { get; set; } = "";

    public string Address { get; set; } = "";

    public List<ushort> Networks { get; set; } = [];

    public RouterInfo ToRouterInfo() => new(Convert.FromHexString(Mac), Networks);

    public static KnownRouter From(RouterInfo r) => new()
    {
        Mac = Convert.ToHexString(r.Mac),
        Address = BacnetAddress.FormatMac(r.Mac),
        Networks = [.. r.Networks],
    };
}

/// <summary>One device: its I-Am, its address, and the details read from it (inventory).</summary>
public sealed class SiteDevice
{
    public uint Instance { get; set; }

    /// <summary>The address in words, for people reading the file.</summary>
    public string Address { get; set; } = "";

    /// <summary>The MAC we send to (the router's for remote devices), hex. Empty for a broadcast-only entry.</summary>
    public string Mac { get; set; } = "";

    /// <summary>Remote network number; null for the local network.</summary>
    public ushort? Network { get; set; }

    /// <summary>The device's MAC on its own network, hex (remote devices only).</summary>
    public string NetworkMac { get; set; } = "";

    public ushort VendorId { get; set; }

    public uint MaxApdu { get; set; }

    public string Segmentation { get; set; } = "";

    public string Name { get; set; } = "";

    public string VendorName { get; set; } = "";

    public string Model { get; set; } = "";

    public string Firmware { get; set; } = "";

    public string ApplicationVersion { get; set; } = "";

    public string ProtocolRevision { get; set; } = "";

    public string Location { get; set; } = "";

    public string Description { get; set; } = "";

    public int? ObjectCount { get; set; }

    /// <summary>Why details are missing ("no answer", an error), empty when the read worked.</summary>
    public string Problem { get; set; } = "";

    public List<SiteObject> Objects { get; set; } = [];

    public BacnetAddress ToAddress() => new(
        Mac.Length == 0 ? null : Convert.FromHexString(Mac),
        Network is { } n ? new NetworkAddress(n, Convert.FromHexString(NetworkMac)) : null);

    public DiscoveredDevice ToDiscovered() => new(ToAddress(), new IAm(
        new ObjectIdentifier(ObjectType.Device, Instance), MaxApdu,
        Enum.TryParse<Segmentation>(Segmentation, ignoreCase: true, out var seg) ? seg : Protocol.Segmentation.NoSegmentation,
        VendorId));

    public static SiteDevice From(DiscoveredDevice d, string? name = null) => new()
    {
        Instance = d.Instance,
        Address = d.Address.ToString(),
        Mac = d.Address.Mac is { } m ? Convert.ToHexString(m) : "",
        Network = d.Address.Remote?.Network,
        NetworkMac = d.Address.Remote is { } r ? Convert.ToHexString(r.Mac) : "",
        VendorId = d.IAm.VendorId,
        MaxApdu = d.IAm.MaxApduLengthAccepted,
        Segmentation = d.IAm.Segmentation.ToString(),
        Name = name ?? "",
    };

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Instance} {Name}");
}

public sealed class SiteObject
{
    /// <summary>"analog-value:3".</summary>
    public string Id { get; set; } = "";

    public string Name { get; set; } = "";
}
