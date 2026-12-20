using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Engine.Emulation;

/// <summary>One property of a profiled object: its value (typed or raw), or the error reading it gives.</summary>
public sealed class ProfileProperty
{
    /// <summary>"present-value", or the number of a proprietary property.</summary>
    public string Property { get; set; } = "";

    /// <summary>One value, typed: <c>{"type":"real","value":21.5}</c>.</summary>
    public JsonObject? Value { get; set; }

    /// <summary>Several values (arrays, lists), typed.</summary>
    public List<JsonObject>? Values { get; set; }

    /// <summary>Application-encoded octets as hex, for values with no exact typed form.</summary>
    public string? Raw { get; set; }

    /// <summary>The error reading the property gives, e.g. property:read-access-denied.</summary>
    public string? Error { get; set; }

    /// <summary>The property can be written (commandable Present_Value is writable without saying so).</summary>
    public bool? Writable { get; set; }

    /// <summary>The error a write gives, when the device refused one while being cloned.</summary>
    public string? WriteError { get; set; }

    public PropertyIdentifier Id => BacnetParse.ParseProperty(Property);

    public static ProfileProperty Of(PropertyIdentifier p, IReadOnlyList<BacnetValue>? value, Protocol.Services.BacnetError? error)
    {
        var e = new ProfileProperty { Property = ProfileValue.PropertyName(p) };
        if (error is not null)
        {
            e.Error = ProfileValue.FormatError(error);
        }
        else
        {
            ProfileValue.Store(e, value ?? []);
        }

        return e;
    }
}

/// <summary>One object of a profiled device.</summary>
public sealed class ProfileObject
{
    /// <summary>"analog-input:1" (or "130:1" for proprietary types).</summary>
    public string Id { get; set; } = "";

    /// <summary>
    /// Only some properties are known (learned from a capture): the object starts as the simulator's standard
    /// object of its type and the known properties are laid over it. Otherwise the object has exactly these
    /// properties, in this order.
    /// </summary>
    public bool? Partial { get; set; }

    /// <summary>Optional function Present_Value follows, e.g. sine:19:23:600.</summary>
    public string? Function { get; set; }

    public List<ProfileProperty> Properties { get; set; } = [];

    public ObjectIdentifier ObjectId => BacnetParse.ParseObject(Id);

    public ProfileProperty? Find(PropertyIdentifier p) => Properties.FirstOrDefault(x => x.Id == p);
}

/// <summary>What the device says in I-Am, and its segmentation limits.</summary>
public sealed class ProfileDevice
{
    public uint Instance { get; set; }

    public int MaxApdu { get; set; } = 1476;

    public Segmentation Segmentation { get; set; } = Segmentation.NoSegmentation;

    public ushort VendorId { get; set; }

    public byte WindowSize { get; set; } = 16;
}

/// <summary>Behaviour recorded from the device, as text (see <see cref="EmulationBehaviour"/>).</summary>
public sealed class ProfileBehaviour
{
    /// <summary>Confirmed services answered (null: those in Protocol_Services_Supported).</summary>
    public List<string>? Services { get; set; }

    public string? UnsupportedService { get; set; }

    public string? UnknownObject { get; set; }

    public string? UnknownProperty { get; set; }

    public string? NotAnArray { get; set; }

    /// <summary>An array index on a plain property treats it as an array of one (the device does not give <see cref="NotAnArray"/>).</summary>
    public bool? ScalarsAreArrays { get; set; }

    /// <summary>Error for an array index past the end.</summary>
    public string? InvalidArrayIndex { get; set; }

    public string? WriteDenied { get; set; }

    /// <summary>Reply to ReadPropertyMultiple ALL when the device does not support it (null: supported).</summary>
    public string? ReadAll { get; set; }

    /// <summary>Measured reply times in milliseconds.</summary>
    public List<double>? LatencyMs { get; set; }

    public int? MaxCovSubscriptions { get; set; }

    /// <summary>COV limits measured on the device (<c>bactb clone --probe-cov</c>).</summary>
    public ProfileCov? Cov { get; set; }

    /// <summary>On MS/TP the device answers with Reply-Postponed and sends the reply on its own token (seen in a capture).</summary>
    public bool? PostponeReplies { get; set; }
}

/// <summary>
/// How the device takes COV subscriptions. Errors are "class:code"; replies are "error:class:code", "reject:…",
/// "abort:…" or "none". Null fields: as the simulator does.
/// </summary>
public sealed class ProfileCov
{
    /// <summary>Object types that accept SubscribeCOV ("analog-input", …).</summary>
    public List<string>? ObjectTypes { get; set; }

    /// <summary>Error for SubscribeCOV on any other object.</summary>
    public string? NotSupported { get; set; }

    /// <summary>
    /// Subscriptions the device took before it was full (what was free when cloned). With no <see cref="Full"/>
    /// error it took all the probe tried: the limit is higher, and the emulation does not limit them.
    /// </summary>
    public int? MaxSubscriptions { get; set; }

    /// <summary>Error once full (null: never full while probed).</summary>
    public string? Full { get; set; }

    /// <summary>The emulation's subscription limit from these values, or null for the simulator's default.</summary>
    public int? Limit => MaxSubscriptions is { } max ? (Full is null ? Math.Max(max, UnlimitedSubscriptions) : max) : null;

    /// <summary>"No limit seen": enough for any client, small enough to keep memory bounded.</summary>
    public const int UnlimitedSubscriptions = 100_000;

    /// <summary>Reply to an indefinite subscription, if refused.</summary>
    public string? Indefinite { get; set; }

    /// <summary>Reply to a subscription for confirmed notifications, if refused.</summary>
    public string? Confirmed { get; set; }

    /// <summary>Longest lifetime accepted (of those tried), seconds.</summary>
    public uint? MaxLifetime { get; set; }

    /// <summary>Reply to a longer lifetime.</summary>
    public string? LifetimeTooLong { get; set; }
}

/// <summary>Where a profile came from.</summary>
public sealed class ProfileSource
{
    /// <summary>clone, capture or hand.</summary>
    public string? Method { get; set; }

    public string? From { get; set; }

    public DateTime? Created { get; set; }

    public string? Tool { get; set; }

    public List<string>? Notes { get; set; }
}

/// <summary>A request recorded with its reply, for replay mode.</summary>
public sealed class ReplayEntry
{
    public string Service { get; set; } = "";

    /// <summary>Service data of the request, hex.</summary>
    public string Request { get; set; } = "";

    /// <summary>simple, complex:HEX, error:HEX, reject:REASON, abort:REASON or none.</summary>
    public string Reply { get; set; } = "";

    public double? LatencyMs { get; set; }
}

/// <summary>
/// A device as a <c>.bacdev.json</c> profile: I-Am settings, every object and property in the device's own
/// order (values typed where exact, raw hex otherwise, errors as recorded), recorded behaviour, and optional
/// replay entries. Real DCC/Reinitialize passwords and private keys are never stored.
/// </summary>
public sealed class DeviceProfile
{
    public const string SchemaUrl = "https://bacnet-toolbox.local/schemas/bacdev-1.json";

    public const string Extension = ".bacdev.json";

    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower) },
    };

    [JsonPropertyName("$schema")]
    public string? Schema { get; set; } = SchemaUrl;

    public int FormatVersion { get; set; } = 1;

    public ProfileSource? Source { get; set; }

    public ProfileDevice Device { get; set; } = new();

    public ProfileBehaviour? Behaviour { get; set; }

    public List<ProfileObject> Objects { get; set; } = [];

    /// <summary>Fault rules in <see cref="FaultRule.Parse"/> form.</summary>
    public List<string>? Faults { get; set; }

    public List<ReplayEntry>? Replay { get; set; }

    /// <summary>C# script (Roslyn) run with the device, inline. Runs only when the user allows scripts.</summary>
    public string? Script { get; set; }

    /// <summary>C# script file (.csx), relative to the profile's folder; edits to it apply live.</summary>
    public string? ScriptFile { get; set; }

    /// <summary>Folder the profile was loaded from (for <see cref="ScriptFile"/>).</summary>
    [JsonIgnore]
    public string? BaseDirectory { get; set; }

    /// <summary>The script file's full path, if the profile names one.</summary>
    public string? ScriptPath => ScriptFile is { } f ? Path.GetFullPath(Path.Combine(BaseDirectory ?? ".", f)) : null;

    public bool HasScript => !string.IsNullOrWhiteSpace(Script) || ScriptFile is not null;

    /// <summary>The script's code (file or inline), or null.</summary>
    public string? ReadScript() => ScriptPath is { } path ? File.ReadAllText(path) : Script;

    public static DeviceProfile Parse(string json)
    {
        var p = JsonSerializer.Deserialize<DeviceProfile>(json, Json) ?? throw new InvalidDataException("The profile is empty.");
        return p.FormatVersion is 1 ? p : throw new InvalidDataException($"Profile format version {p.FormatVersion} is newer than this tool reads (1).");
    }

    public static DeviceProfile Load(string path)
    {
        var p = Parse(File.ReadAllText(path));
        p.BaseDirectory = Path.GetDirectoryName(Path.GetFullPath(path));
        return p;
    }

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    public void Save(string path) => File.WriteAllText(path, ToJson());

    public DeviceProfile Copy()
    {
        var copy = Parse(ToJson());
        copy.BaseDirectory = BaseDirectory;
        return copy;
    }

    public ProfileObject? DeviceObject => Objects.FirstOrDefault(o => o.ObjectId.Type == ObjectType.Device);

    public string? Name => DeviceObject?.Find(PropertyIdentifier.ObjectName) is { } n && ProfileValue.Load(n) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null;

    /// <summary>
    /// The same device under another instance number (and name): Device object, its Object_Identifier and its
    /// entry in Object_List change; nothing else. For building sites from one template.
    /// </summary>
    public DeviceProfile Renumber(uint instance, string? name = null)
    {
        var copy = Copy();
        var oldId = new ObjectIdentifier(ObjectType.Device, copy.Device.Instance);
        var newId = new ObjectIdentifier(ObjectType.Device, instance);
        copy.Device.Instance = instance;
        if (copy.DeviceObject is { } d)
        {
            d.Id = ProfileValue.FormatObject(newId);
            if (d.Find(PropertyIdentifier.ObjectIdentifier) is { Error: null } oid)
            {
                ProfileValue.Store(oid, [new BacnetValue.ObjectIdValue(newId)]);
            }

            if (d.Find(PropertyIdentifier.ObjectList) is { Error: null } list)
            {
                ProfileValue.Store(list, [.. ProfileValue.Load(list).Select(v => v is BacnetValue.ObjectIdValue o && o.Value == oldId ? new BacnetValue.ObjectIdValue(newId) : v)]);
            }

            if (name is not null && d.Find(PropertyIdentifier.ObjectName) is { Error: null } n)
            {
                ProfileValue.Store(n, [BacnetValue.String(name)]);
            }
        }

        return copy;
    }

    // ---- building the emulation -----------------------------------------------------------------

    public EmulationBehaviour BuildBehaviour()
    {
        var b = Behaviour ?? new ProfileBehaviour();
        var defaults = new EmulationBehaviour();
        IReadOnlySet<ConfirmedService>? services = b.Services is { } names
            ? names.Select(BacnetParse.ParseEnum<ConfirmedService>).ToHashSet()
            : DeviceObject?.Find(PropertyIdentifier.ProtocolServicesSupported) is { Error: null } pss && ProfileValue.Load(pss) is [BacnetValue.BitStringValue bits]
                ? EmulationBehaviour.ServicesFrom(bits.Value)
                : null;
        return new EmulationBehaviour
        {
            Services = services,
            UnsupportedService = b.UnsupportedService is { } u ? RecordedReply.Parse(u) : defaults.UnsupportedService,
            UnknownObject = b.UnknownObject is { } uo ? ProfileValue.ParseError(uo) : defaults.UnknownObject,
            UnknownProperty = b.UnknownProperty is { } up ? ProfileValue.ParseError(up) : defaults.UnknownProperty,
            NotAnArray = b.NotAnArray is { } na ? ProfileValue.ParseError(na) : defaults.NotAnArray,
            ScalarsAreArrays = b.ScalarsAreArrays == true,
            InvalidArrayIndex = b.InvalidArrayIndex is { } ia ? ProfileValue.ParseError(ia) : defaults.InvalidArrayIndex,
            WriteDenied = b.WriteDenied is { } wd ? ProfileValue.ParseError(wd) : defaults.WriteDenied,
            ReadAll = b.ReadAll is { } ra ? RecordedReply.Parse(ra) : null,
            LatencyMs = b.LatencyMs,
            CovObjectTypes = b.Cov?.ObjectTypes is { } types ? types.Select(BacnetParse.ParseEnum<ObjectType>).ToHashSet() : null,
            CovNotSupported = b.Cov?.NotSupported is { } ns ? ProfileValue.ParseError(ns) : defaults.CovNotSupported,
            CovFull = b.Cov?.Full is { } full ? ProfileValue.ParseError(full) : defaults.CovFull,
            CovIndefinite = b.Cov?.Indefinite is { } ind ? RecordedReply.Parse(ind) : null,
            CovConfirmed = b.Cov?.Confirmed is { } conf ? RecordedReply.Parse(conf) : null,
            MaxCovLifetime = b.Cov?.MaxLifetime,
            CovLifetimeTooLong = b.Cov?.LifetimeTooLong is { } tl ? RecordedReply.Parse(tl) : defaults.CovLifetimeTooLong,
        };
    }

    public SimDeviceOptions BuildOptions() => new()
    {
        Instance = Device.Instance,
        Name = Name ?? $"Device {Device.Instance}",
        VendorId = Device.VendorId,
        MaxApduAccepted = Device.MaxApdu,
        Segmentation = Device.Segmentation,
        WindowSize = Device.WindowSize,
        MaxCovSubscriptions = Behaviour?.Cov?.Limit ?? Behaviour?.MaxCovSubscriptions ?? 64,
    };

    /// <summary>The objects: recorded ones exactly as recorded, partial ones as standard objects with the known properties laid over.</summary>
    public List<SimObject> BuildObjects()
    {
        var result = new List<SimObject>();
        foreach (var spec in Objects)
        {
            var id = spec.ObjectId;
            if (spec.Partial == true && id.Type == ObjectType.Device)
            {
                continue; // laid over the simulator's own Device object in CreateDevice
            }

            SimObject o;
            if (spec.Partial == true)
            {
                o = SimObjectFactory.Supported.Contains(id.Type) ? SimObjectFactory.Create(id.Type, id.Instance) : new SimObject(id, ProfileValue.FormatObject(id));
                Overlay(o, spec);
            }
            else
            {
                o = BuildRecorded(spec);
            }

            if (spec.Function is { } f)
            {
                o.Function = ValueFunction.Parse(f);
            }

            result.Add(o);
        }

        return result;
    }

    private static SimObject BuildRecorded(ProfileObject spec)
    {
        var o = SimObject.Recorded(spec.ObjectId);
        var pa = spec.Find(PropertyIdentifier.PriorityArray) is { Error: null } paEntry ? ProfileValue.Load(paEntry) : null;
        var rd = spec.Find(PropertyIdentifier.RelinquishDefault) is { Error: null } rdEntry ? ProfileValue.Load(rdEntry) : null;
        var commandable = pa is { Count: 16 } && rd is [_];
        if (commandable)
        {
            o.MakeCommandable(rd![0]);
            for (var i = 0; i < 16; i++)
            {
                if (pa![i] is not BacnetValue.NullValue)
                {
                    o.Command(i + 1, pa[i]);
                }
            }
        }
        else
        {
            o.ReadOnly(PropertyIdentifier.PresentValue, PropertyIdentifier.RelinquishDefault);
        }

        foreach (var e in spec.Properties)
        {
            var p = e.Id;
            if (e.Error is { } error)
            {
                o.SetError(p, ProfileValue.ParseError(error));
            }
            else if (commandable && p is PropertyIdentifier.PresentValue or PropertyIdentifier.PriorityArray or PropertyIdentifier.CurrentCommandPriority)
            {
                o.Place(p);
            }
            else
            {
                o.Set(p, ProfileValue.Load(e));
            }

            Writability(o, e, p);
        }

        return o;
    }

    private static void Writability(SimObject o, ProfileProperty e, PropertyIdentifier p)
    {
        if (e.Writable == true)
        {
            o.Writable(p);
        }
        else if (e.Writable == false)
        {
            o.ReadOnly(p);
        }

        if (e.WriteError is { } we)
        {
            o.SetWriteError(p, ProfileValue.ParseError(we));
        }
    }

    /// <summary>Lay the known properties of a partial object over a standard one.</summary>
    internal static void Overlay(SimObject o, ProfileObject spec)
    {
        foreach (var e in spec.Properties)
        {
            var p = e.Id;
            if (e.Error is { } error)
            {
                o.SetError(p, ProfileValue.ParseError(error));
                continue;
            }

            var value = ProfileValue.Load(e);
            switch (p)
            {
                case PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectType or PropertyIdentifier.PropertyList
                    or PropertyIdentifier.ObjectList or PropertyIdentifier.CurrentCommandPriority or PropertyIdentifier.LocalDate or PropertyIdentifier.LocalTime:
                    break; // worked out by the simulator
                case PropertyIdentifier.PriorityArray when o.IsCommandable && value.Count == 16:
                    for (var i = 0; i < 16; i++)
                    {
                        o.Command(i + 1, value[i] is BacnetValue.NullValue ? null : value[i]);
                    }

                    break;
                case PropertyIdentifier.PresentValue when value is [var pv]:
                    if (!o.IsCommandable)
                    {
                        o.SetPresentValue(pv);
                    }

                    break;
                default:
                    o.Set(p, value);
                    break;
            }

            Writability(o, e, p);
        }
    }

    /// <summary>
    /// An emulated device on <paramref name="network"/> built from this profile, with its recorded behaviour, faults
    /// and (with <paramref name="replay"/>) its recorded replies answered first. <paramref name="adjust"/> changes
    /// the device options the profile gives (the API answers Who-Is to the asker, for example).
    /// </summary>
    public SimulatedDevice CreateDevice(NetworkLayer network, ReplayMode replay = ReplayMode.Off, int? seed = null, bool announce = true, Func<SimDeviceOptions, SimDeviceOptions>? adjust = null)
    {
        var options = BuildOptions() with { AnnounceOnStart = announce };
        if (adjust is not null)
        {
            options = adjust(options);
        }

        if (seed is { } s)
        {
            options = options with { Seed = s };
        }

        var sim = new SimulatedDevice(network, options, BuildObjects()) { Behaviour = BuildBehaviour() };
        if (DeviceObject is { Partial: true } partialDevice)
        {
            Overlay(sim.Device, partialDevice);
        }

        foreach (var f in Faults ?? [])
        {
            sim.Faults.Add(FaultRule.Parse(f));
        }

        if (replay != ReplayMode.Off && Replay is { Count: > 0 })
        {
            var table = new ReplayTable(Replay);
            sim.Intercept = request => table.Answer(request) ?? (replay == ReplayMode.Only ? sim.Behaviour.UnsupportedService.ToServerReply() : null);
        }

        return sim;
    }
}

public enum ReplayMode
{
    /// <summary>Answer from the profile's objects.</summary>
    Off,

    /// <summary>Answer recorded requests with their recorded replies; anything else from the objects.</summary>
    First,

    /// <summary>Answer only recorded requests; anything else gets the recorded unsupported-service reply.</summary>
    Only,
}

/// <summary>Recorded request → reply pairs. A request recorded several times gets its replies in turn.</summary>
public sealed class ReplayTable
{
    private readonly Dictionary<(ConfirmedService, string), List<ServerReply>> _replies = [];
    private readonly Dictionary<(ConfirmedService, string), int> _next = [];
    private readonly Lock _gate = new();

    public ReplayTable(IEnumerable<ReplayEntry> entries)
    {
        foreach (var e in entries)
        {
            var key = (BacnetParse.ParseEnum<ConfirmedService>(e.Service), Normalize(e.Request));
            if (!_replies.TryGetValue(key, out var list))
            {
                _replies[key] = list = [];
            }

            list.Add(ParseReply(e.Reply));
        }
    }

    public int Count => _replies.Count;

    public long Answered { get; private set; }

    public ServerReply? Answer(ConfirmedRequest request)
    {
        var key = (request.Service, Convert.ToHexString(request.ServiceData));
        lock (_gate)
        {
            if (!_replies.TryGetValue(key, out var list))
            {
                return null;
            }

            var i = _next.GetValueOrDefault(key);
            _next[key] = (i + 1) % list.Count;
            Answered++;
            return list[i];
        }
    }

    private static string Normalize(string hex) => Convert.ToHexString(FrameDecoder.ParseHex(hex));

    public static ServerReply ParseReply(string text)
    {
        var p = text.Split(':', 2, StringSplitOptions.TrimEntries);
        return p[0].ToLowerInvariant() switch
        {
            "simple" => new ServerReply.Simple(),
            "complex" when p.Length == 2 => new ServerReply.Complex(FrameDecoder.ParseHex(p[1])),
            "error" when p.Length == 2 => new ServerReply.ErrorReply(FrameDecoder.ParseHex(p[1])),
            "reject" or "abort" or "none" => RecordedReply.Parse(text).ToServerReply(),
            _ => throw new FormatException($"Replay reply '{text}' should be simple, complex:HEX, error:HEX, reject:REASON, abort:REASON or none."),
        };
    }

    public static string FormatReply(ServerReply reply) => reply switch
    {
        ServerReply.Simple => "simple",
        ServerReply.Complex c => "complex:" + Convert.ToHexString(c.ServiceData),
        ServerReply.ErrorReply e => "error:" + Convert.ToHexString(e.ServiceData),
        ServerReply.Reject r => $"reject:{BacnetNames.Of(r.Reason)}",
        ServerReply.Abort a => $"abort:{BacnetNames.Of(a.Reason)}",
        _ => "none",
    };
}
