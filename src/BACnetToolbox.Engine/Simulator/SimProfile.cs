using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>One object in a simulator profile.</summary>
public sealed record SimObjectSpec
{
    /// <summary>Object type: analog-input, ai, … (see <see cref="SimObjectFactory.Supported"/>).</summary>
    public required string Type { get; init; }

    public uint Instance { get; init; } = 1;

    public string? Name { get; init; }

    public string? Description { get; init; }

    /// <summary>Starting Present_Value (Relinquish_Default for commandable objects).</summary>
    public double? Value { get; init; }

    /// <summary>Engineering units of analog objects, e.g. degrees-celsius or 62.</summary>
    public string? Units { get; init; }

    /// <summary>Function Present_Value follows, e.g. sine:19:23:600.</summary>
    public string? Function { get; init; }

    public float? CovIncrement { get; init; }

    /// <summary>State texts of multi-state objects (sets Number_Of_States).</summary>
    public IReadOnlyList<string>? States { get; init; }

    /// <summary>Trend logs: the object whose Present_Value is logged, e.g. analog-input:1.</summary>
    public string? Logs { get; init; }

    /// <summary>Schedules: the object whose Present_Value is commanded, e.g. binary-value:1 (the schedule's values follow its type).</summary>
    public string? Commands { get; init; }

    /// <summary>File objects: a file on this PC whose octets the File object starts with (default: about 2 kB of sample text).</summary>
    public string? Content { get; init; }

    /// <summary>File objects: record access (each line of <see cref="Content"/> is one record) instead of stream access.</summary>
    public bool? RecordAccess { get; init; }

    /// <summary>File objects: Read_Only (writes are then accepted only during a restore).</summary>
    public bool? ReadOnly { get; init; }

    /// <summary>
    /// Event Enrollment objects: what they monitor, e.g. multi-state-value:1 (its Present_Value) or
    /// analog-output:1/high-limit. The algorithm is CHANGE_OF_BITSTRING with <see cref="Bitmask"/>, CHANGE_OF_VALUE with
    /// <see cref="Increment"/>, FLOATING_LIMIT with <see cref="Setpoint"/>, OUT_OF_RANGE for REAL values
    /// (<see cref="HighLimit"/>, <see cref="LowLimit"/>, <see cref="Deadband"/>) and CHANGE_OF_STATE otherwise
    /// (<see cref="AlarmValues"/>).
    /// </summary>
    public string? Monitors { get; init; }

    /// <summary>Event Enrollment objects with CHANGE_OF_STATE: the values that are offnormal (binary 1 = active, multi-state state numbers).</summary>
    public IReadOnlyList<uint>? AlarmValues { get; init; }

    /// <summary>
    /// Event Enrollment objects with CHANGE_OF_BITSTRING: the bits that count, bit 0 first, e.g. "0100" (the fault flag
    /// of Status_Flags); with <see cref="AlarmBits"/>, the masked values that are offnormal (default: the mask itself).
    /// </summary>
    public string? Bitmask { get; init; }

    /// <summary>Event Enrollment objects with CHANGE_OF_BITSTRING: the offnormal values, e.g. ["0100", "1100"].</summary>
    public IReadOnlyList<string>? AlarmBits { get; init; }

    /// <summary>Event Enrollment objects with CHANGE_OF_VALUE: the change that is reported.</summary>
    public float? Increment { get; init; }

    /// <summary>
    /// Event Enrollment objects with FLOATING_LIMIT: the setpoint, e.g. analog-value:1; <see cref="LowLimit"/> and
    /// <see cref="HighLimit"/> are then the distances below and above it (default 2).
    /// </summary>
    public string? Setpoint { get; init; }

    /// <summary>Event Enrollment objects: seconds the condition must hold before the transition.</summary>
    public uint? TimeDelay { get; init; }

    /// <summary>Analog and binary objects: report alarms through this Notification Class (intrinsic reporting). Event Enrollment objects: their class (default 1).</summary>
    public uint? NotificationClass { get; init; }

    /// <summary>Intrinsic reporting on analog objects: High_Limit.</summary>
    public float? HighLimit { get; init; }

    /// <summary>Intrinsic reporting on analog objects: Low_Limit.</summary>
    public float? LowLimit { get; init; }

    /// <summary>Intrinsic reporting on analog objects: Deadband (default 0.5).</summary>
    public float? Deadband { get; init; }

    /// <summary>Trend logs: seconds between samples.</summary>
    public double? IntervalSeconds { get; init; }
}

/// <summary>
/// A simulated device as JSON: Device object settings, objects, and faults. Never put a real device's
/// DCC/Reinitialize password here; <see cref="SimDeviceOptions.Password"/> is a stand-in for testing.
/// </summary>
public sealed record SimProfile
{
    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower) },
    };

    public SimDeviceOptions Device { get; init; } = new();

    public IReadOnlyList<SimObjectSpec> Objects { get; init; } = [];

    /// <summary>Fault rules in <see cref="FaultRule.Parse"/> form.</summary>
    public IReadOnlyList<string> Faults { get; init; } = [];

    /// <summary>MS/TP faults in <see cref="Datalink.Mstp.MstpFaults.Parse"/> form, used when the device is on MS/TP.</summary>
    public string? MstpFaults { get; init; }

    /// <summary>B/IP faults in <see cref="BipFaults.Parse"/> form, used when the device is on B/IP.</summary>
    public string? IpFaults { get; init; }

    public static SimProfile Load(string path) =>
        JsonSerializer.Deserialize<SimProfile>(File.ReadAllText(path), Json) ?? throw new InvalidDataException($"{path} is empty.");

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));

    /// <summary>
    /// A profile from a short list like <c>ai:4,ao:2,av:2,bi:2,bo:2,bv:2,msi:1,mso:1,msv:1,tl:1,sch:1,cal:1</c>: that many objects
    /// of each type, numbered from 1. Inputs follow gentle functions so COV and trend logs have something to show; schedule n
    /// commands binary-value n.
    /// </summary>
    public static SimProfile FromCounts(string counts, SimDeviceOptions device)
    {
        var objects = new List<SimObjectSpec>();
        var parts = counts.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        // With a Notification Class, analog and binary inputs and values report alarms through notification-class 1.
        var alarms = parts.Any(p => BacnetParse.ParseObject((p.LastIndexOf(':') is var c and >= 0 ? p[..c] : p) + ":0").Type == ObjectType.NotificationClass);
        foreach (var part in parts)
        {
            var colon = part.LastIndexOf(':');
            var typeText = colon < 0 ? part : part[..colon];
            var n = colon < 0 ? 1 : int.Parse(part[(colon + 1)..], CultureInfo.InvariantCulture);
            var type = BacnetParse.ParseObject(typeText + ":0").Type;
            for (uint i = 1; i <= n; i++)
            {
                objects.Add(new SimObjectSpec
                {
                    Type = BacnetNames.Of(type),
                    Instance = i,
                    Value = type switch
                    {
                        ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue => 20 + i,
                        ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue => 1,
                        _ => 0,
                    },
                    Function = type switch
                    {
                        ObjectType.AnalogInput => string.Create(CultureInfo.InvariantCulture, $"sine:{18 + i}:{22 + i}:{60 * i}"),
                        ObjectType.BinaryInput => string.Create(CultureInfo.InvariantCulture, $"square:0:1:{30 * i}"),
                        ObjectType.MultiStateInput => string.Create(CultureInfo.InvariantCulture, $"ramp:1:3.99:{90 * i}"),
                        _ => null,
                    },
                    Logs = type == ObjectType.TrendLog ? $"analog-input:{i}" : null,
                    Commands = type == ObjectType.Schedule ? $"binary-value:{i}" : null,

                    // Algorithmic reporting where there is no intrinsic reporting: state 3 ("High") of the multi-state value.
                    Monitors = type == ObjectType.EventEnrollment ? $"multi-state-value:{i}" : null,
                    IntervalSeconds = type == ObjectType.TrendLog ? 10 : null,
                    NotificationClass = alarms && type is ObjectType.AnalogInput or ObjectType.AnalogValue or ObjectType.BinaryInput or ObjectType.BinaryValue ? 1 : null,

                    // The input's sine runs 18+i…22+i (wait for it to pass 21.5+i or 18.5+i); a value sits at 20+i until written.
                    HighLimit = !alarms ? null : type == ObjectType.AnalogInput ? 21.5f + i : type == ObjectType.AnalogValue ? 30 : null,
                    LowLimit = !alarms ? null : type == ObjectType.AnalogInput ? 18.5f + i : type == ObjectType.AnalogValue ? 10 : null,
                });
            }
        }

        // A trend log logs the analog input with its number; without one, the first object with a numeric or binary
        // Present_Value in the profile (so "av:2,tl:1" logs analog-value 1, not a missing object).
        var present = objects.Select(o => $"{o.Type}:{o.Instance}").ToHashSet(StringComparer.Ordinal);
        string[] loggable = ["analog-input", "analog-value", "analog-output", "binary-input", "binary-value", "binary-output", "multi-state-input", "multi-state-value", "multi-state-output"];
        var fallback = loggable.Select(t => $"{t}:1").FirstOrDefault(present.Contains);
        foreach (var o in objects.Where(o => o.Logs is { } l && !present.Contains(l) && fallback is not null).ToList())
        {
            objects[objects.IndexOf(o)] = o with { Logs = fallback };
        }

        return new SimProfile { Device = device, Objects = objects };
    }

    /// <summary>Make the objects and parse the fault rules.</summary>
    public (List<SimObject> Objects, List<FaultRule> Faults) Build()
    {
        var objects = new List<SimObject>();
        foreach (var spec in Objects)
        {
            var type = BacnetParse.ParseObject(spec.Type + ":0").Type;
            var monitors = spec.Monitors?.Split('/', 2);
            var source = (spec.Logs ?? spec.Commands ?? monitors?[0]) is { } reference ? BacnetParse.ParseObject(reference) : (ObjectIdentifier?)null;
            var o = SimObjectFactory.Create(type, spec.Instance, spec.Name, source);
            if (spec.Description is { } d)
            {
                o.Set(PropertyIdentifier.Description, BacnetValue.String(d));
            }

            if (spec.States is { Count: > 0 } states)
            {
                o.Set(PropertyIdentifier.NumberOfStates, BacnetValue.Unsigned((ulong)states.Count));
                o.Set(PropertyIdentifier.StateText, [.. states.Select(BacnetValue.String)]);
            }

            if (spec.Value is { } v)
            {
                o.SetPresentValue(type switch
                {
                    ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue => BacnetValue.Real((float)v),
                    ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => BacnetValue.Enumerated(v != 0 ? 1u : 0u),
                    _ => BacnetValue.Unsigned((ulong)Math.Max(1, v)),
                });
            }

            if (spec.Units is { } units)
            {
                o.Set(PropertyIdentifier.Units, BacnetValue.Enumerated((uint)BacnetParse.ParseEnum<EngineeringUnits>(units)));
            }

            if (spec.CovIncrement is { } inc)
            {
                o.Set(PropertyIdentifier.CovIncrement, BacnetValue.Real(inc));
            }

            if (spec.Function is { } f)
            {
                o.Function = ValueFunction.Parse(f);
            }

            if (type == ObjectType.File && (spec.Content is not null || spec.RecordAccess == true || spec.ReadOnly == true))
            {
                var octets = spec.Content is { } path ? File.ReadAllBytes(path) : o.File!.Octets;
                var file = spec.RecordAccess == true
                    ? new SimFile(true, System.Text.Encoding.UTF8.GetString(octets).TrimEnd('\n').Split('\n').Select(l => System.Text.Encoding.UTF8.GetBytes(l.TrimEnd('\r'))))
                    : new SimFile(false, [octets]);
                var fresh = SimObjectFactory.Create(ObjectType.File, spec.Instance, spec.Name);
                SimObjectFactory.File(fresh, file, spec.RecordAccess == true ? "text/csv" : "text/plain", spec.ReadOnly == true);
                if (spec.Description is { } text)
                {
                    fresh.Set(PropertyIdentifier.Description, BacnetValue.String(text));
                }

                o = fresh;
            }

            if (type == ObjectType.EventEnrollment)
            {
                var watched = source ?? new ObjectIdentifier(ObjectType.MultiStateValue, 1);
                var property = monitors is [_, var p] ? BacnetParse.ParseProperty(p) : PropertyIdentifier.PresentValue;
                var delay = spec.TimeDelay ?? 0;
                var real = property != PropertyIdentifier.PresentValue || watched.Type is ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue;
                EventParameter parameter = spec.Bitmask is { } mask
                    ? new EventParameter.ChangeOfBitstring(delay, BacnetBitString.Parse(mask), [.. (spec.AlarmBits ?? [mask]).Select(BacnetBitString.Parse)])
                    : spec.Increment is { } increment
                    ? new EventParameter.ChangeOfValue(delay, null, increment)
                    : spec.Setpoint?.Split('/', 2) is { } sp
                    ? new EventParameter.FloatingLimit(delay, new DeviceObjectPropertyReference(BacnetParse.ParseObject(sp[0]), sp is [_, var spp] ? BacnetParse.ParseProperty(spp) : PropertyIdentifier.PresentValue),
                        spec.LowLimit ?? 2, spec.HighLimit ?? 2, spec.Deadband ?? 0.5f)
                    : spec.AlarmValues is { Count: > 0 } alarmValues
                    ? new EventParameter.ChangeOfState(delay, [.. alarmValues.Select(a => EventParameter.StateOf(watched.Type is ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue ? BacnetValue.Enumerated(a) : BacnetValue.Unsigned(a)))])
                    : real || spec.HighLimit is not null || spec.LowLimit is not null
                        ? new EventParameter.OutOfRange(delay, spec.LowLimit ?? 0, spec.HighLimit ?? 100, spec.Deadband ?? 0.5f)
                        : SimObjectFactory.DefaultParameter(watched.Type) switch { EventParameter.ChangeOfState c => c with { TimeDelay = delay }, var other => other };
                SimObjectFactory.EventEnrollment(o, new DeviceObjectPropertyReference(watched, property), parameter, spec.NotificationClass ?? 1);
            }
            else if (spec.NotificationClass is { } nc)
            {
                SimObjectFactory.IntrinsicReporting(o, nc, spec.HighLimit ?? 100, spec.LowLimit ?? 0, spec.Deadband ?? 0.5f);
            }

            if (o.Trend is { } trend && spec.IntervalSeconds is { } seconds)
            {
                trend.Interval = TimeSpan.FromSeconds(seconds);
                o.Set(PropertyIdentifier.LogInterval, BacnetValue.Unsigned((ulong)Math.Round(seconds * 100)));
            }

            objects.Add(o);
        }

        return (objects, [.. Faults.Select(FaultRule.Parse)]);
    }
}
