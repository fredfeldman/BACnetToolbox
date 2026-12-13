using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Scripting;

/// <summary>
/// What a device script sees. Members are used by name in the script:
/// <code>
/// Every(5, () => Obj("ai:1").Value = 20 + 2 * Math.Sin(Elapsed / 60));
/// OnWrite("ao:1", "present-value", w => Obj("ai:2").Value = w.Number ?? 0);
/// OnWriting("av:1", "present-value", w => { if (w.Number > 30) w.Deny("property:value-out-of-range"); });
/// OnRequest(r => { if (r.Service == "reinitialize-device") r.Error("security:password-failure"); });
/// </code>
/// </summary>
public sealed class ScriptGlobals
{
    private readonly DeviceScript _script;

    internal ScriptGlobals(DeviceScript script)
    {
        _script = script;
        Device = new ScriptDevice(script.Device);
    }

    public ScriptDevice Device { get; }

    /// <summary>Seeded random numbers (the same run after run).</summary>
    public Random Random => _script.Random;

    /// <summary>The device's clock.</summary>
    public DateTime Now => _script.Device.Now;

    /// <summary>Seconds since the script started.</summary>
    public double Elapsed => _script.Elapsed.TotalSeconds;

    /// <summary>An object of the device: "ai:1", "analog-input:1", "2:1".</summary>
    public ScriptObject Obj(string id) => new(_script.Device, ParseObject(id));

    /// <summary>Run <paramref name="action"/> every <paramref name="seconds"/> seconds.</summary>
    public void Every(double seconds, Action action) => _script.AddTimer(TimeSpan.FromSeconds(seconds), action);

    public void Every(TimeSpan period, Action action) => _script.AddTimer(period, action);

    /// <summary>After a write from the network to <paramref name="obj"/>/<paramref name="property"/> (null: any) is applied.</summary>
    public void OnWrite(string? obj, string? property, Action<WriteEvent> handler) => _script.AddWrite(Filter(obj, property), handler, before: false);

    public void OnWrite(Action<WriteEvent> handler) => OnWrite(null, null, handler);

    /// <summary>Before a write is applied: the handler may <see cref="WriteEvent.Deny"/> it.</summary>
    public void OnWriting(string? obj, string? property, Action<WriteEvent> handler) => _script.AddWrite(Filter(obj, property), handler, before: true);

    public void OnWriting(Action<WriteEvent> handler) => OnWriting(null, null, handler);

    /// <summary>Each confirmed request, before the device answers: the handler may answer it instead (Error, Reject, Abort, Drop).</summary>
    public void OnRequest(Action<RequestEvent> handler) => _script.AddRequest(handler);

    /// <summary>Write a line to the device log.</summary>
    public void Log(string text) => _script.Write(text);

    private static (ObjectIdentifier? Object, PropertyIdentifier? Property) Filter(string? obj, string? property) =>
        (obj is null or "*" ? null : ParseObject(obj), property is null or "*" ? null : BacnetParse.ParseProperty(property.ToLowerInvariant()));

    internal static ObjectIdentifier ParseObject(string id) => BacnetParse.ParseObject(id.Trim().ToLowerInvariant());
}

/// <summary>The device itself, for scripts.</summary>
public sealed class ScriptDevice(SimulatedDevice device)
{
    public uint Instance => device.Id.Instance;

    public string Name => device.Options.Name;

    public long Requests => device.RequestsReceived;

    /// <summary>Stop answering (and announcing) altogether, as if switched off; false to come back.</summary>
    public bool Offline
    {
        get => device.DeviceFaults.Offline;
        set => device.DeviceFaults = device.DeviceFaults with { Offline = value };
    }

    public IEnumerable<ScriptObject> Objects => device.Objects.Select(o => new ScriptObject(device, o.Id));
}

/// <summary>One object, for scripts. Reads and writes go straight to the device (writes need no write access).</summary>
public sealed class ScriptObject(SimulatedDevice device, ObjectIdentifier id)
{
    public ObjectIdentifier Id { get; } = id;

    public string Name => device.Find(Id)?.Name ?? throw new InvalidOperationException($"The device has no {Id}.");

    /// <summary>Present_Value as a number (analog, binary 0/1, multi-state); setting it sets Relinquish_Default on commandable objects.</summary>
    public double Value
    {
        get => Number("present-value") ?? double.NaN;
        set => Set("present-value", value);
    }

    public bool OutOfService
    {
        get => Get("out-of-service") is [BacnetValue.BooleanValue { Value: true }];
        set => Set("out-of-service", value);
    }

    /// <summary>The priority now in control (null: Relinquish_Default, or not commandable).</summary>
    public int? ActivePriority => device.Find(Id)?.ActivePriority;

    /// <summary>A property's values (null if the device gives an error for it).</summary>
    public IReadOnlyList<BacnetValue>? Get(string property) => device.ReadValue(Id, BacnetParse.ParseProperty(property.ToLowerInvariant())).Value;

    /// <summary>A property as a number (Real, Double, Unsigned, Signed, Enumerated, Boolean).</summary>
    public double? Number(string property) => Get(property) switch
    {
        [BacnetValue.RealValue r] => r.Value,
        [BacnetValue.DoubleValue d] => d.Value,
        [BacnetValue.UnsignedValue u] => u.Value,
        [BacnetValue.SignedValue s] => s.Value,
        [BacnetValue.EnumeratedValue e] => e.Value,
        [BacnetValue.BooleanValue b] => b.Value ? 1 : 0,
        _ => null,
    };

    public string? Text(string property) => Get(property) is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null;

    /// <summary>
    /// Set a property. Numbers take the type the property has now (Real, Unsigned, Enumerated, …); for Present_Value
    /// the object type decides. Strings, booleans and <see cref="BacnetValue"/>s are used as they are.
    /// </summary>
    public void Set(string property, object? value)
    {
        var p = BacnetParse.ParseProperty(property.ToLowerInvariant());
        var current = p == PropertyIdentifier.PresentValue ? null : device.ReadValue(Id, p).Value;
        device.SetProperty(Id, p, [Convert(value, current, p)]);
    }

    private BacnetValue Convert(object? value, IReadOnlyList<BacnetValue>? current, PropertyIdentifier p)
    {
        if (value is BacnetValue bv)
        {
            return bv;
        }

        if (value is null)
        {
            return BacnetValue.Null;
        }

        if (value is bool flag)
        {
            return BacnetValue.Of(flag);
        }

        if (value is string text)
        {
            return BacnetValue.String(text);
        }

        var n = System.Convert.ToDouble(value, System.Globalization.CultureInfo.InvariantCulture);
        if (p == PropertyIdentifier.PresentValue)
        {
            return Id.Type switch
            {
                ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => BacnetValue.Enumerated(n != 0 ? 1u : 0u),
                ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue => BacnetValue.Unsigned((ulong)Math.Max(1, Math.Round(n))),
                ObjectType.IntegerValue => BacnetValue.Signed((long)Math.Round(n)),
                ObjectType.PositiveIntegerValue => BacnetValue.Unsigned((ulong)Math.Max(0, Math.Round(n))),
                ObjectType.LargeAnalogValue => BacnetValue.Double(n),
                _ => BacnetValue.Real((float)n),
            };
        }

        return current switch
        {
            [BacnetValue.UnsignedValue] => BacnetValue.Unsigned((ulong)Math.Max(0, Math.Round(n))),
            [BacnetValue.SignedValue] => BacnetValue.Signed((long)Math.Round(n)),
            [BacnetValue.EnumeratedValue] => BacnetValue.Enumerated((uint)Math.Max(0, Math.Round(n))),
            [BacnetValue.DoubleValue] => BacnetValue.Double(n),
            [BacnetValue.BooleanValue] => BacnetValue.Of(n != 0),
            _ => BacnetValue.Real((float)n),
        };
    }

    public override string ToString() => ProfileValue.FormatObject(Id);
}

/// <summary>A write from the network, for <see cref="ScriptGlobals.OnWrite(string?, string?, Action{WriteEvent})"/>.</summary>
public sealed class WriteEvent(PropertyWrite write)
{
    public string Object { get; } = ProfileValue.FormatObject(write.Object);

    public string Property { get; } = ProfileValue.PropertyName(write.Property);

    public IReadOnlyList<BacnetValue> Values { get; } = write.Value;

    public int? Priority { get; } = write.Priority;

    /// <summary>The value written as a number, if it is one (null for Null, i.e. relinquish).</summary>
    public double? Number => write.Value switch
    {
        [BacnetValue.RealValue r] => r.Value,
        [BacnetValue.DoubleValue d] => d.Value,
        [BacnetValue.UnsignedValue u] => u.Value,
        [BacnetValue.SignedValue s] => s.Value,
        [BacnetValue.EnumeratedValue e] => e.Value,
        [BacnetValue.BooleanValue b] => b.Value ? 1 : 0,
        _ => null,
    };

    public string? Text => write.Value is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null;

    internal BacnetError? Denied { get; private set; }

    /// <summary>Refuse the write (only in <c>OnWriting</c>) with an error such as "property:value-out-of-range".</summary>
    public void Deny(string error = "property:write-access-denied") => Denied = ProfileValue.ParseError(error);
}

/// <summary>A confirmed request, for <see cref="ScriptGlobals.OnRequest"/>.</summary>
public sealed class RequestEvent(ConfirmedRequest request)
{
    private readonly Lazy<(string? Object, string? Property)> _target = new(() => Target(request));

    /// <summary>"read-property", "write-property", …</summary>
    public string Service { get; } = BacnetNames.Of(request.Service);

    /// <summary>Who sent it.</summary>
    public string Source { get; } = request.Source.ToString();

    /// <summary>The object of a ReadProperty/WriteProperty/SubscribeCOV/ReadRange request ("analog-input:1").</summary>
    public string? Object => _target.Value.Object;

    /// <summary>The property of a ReadProperty/WriteProperty/ReadRange request ("present-value").</summary>
    public string? Property => _target.Value.Property;

    /// <summary>The request is about <paramref name="obj"/> ("av:2", any spelling) and, if given, <paramref name="property"/>.</summary>
    public bool Targets(string obj, string? property = null) =>
        Object is { } o && o == ProfileValue.FormatObject(ScriptGlobals.ParseObject(obj))
        && (property is null || Property == ProfileValue.PropertyName(BacnetParse.ParseProperty(property.ToLowerInvariant())));

    internal ServerReply? Reply { get; private set; }

    public void Error(string error) => Reply = RecordedReply.Of(ProfileValue.ParseError(error)).ToServerReply();

    public void Reject(string reason = "other") => Reply = RecordedReply.Parse("reject:" + reason).ToServerReply();

    public void Abort(string reason = "other") => Reply = RecordedReply.Parse("abort:" + reason).ToServerReply();

    /// <summary>Do not answer: the client times out.</summary>
    public void Drop() => Reply = new ServerReply.None();

    private static (string?, string?) Target(ConfirmedRequest r) => r.Service switch
    {
        ConfirmedService.ReadProperty when ServiceCodec.Decode<ReadPropertyRequest>(r.ServiceData).Value is { } x => (ProfileValue.FormatObject(x.ObjectId), ProfileValue.PropertyName(x.Property)),
        ConfirmedService.WriteProperty when ServiceCodec.Decode<WritePropertyRequest>(r.ServiceData).Value is { } x => (ProfileValue.FormatObject(x.ObjectId), ProfileValue.PropertyName(x.Property)),
        ConfirmedService.SubscribeCov when ServiceCodec.Decode<SubscribeCovRequest>(r.ServiceData).Value is { } x => (ProfileValue.FormatObject(x.MonitoredObject), null),
        ConfirmedService.ReadRange when ServiceCodec.Decode<ReadRangeRequest>(r.ServiceData).Value is { } x => (ProfileValue.FormatObject(x.ObjectId), ProfileValue.PropertyName(x.Property)),
        _ => (null, null),
    };
}
