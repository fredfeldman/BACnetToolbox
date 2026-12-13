using System.Collections.Concurrent;
using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Compliance;

public sealed record ComplianceOptions
{
    /// <summary>
    /// Run the checks that write: commanding a value object at a free priority (then relinquishing it), a
    /// wrong-datatype write, a write to a read-only property, and COV changes. Outputs are never picked
    /// automatically; name one with <see cref="TestObject"/> if it is safe to move.
    /// </summary>
    public bool WriteTests { get; init; }

    /// <summary>DeviceCommunicationControl: disable for one minute (the device re-enables itself if we fail to), then enable.</summary>
    public bool DccTest { get; init; }

    /// <summary>The device's DCC/Reinitialize password, if it has one.</summary>
    public string? Password { get; init; }

    /// <summary>Object for the commandable and COV checks (default: the first commandable value object).</summary>
    public ObjectIdentifier? TestObject { get; init; }

    /// <summary>Objects checked one by one (the device object always included).</summary>
    public int MaxObjects { get; init; } = 500;

    /// <summary>How long to wait for COV notifications and I-Am/I-Have answers.</summary>
    public TimeSpan Wait { get; init; } = TimeSpan.FromSeconds(4);

    /// <summary>PICS and EDE documents to compare with the device.</summary>
    public IReadOnlyList<DeviceClaims> Claims { get; init; } = [];
}

/// <summary>
/// The compliance check for one device, modelled on [135.1] and the BTL test plan but not a substitute for
/// them: the device object, every object's required properties and datatypes, the error each bad request
/// must get, the services the device claims, and (with consent) commanding, COV and DCC. Read-only unless
/// <see cref="ComplianceOptions.WriteTests"/> or <see cref="ComplianceOptions.DccTest"/>.
/// </summary>
public sealed partial class ComplianceChecker(BacnetClient client, ComplianceOptions? options = null)
{
    private const string Dev = "Device", Obj = "Objects", Err = "Errors", Svc = "Services", Cmd = "Commandable", Cov = "COV", Dcc = "DCC", Mstp = "MS/TP";

    private readonly ComplianceOptions _o = options ?? new ComplianceOptions();
    private readonly DeviceExplorer _explorer = new(client);
    private readonly CheckLog _log = new();
    private BacnetAddress _at = null!;
    private ObjectIdentifier _device;
    private DiscoveredDevice _discovered = null!;
    private int _revision;
    private BacnetBitString? _services;
    private BacnetBitString? _objectTypes;
    private List<ObjectIdentifier> _objectList = [];
    private readonly Dictionary<ObjectIdentifier, IReadOnlyList<ReadResult>> _read = [];
    private readonly HashSet<int> _worked = [];
    private readonly HashSet<int> _refused = [];

    public event Action<CheckResult>? Progress
    {
        add => _log.Added += value;
        remove => _log.Added -= value;
    }

    public async Task<ComplianceReport> RunAsync(DiscoveredDevice device, CancellationToken ct = default)
    {
        var started = DateTime.UtcNow;
        _discovered = device;
        _at = device.Address;
        _device = device.IAm.Device;
        var oversizeBefore = client.OversizeReplies;

        await DeviceObjectAsync(ct).ConfigureAwait(false);
        await ObjectsAsync(ct).ConfigureAwait(false);
        await ErrorsAsync(ct).ConfigureAwait(false);
        await ServicesAsync(ct).ConfigureAwait(false);
        await WhoIsAsync(ct).ConfigureAwait(false);
        var test = await PickTestObjectAsync(ct).ConfigureAwait(false);
        await CommandableAsync(test, ct).ConfigureAwait(false);
        await CovAsync(test, ct).ConfigureAwait(false);
        await DccAsync(ct).ConfigureAwait(false);
        _log.Skip("device.reinitialize", Dcc, "ReinitializeDevice", "135 §16.4", "Not run: it would restart the device.");
        _log.Skip("mstp.timing", Mstp, "Reply and token timing", "135 §9.5.6", "Measured passively: 'bactb mstp capture' reports reply delays against Treply_delay and token use against Tusage_timeout for every node.");

        var oversize = client.OversizeReplies - oversizeBefore;
        _log.Start();
        _log.Expect("services.max-apdu-honoured", Svc, "Replies fit the Max_APDU we announced", "135 §20.1.2.5",
            oversize == 0 ? [] : [$"{oversize} replies were longer than our {client.MaxApduAccepted} octets"],
            $"largest reply {client.LargestReply} octets, ours {client.MaxApduAccepted}");

        foreach (var claims in _o.Claims)
        {
            await ClaimsAsync(claims, ct).ConfigureAwait(false);
        }

        var name = _read.GetValueOrDefault(_device)?.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectName)?.Value is [BacnetValue.CharacterStringValue s] ? s.Value.Value : "";
        return new ComplianceReport($"{BacnetNames.Of(_device.Type)}:{_device.Instance} {name}".Trim(), _at.ToString(), started, DateTime.UtcNow - started, [.. _log.Results]);
    }

    // ---- helpers --------------------------------------------------------------------------------

    private static string Name(ObjectIdentifier id) => $"{BacnetNames.Of(id.Type)}:{id.Instance}";

    private static string Name(BacnetError e) => $"{BacnetNames.Of(e.Class)}/{BacnetNames.Of(e.Code)}";

    /// <summary>What a request got: an exception (service error/reject/abort or timeout), or null for success.</summary>
    private static async Task<Exception?> OutcomeAsync(Func<Task> request)
    {
        try
        {
            await request().ConfigureAwait(false);
            return null;
        }
        catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
        {
            return ex;
        }
    }

    private static string Describe(Exception? outcome) => outcome switch
    {
        null => "success",
        BacnetServiceException { BasicError: { } e } => $"error {Name(e)}",
        BacnetServiceException { RejectReason: { } r } => $"reject {BacnetNames.Of(r)}",
        BacnetServiceException { AbortReason: { } a } => $"abort {BacnetNames.Of(a)}",
        TimeoutException => "no answer",
        _ => outcome.Message,
    };

    private async Task ExpectErrorAsync(string id, string group, string title, string reference, ErrorClass cls, ErrorCode code, Func<Task> request)
    {
        _log.Start();
        var outcome = await OutcomeAsync(request).ConfigureAwait(false);
        var expected = $"{BacnetNames.Of(cls)}/{BacnetNames.Of(code)}";
        if (outcome is BacnetServiceException { BasicError: { } e } && e.Class == cls && e.Code == code)
        {
            _log.Pass(id, group, title, reference, $"error {expected}");
        }
        else
        {
            _log.Fail(id, group, title, reference, $"expected error {expected}, got {Describe(outcome)}");
        }
    }

    private IReadOnlyList<BacnetValue>? Value(ObjectIdentifier obj, PropertyIdentifier p) =>
        _read.GetValueOrDefault(obj)?.FirstOrDefault(r => r.Property == p)?.Value;

    private uint? UnsignedOf(ObjectIdentifier obj, PropertyIdentifier p) => Value(obj, p) is [BacnetValue.UnsignedValue u] ? (uint)u.Value : null;

    private bool Claims(int bit) => _services is { } s && bit < s.Count && s[bit];

    // ---- device object --------------------------------------------------------------------------

    private async Task DeviceObjectAsync(CancellationToken ct)
    {
        _log.Start();
        var wanted = ObjectRequirements.For(ObjectType.Device, 99).Select(r => r.Property)
            .Concat([PropertyIdentifier.MaxSegmentsAccepted, PropertyIdentifier.ApduSegmentTimeout, PropertyIdentifier.ProtocolRevision])
            .Where(p => p != PropertyIdentifier.ObjectList).Distinct().ToList();
        var rows = (await _explorer.ReadPropertiesAsync(_at, _device, wanted, ct).ConfigureAwait(false)).ToList();
        rows.Add(await _explorer.ReadOneAsync(_at, _device, PropertyIdentifier.ObjectList, ct).ConfigureAwait(false));
        _read[_device] = rows;
        _revision = (int)(UnsignedOf(_device, PropertyIdentifier.ProtocolRevision) ?? 0);
        _services = Value(_device, PropertyIdentifier.ProtocolServicesSupported) is [BacnetValue.BitStringValue sb] ? sb.Value : null;
        _objectTypes = Value(_device, PropertyIdentifier.ProtocolObjectTypesSupported) is [BacnetValue.BitStringValue ob] ? ob.Value : null;
        _objectList = Value(_device, PropertyIdentifier.ObjectList)?.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value).ToList() ?? [];

        var problems = new List<string>();
        foreach (var req in ObjectRequirements.For(ObjectType.Device, _revision))
        {
            var row = rows.FirstOrDefault(r => r.Property == req.Property);
            if (row is null || row.Error is not null)
            {
                problems.Add($"{BacnetNames.Of(req.Property)}: {(row?.Error is { } e ? Name(e) : "not returned")}");
            }
            else if (ObjectRequirements.CheckValue(ObjectType.Device, req.Property, req.Kind, row.Value!) is { } bad)
            {
                problems.Add(bad);
            }
        }

        _log.Expect("device.required-properties", Dev, "Device object has every required property, with the right datatype", "135 §12.11", problems,
            $"Protocol_Revision {_revision}");

        _log.Start();
        var identity = new List<string>();
        if (Value(_device, PropertyIdentifier.ObjectIdentifier) is [BacnetValue.ObjectIdValue oid] && oid.Value != _device)
        {
            identity.Add($"Object_Identifier is {Name(oid.Value)}, I-Am says {Name(_device)}");
        }

        var iam = _discovered.IAm;
        if (UnsignedOf(_device, PropertyIdentifier.VendorIdentifier) is { } vendor && vendor != iam.VendorId)
        {
            identity.Add($"Vendor_Identifier {vendor}, I-Am says {iam.VendorId}");
        }

        if (UnsignedOf(_device, PropertyIdentifier.MaxApduLengthAccepted) is { } maxApdu)
        {
            if (maxApdu != iam.MaxApduLengthAccepted)
            {
                identity.Add($"Max_APDU_Length_Accepted {maxApdu}, I-Am says {iam.MaxApduLengthAccepted}");
            }

            if (maxApdu is < 50 or > 1476)
            {
                identity.Add($"Max_APDU_Length_Accepted {maxApdu} is outside 50–1476");
            }
        }

        if (Value(_device, PropertyIdentifier.SegmentationSupported) is [BacnetValue.EnumeratedValue seg] && (Segmentation)seg.Value != iam.Segmentation)
        {
            identity.Add($"Segmentation_Supported {BacnetNames.Of((Segmentation)seg.Value)}, I-Am says {BacnetNames.Of(iam.Segmentation)}");
        }

        if (UnsignedOf(_device, PropertyIdentifier.ProtocolVersion) is { } version && version != 1)
        {
            identity.Add($"Protocol_Version {version}, must be 1");
        }

        _log.Expect("device.identity", Dev, "Device object agrees with its I-Am", "135 §16.10, §12.11", identity);

        _log.Start();
        var segmented = iam.Segmentation != Segmentation.NoSegmentation;
        var segProblems = new List<string>();
        if (segmented)
        {
            foreach (var p in new[] { PropertyIdentifier.MaxSegmentsAccepted, PropertyIdentifier.ApduSegmentTimeout })
            {
                if (_read[_device].FirstOrDefault(r => r.Property == p) is not { Error: null })
                {
                    segProblems.Add($"{BacnetNames.Of(p)} missing although the device segments");
                }
            }
        }

        _log.Expect("device.segmentation-properties", Dev, "Segmentation properties present when segmentation is supported", "135 §12.11.21–22", segProblems,
            segmented ? BacnetNames.Of(iam.Segmentation) : "device does not segment");

        _log.Start();
        var listProblems = new List<string>();
        if (_objectList.Count == 0)
        {
            listProblems.Add("Object_List could not be read");
        }
        else
        {
            if (!_objectList.Contains(_device))
            {
                listProblems.Add("the device object is not in its own Object_List");
            }

            foreach (var dup in _objectList.GroupBy(x => x).Where(g => g.Count() > 1))
            {
                listProblems.Add($"{Name(dup.Key)} listed {dup.Count()} times");
            }

            var size = await OutcomeOrValueAsync(() => client.ReadPropertyAsync(_at, _device, PropertyIdentifier.ObjectList, 0, ct)).ConfigureAwait(false);
            if (size.Value is [BacnetValue.UnsignedValue n] && (int)n.Value != _objectList.Count)
            {
                listProblems.Add($"Object_List[0] says {n.Value}, the list has {_objectList.Count}");
            }
            else if (size.Error is { } e)
            {
                listProblems.Add($"Object_List[0]: {Describe(e)}");
            }
        }

        _log.Expect("device.object-list", Dev, "Object_List is complete and consistent", "135 §12.11.17", listProblems, $"{_objectList.Count} objects");

        _log.Start();
        var typeProblems = new List<string>();
        if (_objectTypes is null)
        {
            typeProblems.Add("Protocol_Object_Types_Supported could not be read");
        }
        else
        {
            foreach (var type in _objectList.Select(x => x.Type).Distinct().Where(t => (int)t < 128))
            {
                if ((int)type >= _objectTypes.Count || !_objectTypes[(int)type])
                {
                    typeProblems.Add($"{BacnetNames.Of(type)} objects exist but the type is not in Protocol_Object_Types_Supported");
                }
            }
        }

        _log.Expect("device.object-types-supported", Dev, "Protocol_Object_Types_Supported covers every object in Object_List", "135 §12.11.15", typeProblems);
    }

    private static async Task<(T? Value, Exception? Error)> OutcomeOrValueAsync<T>(Func<Task<T>> request)
        where T : class
    {
        try
        {
            return (await request().ConfigureAwait(false), null);
        }
        catch (Exception ex) when (ex is BacnetServiceException or TimeoutException)
        {
            return (null, ex);
        }
    }

    // ---- objects --------------------------------------------------------------------------------

    private async Task ObjectsAsync(CancellationToken ct)
    {
        _log.Start();
        var objects = _objectList.Where(x => x != _device).Take(Math.Max(0, _o.MaxObjects - 1)).ToList();
        var missing = new List<string>();
        var datatypes = new List<string>();
        var identity = new List<string>();
        var unreadable = new List<string>();
        var propertyList = new List<string>();
        var priorityArrays = new List<string>();
        var names = new Dictionary<string, List<ObjectIdentifier>>(StringComparer.Ordinal);
        if (Value(_device, PropertyIdentifier.ObjectName) is [BacnetValue.CharacterStringValue dn])
        {
            names[dn.Value.Value] = [_device];
        }

        foreach (var id in objects)
        {
            ct.ThrowIfCancellationRequested();
            var reqs = ObjectRequirements.For(id.Type, _revision);
            IReadOnlyList<ReadResult> rows;
            try
            {
                rows = await _explorer.ReadPropertiesAsync(_at, id, [.. reqs.Select(r => r.Property)], ct).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                unreadable.Add($"{Name(id)}: no answer");
                continue;
            }

            _read[id] = rows;
            if (rows.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectIdentifier)?.Error is { Class: ErrorClass.Object, Code: ErrorCode.UnknownObject })
            {
                unreadable.Add($"{Name(id)} is in Object_List but the device says unknown-object");
                continue;
            }

            foreach (var req in reqs)
            {
                var row = rows.FirstOrDefault(r => r.Property == req.Property);
                if (row?.Error is { Class: ErrorClass.Property, Code: ErrorCode.ReadAccessDenied } && req.Property == PropertyIdentifier.LogBuffer)
                {
                    // Log_Buffer may be readable only with ReadRange [135 §12.25.15]: refusing ReadProperty is allowed.
                }
                else if (row?.Error is { } e)
                {
                    missing.Add($"{Name(id)} {BacnetNames.Of(req.Property)}: {Name(e)}");
                }
                else if (row?.Value is null)
                {
                    missing.Add($"{Name(id)} {BacnetNames.Of(req.Property)}: not returned");
                }
                else if (ObjectRequirements.CheckValue(id.Type, req.Property, req.Kind, row.Value) is { } bad)
                {
                    datatypes.Add($"{Name(id)}: {bad}");
                }
            }

            if (Value(id, PropertyIdentifier.ObjectIdentifier) is [BacnetValue.ObjectIdValue oid] && oid.Value != id)
            {
                identity.Add($"{Name(id)} says its Object_Identifier is {Name(oid.Value)}");
            }

            if (Value(id, PropertyIdentifier.ObjectType) is [BacnetValue.EnumeratedValue t] && t.Value != (uint)id.Type)
            {
                identity.Add($"{Name(id)} says its Object_Type is {BacnetNames.Of((ObjectType)t.Value)}");
            }

            if (Value(id, PropertyIdentifier.ObjectName) is [BacnetValue.CharacterStringValue n])
            {
                if (n.Value.Value.Length == 0)
                {
                    identity.Add($"{Name(id)} has an empty Object_Name");
                }

                if (!names.TryGetValue(n.Value.Value, out var list))
                {
                    names[n.Value.Value] = list = [];
                }

                list.Add(id);
            }

            if (_revision >= 14 && Value(id, PropertyIdentifier.PropertyList) is { } pl)
            {
                var listed = pl.OfType<BacnetValue.EnumeratedValue>().Select(v => (PropertyIdentifier)v.Value).ToHashSet();
                foreach (var never in new[] { PropertyIdentifier.ObjectIdentifier, PropertyIdentifier.ObjectName, PropertyIdentifier.ObjectType, PropertyIdentifier.PropertyList })
                {
                    if (listed.Contains(never))
                    {
                        propertyList.Add($"{Name(id)} lists {BacnetNames.Of(never)} in Property_List");
                    }
                }

                foreach (var req in reqs.Where(r => r.Property is not (PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectName or PropertyIdentifier.ObjectType or PropertyIdentifier.PropertyList)))
                {
                    if (!listed.Contains(req.Property) && rows.Any(r => r.Property == req.Property && r.Error is null))
                    {
                        propertyList.Add($"{Name(id)} Property_List leaves out {BacnetNames.Of(req.Property)}");
                    }
                }
            }

            if (Value(id, PropertyIdentifier.PriorityArray) is { } pa && pa.Count != 16)
            {
                priorityArrays.Add($"{Name(id)} Priority_Array has {pa.Count} entries");
            }
        }

        var skipped = _objectList.Count - 1 - objects.Count;
        var note = $"{objects.Count + 1} objects" + (skipped > 0 ? $" ({skipped} more not checked: --max-objects)" : "");
        var unknownTypes = objects.Select(x => x.Type).Distinct().Where(t => !ObjectRequirements.IsKnown(t)).Select(t => BacnetNames.Of(t)).ToList();
        _log.Expect("objects.readable", Obj, "Every object in Object_List answers", "135 §12.11.17", unreadable, note);
        _log.Expect("objects.required-properties", Obj, "Every object has its required properties", "135 §12", missing,
            note + (unknownTypes.Count > 0 ? $"; only the common properties checked for {string.Join(", ", unknownTypes)}" : ""));
        _log.Expect("objects.datatypes", Obj, "Required properties have the right datatype", "135 §12, §21", datatypes);
        _log.Expect("objects.identity", Obj, "Object_Identifier, Object_Type and Object_Name agree with Object_List", "135 §12.1", identity);
        _log.Expect("objects.unique-names", Obj, "Object_Name is unique in the device", "135 §12.1.2",
            [.. names.Where(kv => kv.Value.Count > 1).Select(kv => $"\"{kv.Key}\" used by {string.Join(", ", kv.Value.Select(Name))}")]);
        if (_revision >= 14)
        {
            _log.Expect("objects.property-list", Obj, "Property_List lists the properties present, without the four every object has", "135 §12.1.1.4", propertyList);
        }
        else
        {
            _log.Skip("objects.property-list", Obj, "Property_List", "135 §12.1.1.4", $"Protocol_Revision {_revision} predates Property_List (14)");
        }

        _log.Expect("objects.priority-array", Obj, "Priority arrays have 16 slots", "135 §19.2.1", priorityArrays);
    }

    // ---- error responses ------------------------------------------------------------------------

    private async Task ErrorsAsync(CancellationToken ct)
    {
        var missingObject = new ObjectIdentifier(ObjectType.AnalogValue, 4194302);
        for (var i = 4194302u; _objectList.Contains(missingObject); i--)
        {
            missingObject = new ObjectIdentifier(ObjectType.AnalogValue, i);
        }

        await ExpectErrorAsync("errors.unknown-object", Err, "Reading an object that does not exist", "135 §15.5.1.3.1",
            ErrorClass.Object, ErrorCode.UnknownObject, () => client.ReadPropertyAsync(_at, missingObject, PropertyIdentifier.PresentValue, null, ct)).ConfigureAwait(false);

        // A standard property the Device object does not have.
        var absent = new[] { PropertyIdentifier.BufferSize, PropertyIdentifier.Polarity, PropertyIdentifier.NumberOfStates, PropertyIdentifier.CovIncrement }
            .FirstOrDefault(p => Value(_device, PropertyIdentifier.PropertyList)?.OfType<BacnetValue.EnumeratedValue>().All(v => v.Value != (uint)p) ?? true);
        await ExpectErrorAsync("errors.unknown-property", Err, $"Reading a property the object does not have ({BacnetNames.Of(absent)} of the Device)", "135 §15.5.1.3.1",
            ErrorClass.Property, ErrorCode.UnknownProperty, () => client.ReadPropertyAsync(_at, _device, absent, null, ct)).ConfigureAwait(false);

        if (_objectList.Count > 0)
        {
            await ExpectErrorAsync("errors.invalid-array-index", Err, "Reading past the end of an array (Object_List)", "135 §15.5.1.3.1",
                ErrorClass.Property, ErrorCode.InvalidArrayIndex, () => client.ReadPropertyAsync(_at, _device, PropertyIdentifier.ObjectList, (uint)_objectList.Count + 1, ct)).ConfigureAwait(false);
        }

        await ExpectErrorAsync("errors.not-an-array", Err, "Reading Object_Name with an array index", "135 §15.5.1.3.1",
            ErrorClass.Property, ErrorCode.PropertyIsNotAnArray, () => client.ReadPropertyAsync(_at, _device, PropertyIdentifier.ObjectName, 1, ct)).ConfigureAwait(false);

        if (!_o.WriteTests)
        {
            _log.Skip("errors.write-access-denied", Err, "Writing a read-only property", "135 §15.9.1.3.1", "Needs --write-tests.");
            return;
        }

        // Object_Type is never writable; write its own value so nothing changes even if the device takes it.
        await ExpectErrorAsync("errors.write-access-denied", Err, "Writing a read-only property (Object_Type of the Device)", "135 §15.9.1.3.1",
            ErrorClass.Property, ErrorCode.WriteAccessDenied,
            () => client.WritePropertyAsync(_at, _device, PropertyIdentifier.ObjectType, [BacnetValue.Enumerated((uint)ObjectType.Device)], null, null, ct)).ConfigureAwait(false);
    }

    // ---- services -------------------------------------------------------------------------------

    /// <summary>A probe per service that has no lasting effect: a read, or a request about an object that does not exist.</summary>
    private Dictionary<int, (string Name, Func<CancellationToken, Task> Probe)> Probes()
    {
        var none = new ObjectIdentifier(ObjectType.AnalogValue, 4194301);
        var noFile = new ObjectIdentifier(ObjectType.File, 4194301);
        var noLog = new ObjectIdentifier(ObjectType.TrendLog, 4194301);
        Task Send<T>(ConfirmedService s, T body, CancellationToken ct)
            where T : IBacnetCodec<T> => client.SendConfirmedAsync(_at, s, ServiceCodec.Encode(body), ct);
        return new()
        {
            [12] = ("ReadProperty", ct => client.ReadPropertyAsync(_at, _device, PropertyIdentifier.ObjectName, null, ct)),
            [14] = ("ReadPropertyMultiple", ct => client.ReadPropertyMultipleAsync(_at, [new ReadAccessSpecification(_device, [new PropertyReference(PropertyIdentifier.ObjectName)])], ct)),
            [15] = ("WriteProperty", ct => Send(ConfirmedService.WriteProperty, new WritePropertyRequest(none, PropertyIdentifier.PresentValue, null, [BacnetValue.Real(0)], 16), ct)),
            [16] = ("WritePropertyMultiple", ct => Send(ConfirmedService.WritePropertyMultiple, new WritePropertyMultipleRequest([new WriteAccessSpecification(none, [new PropertyValue(PropertyIdentifier.PresentValue, null, [BacnetValue.Real(0)], 16)])]), ct)),
            [5] = ("SubscribeCOV", ct => Send(ConfirmedService.SubscribeCov, new SubscribeCovRequest(0x7FFFFFFE, none, null, null), ct)),
            [35] = ("ReadRange", ct => Send(ConfirmedService.ReadRange, new ReadRangeRequest(noLog, PropertyIdentifier.LogBuffer, null, null), ct)),
            [6] = ("AtomicReadFile", ct => Send(ConfirmedService.AtomicReadFile, new AtomicReadFileRequest(noFile, false, 0, 1), ct)),
            [39] = ("GetEventInformation", ct => Send(ConfirmedService.GetEventInformation, new GetEventInformationRequest(), ct)),
        };
    }

    private async Task ServicesAsync(CancellationToken ct)
    {
        _log.Start();
        if (_services is null)
        {
            _log.Fail("services.claimed", Svc, "Protocol_Services_Supported", "135 §12.11.14", "could not be read");
            return;
        }

        var problems = new List<string>();
        var warnings = new List<string>();
        foreach (var (bit, (name, probe)) in Probes())
        {
            var outcome = await OutcomeAsync(() => probe(ct)).ConfigureAwait(false);
            var notSupported = outcome is BacnetServiceException { RejectReason: Protocol.RejectReason.UnrecognizedService }
                || outcome is BacnetServiceException { BasicError: { Class: ErrorClass.Services, Code: ErrorCode.ServiceRequestDenied or ErrorCode.OptionalFunctionalityNotSupported } };
            var works = outcome is null or BacnetServiceException { BasicError: not null } && !notSupported;
            (works ? _worked : _refused).Add(bit);
            if (Claims(bit) && !works)
            {
                problems.Add($"{name} is claimed but got {Describe(outcome)}");
            }
            else if (!Claims(bit) && works)
            {
                warnings.Add($"{name} works but is not in Protocol_Services_Supported");
            }
        }

        // Errors for writes to an object that does not exist are part of the probes.
        if (_worked.Contains(15))
        {
            await ExpectErrorAsync("errors.write-unknown-object", Err, "Writing to an object that does not exist", "135 §15.9.1.3.1",
                ErrorClass.Object, ErrorCode.UnknownObject,
                () => client.SendConfirmedAsync(_at, ConfirmedService.WriteProperty, ServiceCodec.Encode(new WritePropertyRequest(new ObjectIdentifier(ObjectType.AnalogValue, 4194301), PropertyIdentifier.PresentValue, null, [BacnetValue.Real(0)], 16)), ct)).ConfigureAwait(false);
        }

        _log.Start();
        var detail = $"probed {Probes().Count} services; claimed: {string.Join(", ", Enumerable.Range(0, _services.Count).Where(i => _services[i]).Select(ServiceBits.Name))}";
        if (problems.Count > 0)
        {
            _log.Fail("services.claimed", Svc, "Claimed services work; unclaimed ones are refused", "135 §12.11.14", string.Join("; ", problems.Concat(warnings)));
        }
        else if (warnings.Count > 0)
        {
            _log.Add("services.claimed", Svc, "Claimed services work; unclaimed ones are refused", "135 §12.11.14", CheckStatus.Warn, string.Join("; ", warnings));
        }
        else
        {
            _log.Pass("services.claimed", Svc, "Claimed services work; unclaimed ones are refused", "135 §12.11.14", detail);
        }

        if (!Claims(12))
        {
            _log.Fail("services.read-property", Svc, "ReadProperty is claimed", "135 Annex A", "every BACnet device must execute ReadProperty (DS-RP-B)");
        }
    }

    private async Task WhoIsAsync(CancellationToken ct)
    {
        _log.Start();
        var listen = _o.Wait;
        var exact = await client.WhoIsAsync(_device.Instance, _device.Instance, listen, _at, ct).ConfigureAwait(false);
        var other = _device.Instance < 4194302 ? _device.Instance + 1 : 0;
        var excluded = await client.WhoIsAsync(other, other, TimeSpan.FromSeconds(Math.Min(2, listen.TotalSeconds)), _at, ct).ConfigureAwait(false);
        var problems = new List<string>();
        if (!exact.Any(d => d.Instance == _device.Instance))
        {
            problems.Add($"no I-Am to Who-Is {_device.Instance}–{_device.Instance}");
        }

        if (excluded.Any(d => d.Instance == _device.Instance))
        {
            problems.Add($"answered Who-Is {other}–{other}, which excludes it");
        }

        _log.Expect("services.who-is", Svc, "Who-Is with an instance range is answered only when the device is in it", "135 §16.10.1.1", problems);

        _log.Start();
        if (!Claims(33))
        {
            _log.Skip("services.who-has", Svc, "Who-Has by object name", "135 §16.9", "Who-Has is not claimed");
            return;
        }

        if (Value(_device, PropertyIdentifier.ObjectName) is not [BacnetValue.CharacterStringValue name])
        {
            _log.Skip("services.who-has", Svc, "Who-Has by object name", "135 §16.9", "no Object_Name to ask for");
            return;
        }

        var got = new TaskCompletionSource<IHave>(TaskCreationOptions.RunContinuationsAsynchronously);
        void OnUnconfirmed(UnconfirmedReceived u)
        {
            if (u.Decoded is IHave h && h.Device == _device)
            {
                got.TrySetResult(h);
            }
        }

        client.UnconfirmedRequestReceived += OnUnconfirmed;
        try
        {
            await client.SendUnconfirmedAsync(_at, UnconfirmedService.WhoHas, new WhoHas(null, name.Value), ct).ConfigureAwait(false);
            var answer = await got.Task.WaitAsync(listen, ct).ContinueWith(t => t.IsCompletedSuccessfully ? t.Result : null, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default).ConfigureAwait(false);
            _log.Expect("services.who-has", Svc, "Who-Has by object name gets an I-Have", "135 §16.9", answer is null ? [$"no I-Have for \"{name.Value.Value}\""] :
                answer.ObjectId != _device ? [$"I-Have names {Name(answer.ObjectId)}"] : []);
        }
        finally
        {
            client.UnconfirmedRequestReceived -= OnUnconfirmed;
        }
    }
}
