using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>An object in a device's Object_List, with its name once read.</summary>
public sealed record ObjectEntry(ObjectIdentifier Id, string? Name);

/// <summary>What the Device object says about itself [135 §12.11], for the device panel.</summary>
public sealed record DeviceInfo(BacnetAddress Address, ObjectIdentifier Id, IReadOnlyList<ReadResult> Properties)
{
    public ReadResult? Find(PropertyIdentifier property) => Properties.FirstOrDefault(r => r.Property == property);

    public string? Text(PropertyIdentifier property) => Find(property)?.Value is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null;

    public ulong? Unsigned(PropertyIdentifier property) => Find(property)?.Value is [BacnetValue.UnsignedValue u] ? u.Value : null;

    public string? Name => Text(PropertyIdentifier.ObjectName);
}

/// <summary>
/// Reads devices the way a front end does, with the fallbacks real devices need: ReadPropertyMultiple when
/// it works, single ReadProperty otherwise; Object_List whole, else element by element; ALL properties,
/// else Property_List, else a standard set [135 §3.1 of PLAN.md].
/// </summary>
public sealed class DeviceExplorer(BacnetClient client)
{
    /// <summary>Device properties read for the device panel.</summary>
    public static readonly PropertyIdentifier[] DeviceProperties =
    [
        PropertyIdentifier.ObjectName, PropertyIdentifier.VendorName, PropertyIdentifier.VendorIdentifier, PropertyIdentifier.ModelName,
        PropertyIdentifier.FirmwareRevision, PropertyIdentifier.ApplicationSoftwareVersion, PropertyIdentifier.ProtocolVersion,
        PropertyIdentifier.ProtocolRevision, PropertyIdentifier.Location, PropertyIdentifier.Description, PropertyIdentifier.SystemStatus,
        PropertyIdentifier.MaxApduLengthAccepted, PropertyIdentifier.SegmentationSupported, PropertyIdentifier.ApduTimeout,
        PropertyIdentifier.NumberOfApduRetries, PropertyIdentifier.MaxMaster, PropertyIdentifier.MaxInfoFrames,
        PropertyIdentifier.ProtocolServicesSupported, PropertyIdentifier.ProtocolObjectTypesSupported, PropertyIdentifier.DatabaseRevision,
    ];

    /// <summary>Properties tried when a device supports neither ALL nor Property_List.</summary>
    public static readonly PropertyIdentifier[] StandardProperties =
    [
        PropertyIdentifier.ObjectIdentifier, PropertyIdentifier.ObjectName, PropertyIdentifier.ObjectType, PropertyIdentifier.Description,
        PropertyIdentifier.PresentValue, PropertyIdentifier.StatusFlags, PropertyIdentifier.EventState, PropertyIdentifier.Reliability,
        PropertyIdentifier.OutOfService, PropertyIdentifier.Units, PropertyIdentifier.PriorityArray, PropertyIdentifier.RelinquishDefault,
        PropertyIdentifier.CovIncrement, PropertyIdentifier.MinPresValue, PropertyIdentifier.MaxPresValue, PropertyIdentifier.StateText,
        PropertyIdentifier.NumberOfStates, PropertyIdentifier.ActiveText, PropertyIdentifier.InactiveText, PropertyIdentifier.Polarity,
        PropertyIdentifier.WeeklySchedule, PropertyIdentifier.ExceptionSchedule, PropertyIdentifier.EffectivePeriod, PropertyIdentifier.ScheduleDefault,
        PropertyIdentifier.DateList, PropertyIdentifier.Enable, PropertyIdentifier.RecordCount, PropertyIdentifier.TotalRecordCount,
        PropertyIdentifier.BufferSize, PropertyIdentifier.LogInterval, PropertyIdentifier.LogDeviceObjectProperty,
    ];

    public BacnetClient Client { get; } = client;

    public async Task<DeviceInfo> ReadDeviceInfoAsync(DiscoveredDevice device, CancellationToken cancellationToken = default)
    {
        var rows = await ReadPropertiesAsync(device.Address, device.IAm.Device, DeviceProperties, cancellationToken).ConfigureAwait(false);
        return new DeviceInfo(device.Address, device.IAm.Device, rows);
    }

    /// <summary>The device's Object_List (whole if it fits, else index by index).</summary>
    public async Task<IReadOnlyList<ObjectIdentifier>> ReadObjectListAsync(BacnetAddress address, ObjectIdentifier device, IProgress<(int Done, int Total)>? progress = null, CancellationToken cancellationToken = default)
    {
        var values = await Client.ReadArrayAsync(address, device, PropertyIdentifier.ObjectList, progress, cancellationToken).ConfigureAwait(false);
        return [.. values.OfType<BacnetValue.ObjectIdValue>().Select(v => v.Value)];
    }

    /// <summary>Object names for <paramref name="objects"/>, several per ReadPropertyMultiple where the device allows.</summary>
    public async Task<IReadOnlyList<ObjectEntry>> ReadObjectNamesAsync(BacnetAddress address, IReadOnlyList<ObjectIdentifier> objects, IProgress<(int Done, int Total)>? progress = null, CancellationToken cancellationToken = default)
    {
        var peer = Client.GetPeer(address);

        // A name answer is ~10 octets of framing plus the name; assume 32-character names when sizing batches.
        var batch = peer.Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedTransmit ? 50 : Math.Clamp((peer.MaxApdu - 10) / 48, 1, 50);
        var names = new Dictionary<ObjectIdentifier, string?>();
        var rpm = true;
        for (var i = 0; i < objects.Count; i += batch)
        {
            var chunk = objects.Skip(i).Take(batch).ToList();
            if (rpm)
            {
                try
                {
                    var ack = await Client.ReadPropertyMultipleAsync(address, [.. chunk.Select(o => new ReadAccessSpecification(o, [new PropertyReference(PropertyIdentifier.ObjectName)]))], cancellationToken).ConfigureAwait(false);
                    foreach (var r in ack.Results)
                    {
                        names[r.ObjectId] = r.Results.Count > 0 && r.Results[0].Value is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null;
                    }

                    progress?.Report((Math.Min(i + batch, objects.Count), objects.Count));
                    continue;
                }
                catch (BacnetServiceException)
                {
                    rpm = false;
                }
            }

            foreach (var o in chunk)
            {
                try
                {
                    var v = await Client.ReadPropertyAsync(address, o, PropertyIdentifier.ObjectName, null, cancellationToken).ConfigureAwait(false);
                    names[o] = v is [BacnetValue.CharacterStringValue s] ? s.Value.Value : null;
                }
                catch (BacnetServiceException)
                {
                    names[o] = null;
                }
            }

            progress?.Report((Math.Min(i + batch, objects.Count), objects.Count));
        }

        return [.. objects.Select(o => new ObjectEntry(o, names.GetValueOrDefault(o)))];
    }

    /// <summary>
    /// Read <paramref name="properties"/> of one object: one ReadPropertyMultiple, or a ReadProperty each if the
    /// device refuses it. Each row has a value or the error the device gave for that property.
    /// </summary>
    public async Task<IReadOnlyList<ReadResult>> ReadPropertiesAsync(BacnetAddress address, ObjectIdentifier obj, IReadOnlyList<PropertyIdentifier> properties, CancellationToken cancellationToken = default)
    {
        try
        {
            var ack = await Client.ReadPropertyMultipleAsync(address, [new ReadAccessSpecification(obj, [.. properties.Select(p => new PropertyReference(p))])], cancellationToken).ConfigureAwait(false);
            return [.. ack.Results.SelectMany(r => r.Results)];
        }
        catch (BacnetServiceException)
        {
            // RPM not supported, or the reply was too big: one property at a time.
        }

        var rows = new List<ReadResult>();
        foreach (var p in properties)
        {
            rows.Add(await ReadOneAsync(address, obj, p, cancellationToken).ConfigureAwait(false));
        }

        return rows;
    }

    /// <summary>Every property of an object: ALL, else Property_List, else <see cref="StandardProperties"/> (unknown ones dropped).</summary>
    public async Task<IReadOnlyList<ReadResult>> ReadAllPropertiesAsync(BacnetAddress address, ObjectIdentifier obj, CancellationToken cancellationToken = default)
    {
        try
        {
            var ack = await Client.ReadPropertyMultipleAsync(address, [new ReadAccessSpecification(obj, [new PropertyReference(PropertyIdentifier.All)])], cancellationToken).ConfigureAwait(false);
            var rows = ack.Results.SelectMany(r => r.Results).ToList();
            if (rows.Count > 0 && !rows.All(r => r.Property == PropertyIdentifier.All))
            {
                return Sorted(rows);
            }
        }
        catch (BacnetServiceException)
        {
            // No RPM, no ALL, or too big to send unsegmented: fall back below.
        }

        IReadOnlyList<PropertyIdentifier> list = StandardProperties;
        try
        {
            var propertyList = await Client.ReadArrayAsync(address, obj, PropertyIdentifier.PropertyList, null, cancellationToken).ConfigureAwait(false);
            if (propertyList.Count > 0)
            {
                // Property_List leaves out the four every object has [135 §12.1.1.4].
                list = [PropertyIdentifier.ObjectIdentifier, PropertyIdentifier.ObjectName, PropertyIdentifier.ObjectType, .. propertyList.OfType<BacnetValue.EnumeratedValue>().Select(v => (PropertyIdentifier)v.Value)];
            }
        }
        catch (BacnetServiceException)
        {
        }

        var result = await ReadPropertiesAsync(address, obj, list, cancellationToken).ConfigureAwait(false);
        return Sorted(ReferenceEquals(list, StandardProperties)
            ? [.. result.Where(r => r.Error is not { Code: ErrorCode.UnknownProperty })]
            : result);
    }

    public async Task<ReadResult> ReadOneAsync(BacnetAddress address, ObjectIdentifier obj, PropertyIdentifier property, CancellationToken cancellationToken = default)
    {
        try
        {
            var value = property is PropertyIdentifier.ObjectList or PropertyIdentifier.PropertyList or PropertyIdentifier.StructuredObjectList
                ? await Client.ReadArrayAsync(address, obj, property, null, cancellationToken).ConfigureAwait(false)
                : await Client.ReadPropertyAsync(address, obj, property, null, cancellationToken).ConfigureAwait(false);
            return new ReadResult(property, null, value, null);
        }
        catch (BacnetServiceException ex) when (ex.BasicError is { } error)
        {
            return new ReadResult(property, null, null, error);
        }
    }

    /// <summary>Write a property; for commandable properties a <paramref name="priority"/> of 1–16, and <see cref="BacnetValue.Null"/> to relinquish.</summary>
    public Task WriteAsync(BacnetAddress address, ObjectIdentifier obj, PropertyIdentifier property, IReadOnlyList<BacnetValue> value, byte? priority = null, uint? arrayIndex = null, CancellationToken cancellationToken = default) =>
        Client.WritePropertyAsync(address, obj, property, value, priority, arrayIndex, cancellationToken);

    /// <summary>Priority_Array as 16 slots (null = relinquished), or null if the object is not commandable.</summary>
    public static IReadOnlyList<BacnetValue?>? PrioritySlots(IReadOnlyList<ReadResult> properties)
    {
        if (properties.FirstOrDefault(r => r.Property == PropertyIdentifier.PriorityArray)?.Value is not { Count: 16 } values)
        {
            return null;
        }

        return [.. values.Select(v => v is BacnetValue.NullValue ? null : (v is BacnetValue.ConstructedValue { Items: [var inner] } ? inner : v))];
    }

    private static List<ReadResult> Sorted(IEnumerable<ReadResult> rows)
    {
        // Identity first, then alphabetical: the order front ends use.
        static int Rank(PropertyIdentifier p) => p switch
        {
            PropertyIdentifier.ObjectIdentifier => 0,
            PropertyIdentifier.ObjectName => 1,
            PropertyIdentifier.ObjectType => 2,
            PropertyIdentifier.PresentValue => 3,
            _ => 4,
        };
        return [.. rows.OrderBy(r => Rank(r.Property)).ThenBy(r => BacnetNames.Of(r.Property), StringComparer.Ordinal).ThenBy(r => r.ArrayIndex)];
    }

    /// <summary>Typed view of a value where the property's datatype is known (schedules, priority array, log records …).</summary>
    public static TypedPropertyValue? Typed(ObjectIdentifier obj, ReadResult row) =>
        row.Value is { } v && PropertyDatatypes.Decode(row.Property, row.ArrayIndex, v, obj.Type) is { Success: true, Value: { Datatype: not null } typed } ? typed : null;
}
