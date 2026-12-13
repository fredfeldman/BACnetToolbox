using BACnetToolbox.Protocol;

namespace BACnetToolbox.Engine.Compliance;

/// <summary>What a property's value must be, as far as the application tag shows it.</summary>
public enum ValueKind
{
    Any,
    Boolean,
    Unsigned,
    Real,
    Enumerated,
    CharacterString,
    BitString,
    ObjectId,
    ObjectIdArray,
    EnumeratedArray,

    /// <summary>The object type's own Present_Value datatype (Real, Enumerated or Unsigned).</summary>
    PresentValue,
}

/// <param name="SinceRevision">Protocol_Revision from which it is required (Property_List: 14; Current_Command_Priority: 17).</param>
public sealed record RequiredProperty(PropertyIdentifier Property, ValueKind Kind, int SinceRevision = 0);

/// <summary>
/// Required properties per object type [135 §12], with the datatype their value must have. Covers the types the
/// toolbox meets most; other types get only the properties every object has.
/// </summary>
public static class ObjectRequirements
{
    private static readonly RequiredProperty[] Header =
    [
        new(PropertyIdentifier.ObjectIdentifier, ValueKind.ObjectId),
        new(PropertyIdentifier.ObjectName, ValueKind.CharacterString),
        new(PropertyIdentifier.ObjectType, ValueKind.Enumerated),
        new(PropertyIdentifier.PropertyList, ValueKind.EnumeratedArray, 14),
    ];

    private static readonly RequiredProperty[] Status =
    [
        new(PropertyIdentifier.PresentValue, ValueKind.PresentValue),
        new(PropertyIdentifier.StatusFlags, ValueKind.BitString),
        new(PropertyIdentifier.EventState, ValueKind.Enumerated),
        new(PropertyIdentifier.OutOfService, ValueKind.Boolean),
    ];

    private static readonly RequiredProperty[] Commandable =
    [
        new(PropertyIdentifier.PriorityArray, ValueKind.Any),
        new(PropertyIdentifier.RelinquishDefault, ValueKind.PresentValue),
        new(PropertyIdentifier.CurrentCommandPriority, ValueKind.Any, 17),
    ];

    private static readonly Dictionary<ObjectType, RequiredProperty[]> Specific = new()
    {
        [ObjectType.Device] =
        [
            new(PropertyIdentifier.SystemStatus, ValueKind.Enumerated),
            new(PropertyIdentifier.VendorName, ValueKind.CharacterString),
            new(PropertyIdentifier.VendorIdentifier, ValueKind.Unsigned),
            new(PropertyIdentifier.ModelName, ValueKind.CharacterString),
            new(PropertyIdentifier.FirmwareRevision, ValueKind.CharacterString),
            new(PropertyIdentifier.ApplicationSoftwareVersion, ValueKind.CharacterString),
            new(PropertyIdentifier.ProtocolVersion, ValueKind.Unsigned),
            new(PropertyIdentifier.ProtocolRevision, ValueKind.Unsigned),
            new(PropertyIdentifier.ProtocolServicesSupported, ValueKind.BitString),
            new(PropertyIdentifier.ProtocolObjectTypesSupported, ValueKind.BitString),
            new(PropertyIdentifier.ObjectList, ValueKind.ObjectIdArray),
            new(PropertyIdentifier.MaxApduLengthAccepted, ValueKind.Unsigned),
            new(PropertyIdentifier.SegmentationSupported, ValueKind.Enumerated),
            new(PropertyIdentifier.ApduTimeout, ValueKind.Unsigned),
            new(PropertyIdentifier.NumberOfApduRetries, ValueKind.Unsigned),
            new(PropertyIdentifier.DeviceAddressBinding, ValueKind.Any),
            new(PropertyIdentifier.DatabaseRevision, ValueKind.Unsigned),
        ],
        [ObjectType.AnalogInput] = [.. Status, new(PropertyIdentifier.Units, ValueKind.Enumerated)],
        [ObjectType.AnalogOutput] = [.. Status, new(PropertyIdentifier.Units, ValueKind.Enumerated), .. Commandable],
        [ObjectType.AnalogValue] = [.. Status, new(PropertyIdentifier.Units, ValueKind.Enumerated)],
        [ObjectType.BinaryInput] = [.. Status, new(PropertyIdentifier.Polarity, ValueKind.Enumerated)],
        [ObjectType.BinaryOutput] = [.. Status, new(PropertyIdentifier.Polarity, ValueKind.Enumerated), .. Commandable],
        [ObjectType.BinaryValue] = [.. Status],
        [ObjectType.MultiStateInput] = [.. Status, new(PropertyIdentifier.NumberOfStates, ValueKind.Unsigned)],
        [ObjectType.MultiStateOutput] = [.. Status, new(PropertyIdentifier.NumberOfStates, ValueKind.Unsigned), .. Commandable],
        [ObjectType.MultiStateValue] = [.. Status, new(PropertyIdentifier.NumberOfStates, ValueKind.Unsigned)],
        [ObjectType.TrendLog] =
        [
            new(PropertyIdentifier.StatusFlags, ValueKind.BitString),
            new(PropertyIdentifier.EventState, ValueKind.Enumerated),
            new(PropertyIdentifier.Enable, ValueKind.Boolean),
            new(PropertyIdentifier.StopWhenFull, ValueKind.Boolean),
            new(PropertyIdentifier.BufferSize, ValueKind.Unsigned),
            new(PropertyIdentifier.LogBuffer, ValueKind.Any),
            new(PropertyIdentifier.RecordCount, ValueKind.Unsigned),
            new(PropertyIdentifier.TotalRecordCount, ValueKind.Unsigned),
            new(PropertyIdentifier.LoggingType, ValueKind.Enumerated),
        ],
        [ObjectType.Schedule] =
        [
            new(PropertyIdentifier.PresentValue, ValueKind.Any),
            new(PropertyIdentifier.EffectivePeriod, ValueKind.Any),
            new(PropertyIdentifier.ScheduleDefault, ValueKind.Any),
            new(PropertyIdentifier.ListOfObjectPropertyReferences, ValueKind.Any),
            new(PropertyIdentifier.PriorityForWriting, ValueKind.Unsigned),
            new(PropertyIdentifier.StatusFlags, ValueKind.BitString),
            new(PropertyIdentifier.Reliability, ValueKind.Enumerated),
            new(PropertyIdentifier.OutOfService, ValueKind.Boolean),
        ],
        [ObjectType.Calendar] =
        [
            new(PropertyIdentifier.PresentValue, ValueKind.Boolean),
            new(PropertyIdentifier.DateList, ValueKind.Any),
        ],
        [ObjectType.NotificationClass] =
        [
            new(PropertyIdentifier.NotificationClass, ValueKind.Unsigned),
            new(PropertyIdentifier.Priority, ValueKind.Any),
            new(PropertyIdentifier.AckRequired, ValueKind.BitString),
            new(PropertyIdentifier.RecipientList, ValueKind.Any),
        ],
    };

    /// <summary>Object types whose Present_Value can be commanded through a priority array.</summary>
    public static readonly IReadOnlySet<ObjectType> CommandableTypes = new HashSet<ObjectType>
    {
        ObjectType.AnalogOutput, ObjectType.AnalogValue, ObjectType.BinaryOutput, ObjectType.BinaryValue, ObjectType.MultiStateOutput, ObjectType.MultiStateValue,
    };

    public static bool IsKnown(ObjectType type) => Specific.ContainsKey(type);

    /// <summary>The properties <paramref name="type"/> must have at <paramref name="protocolRevision"/>.</summary>
    public static IReadOnlyList<RequiredProperty> For(ObjectType type, int protocolRevision) =>
        [.. Header.Concat(Specific.GetValueOrDefault(type, [])).Where(p => p.SinceRevision <= protocolRevision)];

    /// <summary>Present_Value's datatype for <paramref name="type"/>.</summary>
    public static ValueKind PresentValueKind(ObjectType type) => type switch
    {
        ObjectType.AnalogInput or ObjectType.AnalogOutput or ObjectType.AnalogValue => ValueKind.Real,
        ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => ValueKind.Enumerated,
        ObjectType.MultiStateInput or ObjectType.MultiStateOutput or ObjectType.MultiStateValue => ValueKind.Unsigned,
        _ => ValueKind.Any,
    };

    /// <summary>Null when <paramref name="value"/> fits <paramref name="kind"/>, else what was wrong.</summary>
    public static string? CheckValue(ObjectType type, PropertyIdentifier property, ValueKind kind, IReadOnlyList<BacnetValue> value)
    {
        if (kind == ValueKind.PresentValue)
        {
            kind = PresentValueKind(type);
        }

        static string Shape(IReadOnlyList<BacnetValue> v) => v.Count == 1 ? v[0].GetType().Name.Replace("Value", "", StringComparison.Ordinal) : $"{v.Count} values";
        bool Single<T>() => value is [T];
        var ok = kind switch
        {
            ValueKind.Any => true,
            ValueKind.Boolean => Single<BacnetValue.BooleanValue>(),
            ValueKind.Unsigned => Single<BacnetValue.UnsignedValue>(),
            ValueKind.Real => Single<BacnetValue.RealValue>(),
            ValueKind.Enumerated => Single<BacnetValue.EnumeratedValue>(),
            ValueKind.CharacterString => Single<BacnetValue.CharacterStringValue>(),
            ValueKind.BitString => Single<BacnetValue.BitStringValue>(),
            ValueKind.ObjectId => Single<BacnetValue.ObjectIdValue>(),
            ValueKind.ObjectIdArray => value.All(v => v is BacnetValue.ObjectIdValue),
            ValueKind.EnumeratedArray => value.All(v => v is BacnetValue.EnumeratedValue),
            _ => true,
        };
        if (!ok)
        {
            return $"{BacnetNames.Of(property)} is {Shape(value)}, expected {kind}";
        }

        if (property == PropertyIdentifier.StatusFlags && value is [BacnetValue.BitStringValue { Value.Count: not 4 } flags])
        {
            return $"Status_Flags has {flags.Value.Count} bits, expected 4";
        }

        return null;
    }
}
