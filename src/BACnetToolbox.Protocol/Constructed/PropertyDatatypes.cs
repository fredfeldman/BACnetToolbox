using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Protocol.Constructed;

public enum PropertyShape : byte
{
    /// <summary>One value.</summary>
    Single,

    /// <summary>BACnetARRAY: index 0 is the size, 1..n the elements.</summary>
    Array,

    /// <summary>BACnetLIST: no index.</summary>
    List,
}

/// <summary>The datatype of a property whose value is constructed.</summary>
public sealed record PropertyDatatype(string Name, PropertyShape Shape, Type ElementType, Func<BacnetReader, object> ReadElement, Action<BacnetWriter, object> WriteElement)
{
    internal static PropertyDatatype Of<T>(string name, PropertyShape shape)
        where T : IBacnetCodec<T> =>
        new(name, shape, typeof(T), r => T.Decode(r), (w, v) => ((T)v).Encode(w));
}

/// <summary>
/// A property value decoded with its datatype. <see cref="Items"/> holds one element for a single
/// value or an indexed array element, every element for a whole array or list, and the array size
/// (as <see cref="BacnetValue.UnsignedValue"/>) for index 0. Properties without a registered
/// constructed datatype keep their generic <see cref="BacnetValue"/> items and a null datatype.
/// </summary>
public sealed record TypedPropertyValue(PropertyDatatype? Datatype, IReadOnlyList<object> Items, bool IsArraySize = false)
{
    public bool Equals(TypedPropertyValue? other) =>
        other is not null && Datatype == other.Datatype && IsArraySize == other.IsArraySize && Items.SequenceEqual(other.Items);

    public override int GetHashCode() => HashCode.Combine(Datatype, Items.Count, IsArraySize);
}

/// <summary>
/// Maps properties to their constructed datatypes [135 §12, §21] and converts between the generic
/// tagged values a service carries and typed values. Primitive-valued properties are not listed;
/// they are already fully decoded as <see cref="BacnetValue"/>.
/// </summary>
public static class PropertyDatatypes
{
    private static readonly PropertyDatatype DateTimeType = new("BACnetDateTime", PropertyShape.Single, typeof(BacnetDateTime), r => BacnetDateTime.Decode(r), (w, v) => ((BacnetDateTime)v).Encode(w));
    private static readonly PropertyDatatype TimeStampType = new("BACnetTimeStamp", PropertyShape.Single, typeof(BacnetTimeStamp), BacnetTimeStamp.Decode, (w, v) => ((BacnetTimeStamp)v).Encode(w));
    private static readonly PropertyDatatype TimeStampArray = TimeStampType with { Shape = PropertyShape.Array };
    private static readonly PropertyDatatype ObjectPropertyRef = new("BACnetObjectPropertyReference", PropertyShape.Single, typeof(ObjectPropertyReference), ObjectPropertyReference.Decode, (w, v) => ((ObjectPropertyReference)v).Encode(w));
    private static readonly PropertyDatatype DeviceObjectPropertyRef = PropertyDatatype.Of<DeviceObjectPropertyReference>("BACnetDeviceObjectPropertyReference", PropertyShape.Single);
    private static readonly PropertyDatatype AddressBindings = PropertyDatatype.Of<AddressBinding>("BACnetAddressBinding", PropertyShape.List);

    private static readonly Dictionary<PropertyIdentifier, PropertyDatatype> ByProperty = new()
    {
        [PropertyIdentifier.PriorityArray] = PropertyDatatype.Of<PriorityValue>("BACnetPriorityValue", PropertyShape.Array),
        [PropertyIdentifier.WeeklySchedule] = PropertyDatatype.Of<DailySchedule>("BACnetDailySchedule", PropertyShape.Array),
        [PropertyIdentifier.ExceptionSchedule] = PropertyDatatype.Of<SpecialEvent>("BACnetSpecialEvent", PropertyShape.Array),
        [PropertyIdentifier.EffectivePeriod] = PropertyDatatype.Of<DateRange>("BACnetDateRange", PropertyShape.Single),
        [PropertyIdentifier.DateList] = PropertyDatatype.Of<CalendarEntry>("BACnetCalendarEntry", PropertyShape.List),
        [PropertyIdentifier.RecipientList] = PropertyDatatype.Of<Destination>("BACnetDestination", PropertyShape.List),
        [PropertyIdentifier.ActiveCovSubscriptions] = PropertyDatatype.Of<CovSubscription>("BACnetCOVSubscription", PropertyShape.List),
        [PropertyIdentifier.DeviceAddressBinding] = AddressBindings,
        [PropertyIdentifier.ManualSlaveAddressBinding] = AddressBindings,
        [PropertyIdentifier.SlaveAddressBinding] = AddressBindings,
        [PropertyIdentifier.LogBuffer] = PropertyDatatype.Of<LogRecord>("BACnetLogRecord", PropertyShape.List),
        [PropertyIdentifier.LightingCommand] = PropertyDatatype.Of<LightingCommand>("BACnetLightingCommand", PropertyShape.Single),
        [PropertyIdentifier.ObjectPropertyReference] = DeviceObjectPropertyRef,
        [PropertyIdentifier.EventParameters] = PropertyDatatype.Of<EventParameter>("BACnetEventParameter", PropertyShape.Single),
        [PropertyIdentifier.LogDeviceObjectProperty] = DeviceObjectPropertyRef,
        [PropertyIdentifier.ListOfObjectPropertyReferences] = DeviceObjectPropertyRef with { Shape = PropertyShape.List },
        [PropertyIdentifier.ManipulatedVariableReference] = ObjectPropertyRef,
        [PropertyIdentifier.ControlledVariableReference] = ObjectPropertyRef,
        [PropertyIdentifier.EventTimeStamps] = TimeStampArray,
        [PropertyIdentifier.TimeOfDeviceRestart] = TimeStampType,
        [PropertyIdentifier.LastRestoreTime] = TimeStampType,
        [PropertyIdentifier.ChangeOfStateTime] = DateTimeType,
        [PropertyIdentifier.TimeOfActiveTimeReset] = DateTimeType,
        [PropertyIdentifier.TimeOfStateCountReset] = DateTimeType,
        [PropertyIdentifier.StartTime] = DateTimeType,
        [PropertyIdentifier.StopTime] = DateTimeType,
        [PropertyIdentifier.ModificationDate] = DateTimeType,
    };

    /// <summary>
    /// Properties whose datatype depends on the object type. Log_Buffer is BACnetLogRecord only in a
    /// Trend Log (Trend Log Multiple and Event Log use other record types).
    /// </summary>
    private static readonly Dictionary<PropertyIdentifier, ObjectType[]> OnlyFor = new()
    {
        [PropertyIdentifier.LogBuffer] = [ObjectType.TrendLog],
    };

    /// <summary>Datatypes that hold only in one object type: an Audit Log's Log_Buffer holds BACnetAuditLogRecord.</summary>
    private static readonly Dictionary<(PropertyIdentifier, ObjectType), PropertyDatatype> ByObjectType = new()
    {
        [(PropertyIdentifier.LogBuffer, ObjectType.AuditLog)] = PropertyDatatype.Of<AuditLogRecord>("BACnetAuditLogRecord", PropertyShape.List),
    };

    /// <summary>The constructed datatype of <paramref name="property"/>, or null if it is primitive or not known.</summary>
    public static PropertyDatatype? Find(PropertyIdentifier property, ObjectType? objectType = null)
    {
        if (objectType is { } t && ByObjectType.TryGetValue((property, t), out var specific))
        {
            return specific;
        }

        if (!ByProperty.TryGetValue(property, out var type))
        {
            return null;
        }

        return objectType is { } ot && OnlyFor.TryGetValue(property, out var types) && !types.Contains(ot) ? null : type;
    }

    /// <summary>
    /// Decode the generic <paramref name="values"/> of a ReadProperty/RPM/COV result into typed values.
    /// The values are re-encoded and decoded with the property's datatype, so errors carry offsets
    /// relative to the start of the value.
    /// </summary>
    public static DecodeResult<TypedPropertyValue> Decode(PropertyIdentifier property, uint? arrayIndex, IReadOnlyList<BacnetValue> values, ObjectType? objectType = null)
    {
        var type = Find(property, objectType);
        if (type is null)
        {
            return DecodeResult<TypedPropertyValue>.Ok(new TypedPropertyValue(null, [.. values]));
        }

        if (type.Shape == PropertyShape.Array && arrayIndex == 0)
        {
            return values is [BacnetValue.UnsignedValue size]
                ? DecodeResult<TypedPropertyValue>.Ok(new TypedPropertyValue(type, [size], IsArraySize: true))
                : DecodeResult<TypedPropertyValue>.Fail(0, "array index 0 must hold one Unsigned (the array size)");
        }

        var w = new BacnetWriter();
        foreach (var v in values)
        {
            w.WriteValue(v);
        }

        var r = new BacnetReader(w.ToArray());
        try
        {
            var items = new List<object>();
            var single = type.Shape == PropertyShape.Single || arrayIndex is not null;
            while (!r.EndOfData)
            {
                items.Add(type.ReadElement(r));
                if (single)
                {
                    break;
                }
            }

            if (!r.EndOfData)
            {
                return DecodeResult<TypedPropertyValue>.Fail(r.AbsolutePosition, $"{r.Remaining} unexpected octets after {type.Name}");
            }

            if (single && items.Count != 1)
            {
                return DecodeResult<TypedPropertyValue>.Fail(0, $"expected one {type.Name}, found none");
            }

            return DecodeResult<TypedPropertyValue>.Ok(new TypedPropertyValue(type, items));
        }
        catch (BacnetDecodeException ex)
        {
            return DecodeResult<TypedPropertyValue>.Fail(ex.Offset, $"{type.Name}: {ex.Reason}");
        }
    }

    /// <summary>Turn typed values back into the generic values a WriteProperty or simulator answer carries.</summary>
    public static List<BacnetValue> Encode(TypedPropertyValue value)
    {
        if (value.Datatype is null || value.IsArraySize)
        {
            return [.. value.Items.Cast<BacnetValue>()];
        }

        var w = new BacnetWriter();
        foreach (var item in value.Items)
        {
            value.Datatype.WriteElement(w, item);
        }

        var r = new BacnetReader(w.ToArray());
        var list = new List<BacnetValue>();
        while (!r.EndOfData)
        {
            list.Add(r.ReadAnyValue());
        }

        return list;
    }
}
