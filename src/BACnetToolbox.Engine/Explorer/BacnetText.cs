using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>Human-readable property values, shared by the CLI and the app.</summary>
public static class BacnetText
{
    /// <summary>One line per item: typed constructed values where the datatype is known, names for known enumerations.</summary>
    public static IEnumerable<string> FormatProperty(ObjectIdentifier obj, PropertyIdentifier property, uint? index, IReadOnlyList<BacnetValue> values)
    {
        var typed = PropertyDatatypes.Decode(property, index, values, obj.Type);
        if (typed.Success && typed.Value!.Datatype is not null && !typed.Value.IsArraySize)
        {
            var items = typed.Value.Items;
            if (items.Count == 0)
            {
                yield return "(empty)";
            }

            for (var i = 0; i < items.Count; i++)
            {
                yield return items.Count > 1 ? $"[{i + 1}] {items[i]}" : items[i].ToString() ?? "";
            }

            yield break;
        }

        if (values.Count == 0)
        {
            yield return "(empty)";
            yield break;
        }

        for (var i = 0; i < values.Count; i++)
        {
            var text = FormatValue(obj, property, values[i]);
            yield return values.Count > 1 ? $"[{i + 1}] {text}" : text;
        }
    }

    public static string FormatValue(ObjectIdentifier obj, PropertyIdentifier property, BacnetValue value)
    {
        if (value is not BacnetValue.EnumeratedValue { Value: var e })
        {
            return value.ToString();
        }

        string? name = property switch
        {
            PropertyIdentifier.Units => BacnetNames.Of((EngineeringUnits)e),
            PropertyIdentifier.ObjectType => BacnetNames.Of((ObjectType)e),
            PropertyIdentifier.EventState => BacnetNames.Of((EventState)e),
            PropertyIdentifier.NotifyType => BacnetNames.Of((NotifyType)e),
            PropertyIdentifier.Reliability => BacnetNames.Of((Reliability)e),
            PropertyIdentifier.EventType => BacnetNames.Of((EventType)e),
            PropertyIdentifier.SegmentationSupported => BacnetNames.Of((Segmentation)e),
            PropertyIdentifier.PresentValue or PropertyIdentifier.RelinquishDefault
                when obj.Type is ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue => e switch
                {
                    0 => "inactive",
                    1 => "active",
                    _ => null,
                },
            _ => null,
        };
        return name is null ? value.ToString() : $"{name} ({e})";
    }
}
