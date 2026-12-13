using BACnetToolbox.Protocol;

namespace BACnetToolbox.Engine.Compliance;

/// <param name="Values">Property → value as the claim writes it (EPICS text, EDE column); compared loosely.</param>
public sealed record ExpectedObject(ObjectIdentifier Id, string? Name, IReadOnlyDictionary<PropertyIdentifier, string> Values);

/// <summary>
/// What a document says about a device: a vendor's EPICS (PICS), or an EDE point list. Null members were not
/// stated. The compliance check compares each claim with what the device does.
/// </summary>
public sealed record DeviceClaims
{
    /// <summary>"PICS" or "EDE": the report group.</summary>
    public required string Source { get; init; }

    public string? FileName { get; init; }

    /// <summary>Protocol_Services_Supported bit numbers the document says the device executes.</summary>
    public IReadOnlySet<int>? ServicesExecuted { get; init; }

    public IReadOnlySet<ObjectType>? ObjectTypes { get; init; }

    public IReadOnlyList<ExpectedObject> Objects { get; init; } = [];

    public uint? VendorId { get; init; }

    public uint? MaxApdu { get; init; }

    public bool? SegmentedTransmit { get; init; }

    public bool? SegmentedReceive { get; init; }

    /// <summary>The objects list is the device's complete list (EPICS: yes; EDE: usually only the points).</summary>
    public bool ObjectsComplete { get; init; }
}

/// <summary>Protocol_Services_Supported bit numbers [135 §21, BACnetServicesSupported].</summary>
public static class ServiceBits
{
    public static readonly IReadOnlyDictionary<int, string> Names = new Dictionary<int, string>
    {
        [0] = "acknowledge-alarm", [1] = "confirmed-cov-notification", [2] = "confirmed-event-notification", [3] = "get-alarm-summary",
        [4] = "get-enrollment-summary", [5] = "subscribe-cov", [6] = "atomic-read-file", [7] = "atomic-write-file", [8] = "add-list-element",
        [9] = "remove-list-element", [10] = "create-object", [11] = "delete-object", [12] = "read-property", [13] = "read-property-conditional",
        [14] = "read-property-multiple", [15] = "write-property", [16] = "write-property-multiple", [17] = "device-communication-control",
        [18] = "confirmed-private-transfer", [19] = "confirmed-text-message", [20] = "reinitialize-device", [21] = "vt-open", [22] = "vt-close",
        [23] = "vt-data", [24] = "authenticate", [25] = "request-key", [26] = "i-am", [27] = "i-have", [28] = "unconfirmed-cov-notification",
        [29] = "unconfirmed-event-notification", [30] = "unconfirmed-private-transfer", [31] = "unconfirmed-text-message",
        [32] = "time-synchronization", [33] = "who-has", [34] = "who-is", [35] = "read-range", [36] = "utc-time-synchronization",
        [37] = "life-safety-operation", [38] = "subscribe-cov-property", [39] = "get-event-information", [40] = "write-group",
        [41] = "subscribe-cov-property-multiple", [42] = "confirmed-cov-notification-multiple", [43] = "unconfirmed-cov-notification-multiple",
        [44] = "confirmed-audit-notification", [45] = "audit-log-query", [46] = "unconfirmed-audit-notification", [47] = "who-am-i", [48] = "you-are",
    };

    private static readonly Dictionary<string, int> ByName = Names.ToDictionary(kv => Key(kv.Value), kv => kv.Key);

    private static string Key(string name) => new([.. name.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant)]);

    /// <summary>Bit number for a service name in any spelling ("ReadPropertyMultiple", "read-property-multiple", "Who-Is"); null if unknown.</summary>
    public static int? Find(string name)
    {
        var key = Key(name);
        if (ByName.TryGetValue(key, out var bit))
        {
            return bit;
        }

        // Common EPICS spellings.
        return key switch
        {
            "subscribecovproperty" => 38,
            "utctimesynchronization" or "utctimesync" => 36,
            "timesync" => 32,
            "dcc" => 17,
            "reinitialize" => 20,
            _ => null,
        };
    }

    public static string Name(int bit) => Names.TryGetValue(bit, out var n) ? n : $"bit-{bit}";
}
