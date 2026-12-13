using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

public enum RecordedReplyKind
{
    Error,
    Reject,
    Abort,

    /// <summary>No answer at all (the client times out).</summary>
    None,
}

/// <summary>
/// A failure reply recorded from a real device, as text: <c>error:property:unknown-property</c>,
/// <c>reject:unrecognized-service</c>, <c>abort:segmentation-not-supported</c> or <c>none</c>.
/// </summary>
public sealed record RecordedReply(RecordedReplyKind Kind, ErrorClass ErrorClass = default, ErrorCode ErrorCode = default, RejectReason RejectReason = default, AbortReason AbortReason = default)
{
    public static RecordedReply Of(BacnetError e) => new(RecordedReplyKind.Error, e.Class, e.Code);

    public static RecordedReply Of(BacnetServiceException ex) => ex switch
    {
        { RejectReason: { } r } => new(RecordedReplyKind.Reject, RejectReason: r),
        { AbortReason: { } a } => new(RecordedReplyKind.Abort, AbortReason: a),
        { BasicError: { } e } => Of(e),
        _ => new(RecordedReplyKind.Error, ErrorClass.Services, ErrorCode.Other),
    };

    public ServerReply ToServerReply() => Kind switch
    {
        RecordedReplyKind.Error => new ServerReply.ErrorReply(ServiceCodec.Encode(new BacnetError(ErrorClass, ErrorCode))),
        RecordedReplyKind.Reject => new ServerReply.Reject(RejectReason),
        RecordedReplyKind.Abort => new ServerReply.Abort(AbortReason),
        _ => new ServerReply.None(),
    };

    public static RecordedReply Parse(string text)
    {
        var p = text.Split(':', 2, StringSplitOptions.TrimEntries);
        return p[0].ToLowerInvariant() switch
        {
            "none" or "timeout" => new(RecordedReplyKind.None),
            "error" when p.Length == 2 && p[1].Split(':', 2, StringSplitOptions.TrimEntries) is [var c, var code] =>
                new(RecordedReplyKind.Error, BacnetParse.ParseEnum<ErrorClass>(c), BacnetParse.ParseEnum<ErrorCode>(code)),
            "reject" when p.Length == 2 => new(RecordedReplyKind.Reject, RejectReason: BacnetParse.ParseEnum<RejectReason>(p[1])),
            "abort" when p.Length == 2 => new(RecordedReplyKind.Abort, AbortReason: BacnetParse.ParseEnum<AbortReason>(p[1])),
            _ => throw new FormatException($"Reply '{text}' should look like error:property:unknown-property, reject:unrecognized-service, abort:other or none."),
        };
    }

    public override string ToString() => Kind switch
    {
        RecordedReplyKind.Error => $"error:{BacnetNames.Of(ErrorClass)}:{BacnetNames.Of(ErrorCode)}",
        RecordedReplyKind.Reject => $"reject:{BacnetNames.Of(RejectReason)}",
        RecordedReplyKind.Abort => $"abort:{BacnetNames.Of(AbortReason)}",
        _ => "none",
    };
}

/// <summary>
/// How an emulated device behaves where devices differ: which confirmed services it answers, the exact
/// errors it gives for unknown objects and properties, and how long it takes to reply. Recorded from the
/// real device by the cloner; defaults are what the simulator does on its own.
/// </summary>
public sealed record EmulationBehaviour
{
    /// <summary>Confirmed services answered; null: all the simulator implements.</summary>
    public IReadOnlySet<ConfirmedService>? Services { get; init; }

    /// <summary>Reply to a confirmed service the device does not support.</summary>
    public RecordedReply UnsupportedService { get; init; } = new(RecordedReplyKind.Reject, RejectReason: RejectReason.UnrecognizedService);

    public BacnetError UnknownObject { get; init; } = new(ErrorClass.Object, ErrorCode.UnknownObject);

    public BacnetError UnknownProperty { get; init; } = new(ErrorClass.Property, ErrorCode.UnknownProperty);

    public BacnetError NotAnArray { get; init; } = new(ErrorClass.Property, ErrorCode.PropertyIsNotAnArray);

    /// <summary>An array index on a property that is not an array treats it as an array of one (some stacks do), instead of <see cref="NotAnArray"/>.</summary>
    public bool ScalarsAreArrays { get; init; }

    public BacnetError InvalidArrayIndex { get; init; } = new(ErrorClass.Property, ErrorCode.InvalidArrayIndex);

    public BacnetError WriteDenied { get; init; } = new(ErrorClass.Property, ErrorCode.WriteAccessDenied);

    /// <summary>Reply to ReadPropertyMultiple with ALL, REQUIRED or OPTIONAL, for devices that do not support them (null: supported).</summary>
    public RecordedReply? ReadAll { get; init; }

    /// <summary>Object types that accept SubscribeCOV; null: the simulator's own (analog, binary and multi-state objects).</summary>
    public IReadOnlySet<ObjectType>? CovObjectTypes { get; init; }

    /// <summary>Error for SubscribeCOV on an object that does not support COV.</summary>
    public BacnetError CovNotSupported { get; init; } = new(ErrorClass.Object, ErrorCode.OptionalFunctionalityNotSupported);

    /// <summary>Error when the device has no room for another subscription.</summary>
    public BacnetError CovFull { get; init; } = new(ErrorClass.Resources, ErrorCode.NoSpaceToAddListElement);

    /// <summary>Reply to an indefinite subscription (no lifetime, or 0) if the device refuses those; null: accepted.</summary>
    public RecordedReply? CovIndefinite { get; init; }

    /// <summary>Reply to a subscription for confirmed notifications if the device refuses those; null: accepted.</summary>
    public RecordedReply? CovConfirmed { get; init; }

    /// <summary>Longest lifetime accepted, seconds; null: any.</summary>
    public uint? MaxCovLifetime { get; init; }

    /// <summary>Reply to a lifetime over <see cref="MaxCovLifetime"/>.</summary>
    public RecordedReply CovLifetimeTooLong { get; init; } = new(RecordedReplyKind.Error, ErrorClass.Services, ErrorCode.ValueOutOfRange);

    /// <summary>Reply times measured on the real device, in milliseconds; each reply waits one of them, picked at random.</summary>
    public IReadOnlyList<double>? LatencyMs { get; init; }

    /// <summary>Subtract this from each latency sample (the round trip the emulation adds on its own).</summary>
    public double LatencyBiasMs { get; init; }

    public static IReadOnlySet<ConfirmedService> ServicesFrom(BacnetBitString supported) =>
        Enum.GetValues<ConfirmedService>().Where(s => ServiceBit(s) is var bit && bit < supported.Count && supported[bit]).ToHashSet();

    /// <summary>Bit of a confirmed service in Protocol_Services_Supported [135 §21 BACnetServicesSupported].</summary>
    public static int ServiceBit(ConfirmedService s) => s switch
    {
        ConfirmedService.ReadRange => 35,
        ConfirmedService.LifeSafetyOperation => 37,
        ConfirmedService.SubscribeCovProperty => 38,
        ConfirmedService.GetEventInformation => 39,
        ConfirmedService.SubscribeCovPropertyMultiple => 41,
        ConfirmedService.ConfirmedCovNotificationMultiple => 42,
        ConfirmedService.ConfirmedAuditNotification => 44,
        ConfirmedService.AuditLogQuery => 45,
        _ => (int)s,
    };
}
