using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>What a fault rule does to the reply of a matching request.</summary>
public enum FaultKind
{
    /// <summary>Answer Error with <see cref="FaultRule.ErrorClass"/>/<see cref="FaultRule.ErrorCode"/>.</summary>
    Error,

    Reject,

    Abort,

    /// <summary>Send nothing.</summary>
    Drop,

    /// <summary>Answer correctly after <see cref="FaultRule.Delay"/>.</summary>
    Delay,

    /// <summary>Send the reply twice.</summary>
    Duplicate,

    /// <summary>Reply with another invoke ID.</summary>
    WrongInvokeId,

    /// <summary>Ignore the client's Max_APDU: send the reply unsegmented if it fits our own.</summary>
    Oversize,

    /// <summary>Leave out segment <see cref="FaultRule.Segment"/> of a segmented reply the first time.</summary>
    DropSegment,

    /// <summary>Send the first two segments of a segmented reply in reverse order.</summary>
    SwapSegments,

    /// <summary>Propose window size <see cref="FaultRule.Window"/> in the segments of a segmented reply.</summary>
    WindowSize,
}

/// <summary>
/// A fault injection rule: which requests it matches (service, object, property, every Nth, a chance)
/// and what it does to the reply. Rules are checked in order; the first that fires wins.
/// </summary>
public sealed record FaultRule
{
    private int _seen;
    private int _fired;

    /// <summary>Only this service (null: any confirmed service).</summary>
    public ConfirmedService? Service { get; init; }

    /// <summary>Only requests naming this object (null: any).</summary>
    public ObjectIdentifier? Object { get; init; }

    /// <summary>Only requests naming this property (null: any).</summary>
    public PropertyIdentifier? Property { get; init; }

    /// <summary>Fire on every Nth matching request (1: every one).</summary>
    public int Every { get; init; } = 1;

    /// <summary>Chance (0–1) of firing when <see cref="Every"/> says so.</summary>
    public double Chance { get; init; } = 1;

    /// <summary>Stop after firing this many times (null: no limit).</summary>
    public int? Limit { get; init; }

    public FaultKind Kind { get; init; }

    public ErrorClass ErrorClass { get; init; }

    public ErrorCode ErrorCode { get; init; }

    public RejectReason RejectReason { get; init; }

    public AbortReason AbortReason { get; init; }

    public TimeSpan Delay { get; init; }

    public int Segment { get; init; }

    public byte Window { get; init; }

    public int TimesFired => _fired;

    internal bool Matches(ConfirmedService service, IReadOnlyList<(ObjectIdentifier Object, PropertyIdentifier? Property)> targets) =>
        (Service is null || Service == service)
        && (Object is null || targets.Any(t => t.Object == Object))
        && (Property is null || targets.Any(t => t.Property == Property && (Object is null || t.Object == Object)));

    internal bool Fire(Random random)
    {
        if (Limit is { } limit && _fired >= limit)
        {
            return false;
        }

        _seen++;
        if (_seen % Math.Max(Every, 1) != 0 || (Chance < 1 && random.NextDouble() >= Chance))
        {
            return false;
        }

        _fired++;
        return true;
    }

    /// <summary>Apply this rule to the reply the device would have sent.</summary>
    public ServerReply Apply(ServerReply correct, ConfirmedService service) => Kind switch
    {
        FaultKind.Error => new ServerReply.ErrorReply(Protocol.Services.ServiceCodec.Encode(new Protocol.Services.BacnetError(ErrorClass, ErrorCode))),
        FaultKind.Reject => new ServerReply.Reject(RejectReason),
        FaultKind.Abort => new ServerReply.Abort(AbortReason),
        FaultKind.Drop => new ServerReply.None(),
        FaultKind.Delay => correct with { Faults = (correct.Faults ?? new()) with { Delay = Delay } },
        FaultKind.Duplicate => correct with { Faults = (correct.Faults ?? new()) with { SendTwice = true } },
        FaultKind.WrongInvokeId => correct with { Faults = (correct.Faults ?? new()) with { InvokeIdOffset = 1 } },
        FaultKind.Oversize => correct with { Faults = (correct.Faults ?? new()) with { IgnoreClientMaxApdu = true } },
        FaultKind.DropSegment => correct with { Faults = (correct.Faults ?? new()) with { DropSegment = Segment } },
        FaultKind.SwapSegments => correct with { Faults = (correct.Faults ?? new()) with { SwapSegments = true } },
        FaultKind.WindowSize => correct with { Faults = (correct.Faults ?? new()) with { WindowSize = Window } },
        _ => correct,
    };

    /// <summary>
    /// Parse a rule written as key=value words, e.g.
    /// <c>service=read-property object=analog-input:1 property=present-value error=property:unknown-property every=3</c>.
    /// Actions: <c>error=CLASS:CODE</c>, <c>reject=REASON</c>, <c>abort=REASON</c>, <c>drop</c>, <c>delay=MS</c>,
    /// <c>duplicate</c>, <c>wrong-invoke-id</c>, <c>oversize</c>, <c>drop-segment=N</c>, <c>swap-segments</c>,
    /// <c>window=N</c>. Filters: <c>service=</c>, <c>object=</c>, <c>property=</c>, <c>every=</c>, <c>chance=</c>, <c>limit=</c>.
    /// </summary>
    public static FaultRule Parse(string text)
    {
        var rule = new FaultRule();
        FaultKind? kind = null;
        var inv = CultureInfo.InvariantCulture;
        foreach (var word in text.Split([' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var eq = word.IndexOf('=', StringComparison.Ordinal);
            var key = (eq < 0 ? word : word[..eq]).ToLowerInvariant();
            var value = eq < 0 ? "" : word[(eq + 1)..];
            switch (key)
            {
                case "service":
                    rule = rule with { Service = value is "*" or "any" ? null : BacnetParse.ParseEnum<ConfirmedService>(value) };
                    break;
                case "object":
                    rule = rule with { Object = BacnetParse.ParseObject(value) };
                    break;
                case "property":
                    rule = rule with { Property = BacnetParse.ParseProperty(value) };
                    break;
                case "every":
                    rule = rule with { Every = int.Parse(value, inv) };
                    break;
                case "chance":
                    rule = rule with { Chance = value.EndsWith('%') ? double.Parse(value[..^1], inv) / 100 : double.Parse(value, inv) };
                    break;
                case "limit":
                    rule = rule with { Limit = int.Parse(value, inv) };
                    break;
                case "error":
                    var parts = value.Split(':', 2);
                    if (parts.Length != 2)
                    {
                        throw new FormatException($"'{word}' should look like error=property:unknown-property.");
                    }

                    kind = FaultKind.Error;
                    rule = rule with { ErrorClass = BacnetParse.ParseEnum<ErrorClass>(parts[0]), ErrorCode = BacnetParse.ParseEnum<ErrorCode>(parts[1]) };
                    break;
                case "reject":
                    kind = FaultKind.Reject;
                    rule = rule with { RejectReason = BacnetParse.ParseEnum<RejectReason>(value) };
                    break;
                case "abort":
                    kind = FaultKind.Abort;
                    rule = rule with { AbortReason = BacnetParse.ParseEnum<AbortReason>(value) };
                    break;
                case "drop":
                    kind = FaultKind.Drop;
                    break;
                case "delay":
                    kind = FaultKind.Delay;
                    rule = rule with { Delay = TimeSpan.FromMilliseconds(double.Parse(value, inv)) };
                    break;
                case "duplicate":
                    kind = FaultKind.Duplicate;
                    break;
                case "wrong-invoke-id":
                    kind = FaultKind.WrongInvokeId;
                    break;
                case "oversize":
                    kind = FaultKind.Oversize;
                    break;
                case "drop-segment":
                    kind = FaultKind.DropSegment;
                    rule = rule with { Segment = int.Parse(value, inv) };
                    break;
                case "swap-segments":
                    kind = FaultKind.SwapSegments;
                    break;
                case "window":
                    kind = FaultKind.WindowSize;
                    rule = rule with { Window = byte.Parse(value, inv) };
                    break;
                default:
                    throw new FormatException($"Unknown fault word '{word}'. Actions: error=, reject=, abort=, drop, delay=, duplicate, wrong-invoke-id, oversize, drop-segment=, swap-segments, window=. Filters: service=, object=, property=, every=, chance=, limit=.");
            }
        }

        return kind is { } k ? rule with { Kind = k } : throw new FormatException($"Fault '{text}' has no action (error=, reject=, abort=, drop, delay=, …).");
    }

    public override string ToString()
    {
        var action = Kind switch
        {
            FaultKind.Error => $"error={BacnetNames.Of(ErrorClass)}:{BacnetNames.Of(ErrorCode)}",
            FaultKind.Reject => $"reject={BacnetNames.Of(RejectReason)}",
            FaultKind.Abort => $"abort={BacnetNames.Of(AbortReason)}",
            FaultKind.Delay => string.Create(CultureInfo.InvariantCulture, $"delay={Delay.TotalMilliseconds}"),
            FaultKind.DropSegment => $"drop-segment={Segment}",
            FaultKind.WindowSize => $"window={Window}",
            FaultKind.WrongInvokeId => "wrong-invoke-id",
            FaultKind.SwapSegments => "swap-segments",
            _ => Kind.ToString().ToLowerInvariant(),
        };
        var filters = new List<string>();
        if (Service is { } s)
        {
            filters.Add($"service={BacnetNames.Of(s)}");
        }

        if (Object is { } o)
        {
            filters.Add($"object={BacnetNames.Of(o.Type)}:{o.Instance}");
        }

        if (Property is { } p)
        {
            filters.Add($"property={BacnetNames.Of(p)}");
        }

        if (Every != 1)
        {
            filters.Add(string.Create(CultureInfo.InvariantCulture, $"every={Every}"));
        }

        if (Chance < 1)
        {
            filters.Add(string.Create(CultureInfo.InvariantCulture, $"chance={Chance}"));
        }

        if (Limit is { } l)
        {
            filters.Add(string.Create(CultureInfo.InvariantCulture, $"limit={l}"));
        }

        return string.Join(' ', filters.Append(action));
    }
}

/// <summary>Device-level faults: how the device announces itself and whether it answers at all.</summary>
public sealed record DeviceFaults
{
    /// <summary>Max_APDU to announce in I-Am instead of the real one.</summary>
    public uint? IAmMaxApdu { get; init; }

    /// <summary>Segmentation to announce in I-Am instead of the real one.</summary>
    public Segmentation? IAmSegmentation { get; init; }

    /// <summary>Answer nothing at all (the device is off line).</summary>
    public bool Offline { get; init; }
}
