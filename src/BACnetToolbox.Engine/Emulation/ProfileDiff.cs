using System.Globalization;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Engine.Emulation;

public enum DiffKind
{
    Device,
    Behaviour,
    MissingObject,
    ExtraObject,
    PropertyOrder,
    MissingProperty,
    ExtraProperty,
    Value,
    Error,
    Writable,
    Latency,
}

/// <summary>One difference between two profiles.</summary>
public sealed record ProfileDifference(DiffKind Kind, string Where, string Left, string Right)
{
    public override string ToString() => $"{Kind,-15} {Where}: {Left} | {Right}";
}

/// <summary>Reply-time summary of a profile, in milliseconds.</summary>
public sealed record LatencySummary(int Count, double Median, double P95, double Max)
{
    public static LatencySummary? Of(IReadOnlyList<double>? samples)
    {
        if (samples is not { Count: > 0 })
        {
            return null;
        }

        var sorted = samples.Order().ToArray();
        return new LatencySummary(sorted.Length, sorted[sorted.Length / 2], sorted[Math.Min(sorted.Length - 1, (int)Math.Ceiling(sorted.Length * 0.95) - 1)], sorted[^1]);
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"median {Median:0.0} ms, p95 {P95:0.0} ms, max {Max:0.0} ms ({Count} replies)");
}

public sealed record DiffOptions
{
    /// <summary>Properties whose values change by themselves and are not compared (their presence and errors still are).</summary>
    public IReadOnlySet<PropertyIdentifier> Volatile { get; init; } = new HashSet<PropertyIdentifier>
    {
        PropertyIdentifier.LocalDate, PropertyIdentifier.LocalTime, PropertyIdentifier.UtcOffset, PropertyIdentifier.DaylightSavingsStatus,
        PropertyIdentifier.DeviceAddressBinding, PropertyIdentifier.ActiveCovSubscriptions, PropertyIdentifier.LogBuffer,
        PropertyIdentifier.RecordCount, PropertyIdentifier.TotalRecordCount, PropertyIdentifier.TimeOfDeviceRestart,
    };

    /// <summary>Also leave out Present_Value (and what follows it): for devices whose inputs move between the two reads.</summary>
    public bool IgnorePresentValue { get; init; }

    /// <summary>Compare reply times: a difference is reported when the medians differ by more than this many ms plus <see cref="LatencyTolerance"/> of the larger.</summary>
    public double LatencyToleranceMs { get; init; } = 5;

    public double LatencyTolerance { get; init; } = 0.5;

    public bool CompareLatency { get; init; } = true;

    /// <summary>The two devices have different instance numbers on purpose (emulation run beside the original).</summary>
    public bool IgnoreInstance { get; init; }
}

/// <summary>
/// Side-by-side comparison of two profiles, e.g. a clone of the real device and a clone of its emulation:
/// I-Am settings, recorded behaviour, objects, property order, values (octet for octet), errors and reply times.
/// No differences means a client reading both sees the same device.
/// </summary>
public static class ProfileDiff
{
    private static readonly HashSet<PropertyIdentifier> FollowPresentValue =
    [
        PropertyIdentifier.PresentValue, PropertyIdentifier.StatusFlags, PropertyIdentifier.PriorityArray, PropertyIdentifier.CurrentCommandPriority,
        PropertyIdentifier.EventState, PropertyIdentifier.Reliability, PropertyIdentifier.ElapsedActiveTime, PropertyIdentifier.ChangeOfStateCount,
        PropertyIdentifier.ChangeOfStateTime, PropertyIdentifier.TimeOfActiveTimeReset, PropertyIdentifier.TimeOfStateCountReset,
    ];

    public static List<ProfileDifference> Compare(DeviceProfile left, DeviceProfile right, DiffOptions? options = null)
    {
        options ??= new DiffOptions();
        var diffs = new List<ProfileDifference>();
        void Add(DiffKind kind, string where, object? l, object? r)
        {
            var ls = l?.ToString() ?? "(none)";
            var rs = r?.ToString() ?? "(none)";
            if (ls != rs)
            {
                diffs.Add(new ProfileDifference(kind, where, ls, rs));
            }
        }

        if (!options.IgnoreInstance)
        {
            Add(DiffKind.Device, "instance", left.Device.Instance, right.Device.Instance);
        }

        Add(DiffKind.Device, "max-apdu", left.Device.MaxApdu, right.Device.MaxApdu);
        Add(DiffKind.Device, "segmentation", left.Device.Segmentation, right.Device.Segmentation);
        Add(DiffKind.Device, "vendor-id", left.Device.VendorId, right.Device.VendorId);

        var lb = left.Behaviour ?? new ProfileBehaviour();
        var rb = right.Behaviour ?? new ProfileBehaviour();
        Add(DiffKind.Behaviour, "services", lb.Services is null ? null : string.Join(",", lb.Services), rb.Services is null ? null : string.Join(",", rb.Services));
        Add(DiffKind.Behaviour, "unsupported-service", lb.UnsupportedService, rb.UnsupportedService);
        Add(DiffKind.Behaviour, "unknown-object", lb.UnknownObject, rb.UnknownObject);
        Add(DiffKind.Behaviour, "unknown-property", lb.UnknownProperty, rb.UnknownProperty);
        Add(DiffKind.Behaviour, "not-an-array", lb.NotAnArray, rb.NotAnArray);
        Add(DiffKind.Behaviour, "scalars-are-arrays", lb.ScalarsAreArrays, rb.ScalarsAreArrays);
        Add(DiffKind.Behaviour, "invalid-array-index", lb.InvalidArrayIndex, rb.InvalidArrayIndex);
        Add(DiffKind.Behaviour, "read-all", lb.ReadAll, rb.ReadAll);
        if (lb.Cov is not null || rb.Cov is not null)
        {
            var lc = lb.Cov ?? new ProfileCov();
            var rc = rb.Cov ?? new ProfileCov();
            Add(DiffKind.Behaviour, "cov-object-types", lc.ObjectTypes is null ? null : string.Join(",", lc.ObjectTypes), rc.ObjectTypes is null ? null : string.Join(",", rc.ObjectTypes));
            Add(DiffKind.Behaviour, "cov-not-supported", lc.NotSupported, rc.NotSupported);
            Add(DiffKind.Behaviour, "cov-max-subscriptions", lc.MaxSubscriptions, rc.MaxSubscriptions);
            Add(DiffKind.Behaviour, "cov-full", lc.Full, rc.Full);
            Add(DiffKind.Behaviour, "cov-indefinite", lc.Indefinite, rc.Indefinite);
            Add(DiffKind.Behaviour, "cov-confirmed", lc.Confirmed, rc.Confirmed);
            Add(DiffKind.Behaviour, "cov-max-lifetime", lc.MaxLifetime, rc.MaxLifetime);
            Add(DiffKind.Behaviour, "cov-lifetime-too-long", lc.LifetimeTooLong, rc.LifetimeTooLong);
        }

        if (options.CompareLatency && LatencySummary.Of(lb.LatencyMs) is { } ll && LatencySummary.Of(rb.LatencyMs) is { } rl
            && Math.Abs(ll.Median - rl.Median) > options.LatencyToleranceMs + (options.LatencyTolerance * Math.Max(ll.Median, rl.Median)))
        {
            diffs.Add(new ProfileDifference(DiffKind.Latency, "reply time", ll.ToString(), rl.ToString()));
        }

        // Device objects are matched by type even when their instance numbers differ.
        static string Key(ProfileObject o) => o.ObjectId.Type == ObjectType.Device ? "device" : o.ObjectId.ToString();
        var rightObjects = right.Objects.ToDictionary(Key);
        var leftKeys = left.Objects.Select(Key).ToHashSet();
        foreach (var lo in left.Objects)
        {
            if (!rightObjects.TryGetValue(Key(lo), out var ro))
            {
                diffs.Add(new ProfileDifference(DiffKind.MissingObject, lo.Id, "present", "missing"));
                continue;
            }

            CompareObject(lo, ro, options, diffs);
        }

        foreach (var ro in right.Objects.Where(o => !leftKeys.Contains(Key(o))))
        {
            diffs.Add(new ProfileDifference(DiffKind.ExtraObject, ro.Id, "missing", "present"));
        }

        return diffs;
    }

    private static void CompareObject(ProfileObject lo, ProfileObject ro, DiffOptions options, List<ProfileDifference> diffs)
    {
        var lp = lo.Properties.Select(p => p.Id).ToList();
        var rp = ro.Properties.Select(p => p.Id).ToList();
        var common = lp.Intersect(rp).ToList();
        if (!common.SequenceEqual(rp.Intersect(lp)))
        {
            diffs.Add(new ProfileDifference(DiffKind.PropertyOrder, lo.Id, string.Join(",", common.Select(ProfileValue.PropertyName)), string.Join(",", rp.Intersect(lp).Select(ProfileValue.PropertyName))));
        }

        foreach (var p in lp.Except(rp))
        {
            diffs.Add(new ProfileDifference(DiffKind.MissingProperty, $"{lo.Id} {ProfileValue.PropertyName(p)}", "present", "missing"));
        }

        foreach (var p in rp.Except(lp))
        {
            diffs.Add(new ProfileDifference(DiffKind.ExtraProperty, $"{lo.Id} {ProfileValue.PropertyName(p)}", "missing", "present"));
        }

        foreach (var p in common)
        {
            var l = lo.Find(p)!;
            var r = ro.Find(p)!;
            var where = $"{lo.Id} {ProfileValue.PropertyName(p)}";
            if (l.Error != r.Error)
            {
                diffs.Add(new ProfileDifference(DiffKind.Error, where, l.Error ?? Show(l), r.Error ?? Show(r)));
                continue;
            }

            if (l.Error is null && !options.Volatile.Contains(p) && !(options.IgnorePresentValue && FollowPresentValue.Contains(p))
                && !(p == PropertyIdentifier.ObjectIdentifier && lo.ObjectId.Type == ObjectType.Device)
                && !(p == PropertyIdentifier.ObjectList && lo.ObjectId.Type == ObjectType.Device && SameIgnoringDevice(l, r))
                && !ProfileValue.SameOctets(ProfileValue.Load(l), ProfileValue.Load(r)))
            {
                diffs.Add(new ProfileDifference(DiffKind.Value, where, Show(l), Show(r)));
            }

            if (l.Writable is { } lw && r.Writable is { } rw && lw != rw)
            {
                diffs.Add(new ProfileDifference(DiffKind.Writable, where, lw ? "writable" : l.WriteError ?? "read-only", rw ? "writable" : r.WriteError ?? "read-only"));
            }
        }
    }

    private static bool SameIgnoringDevice(ProfileProperty l, ProfileProperty r)
    {
        static IEnumerable<BacnetValue> Strip(IEnumerable<BacnetValue> v) => v.Select(x => x is BacnetValue.ObjectIdValue { Value.Type: ObjectType.Device } ? BacnetValue.ObjectId(ObjectType.Device, 0) : x);
        return ProfileValue.SameOctets([.. Strip(ProfileValue.Load(l))], [.. Strip(ProfileValue.Load(r))]);
    }

    /// <summary>A value shown short enough for one line.</summary>
    public static string Show(ProfileProperty p)
    {
        if (p.Error is { } e)
        {
            return e;
        }

        var text = p.Raw is { } raw ? "raw " + raw
            : p.Values is { } list ? $"[{string.Join(", ", list.Select(v => v["value"]?.ToJsonString() ?? v["type"]?.ToString()))}]"
            : p.Value?["value"]?.ToJsonString() ?? p.Value?["type"]?.ToString() ?? "";
        return text.Length > 80 ? text[..77] + "..." : text;
    }
}
