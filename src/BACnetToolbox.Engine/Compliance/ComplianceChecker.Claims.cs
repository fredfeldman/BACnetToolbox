using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Compliance;

/// <summary>PICS vs reality, EDE vs reality: every claim in the document the device does not meet.</summary>
public sealed partial class ComplianceChecker
{
    private async Task ClaimsAsync(DeviceClaims claims, CancellationToken ct)
    {
        var g = claims.Source;
        var key = g.ToLowerInvariant();
        var from = claims.FileName is null ? g : $"{g} ({Path.GetFileName(claims.FileName)})";

        _log.Start();
        if (claims.ServicesExecuted is { } claimed && _services is { } pss)
        {
            var problems = new List<string>();
            var warnings = new List<string>();
            foreach (var bit in claimed.Order())
            {
                if (bit >= pss.Count || !pss[bit])
                {
                    problems.Add($"{ServiceBits.Name(bit)} is in the {g} but not in Protocol_Services_Supported");
                }
                else if (_refused.Contains(bit))
                {
                    problems.Add($"{ServiceBits.Name(bit)} is in the {g} but the device refused it");
                }
            }

            foreach (var bit in Enumerable.Range(0, pss.Count).Where(b => pss[b] && !claimed.Contains(b)))
            {
                warnings.Add($"{ServiceBits.Name(bit)} is executed but not in the {g}");
            }

            Report($"{key}.services", g, $"Services in the {from} match the device", "135 Annex A", problems, warnings);
        }
        else
        {
            _log.Skip($"{key}.services", g, $"Services in the {from}", "135 Annex A", claims.ServicesExecuted is null ? $"the {g} lists no services" : "Protocol_Services_Supported unreadable");
        }

        _log.Start();
        if (claims.ObjectTypes is { } types && _objectTypes is { } pots)
        {
            var problems = types.Where(t => (int)t >= pots.Count || !pots[(int)t]).Select(t => $"{BacnetNames.Of(t)} is in the {g} but not in Protocol_Object_Types_Supported").ToList();
            var warnings = _objectList.Select(x => x.Type).Distinct().Where(t => !types.Contains(t)).Select(t => $"{BacnetNames.Of(t)} objects exist but the type is not in the {g}").ToList();
            Report($"{key}.object-types", g, $"Object types in the {from} match the device", "135 Annex A", problems, warnings);
        }

        _log.Start();
        var facts = new List<string>();
        var iam = _discovered.IAm;
        if (claims.VendorId is { } vendor && vendor != iam.VendorId)
        {
            facts.Add($"vendor identifier {vendor} in the {g}, the device says {iam.VendorId}");
        }

        if (claims.MaxApdu is { } maxApdu && maxApdu != iam.MaxApduLengthAccepted)
        {
            facts.Add($"Max APDU {maxApdu} in the {g}, the device says {iam.MaxApduLengthAccepted}");
        }

        var tx = iam.Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedTransmit;
        var rx = iam.Segmentation is Segmentation.SegmentedBoth or Segmentation.SegmentedReceive;
        if (claims.SegmentedTransmit is { } ctx && ctx != tx)
        {
            facts.Add($"the {g} says it {(ctx ? "can" : "cannot")} transmit segments; the device says {BacnetNames.Of(iam.Segmentation)}");
        }

        if (claims.SegmentedReceive is { } crx && crx != rx)
        {
            facts.Add($"the {g} says it {(crx ? "can" : "cannot")} receive segments; the device says {BacnetNames.Of(iam.Segmentation)}");
        }

        if (claims.VendorId is not null || claims.MaxApdu is not null || claims.SegmentedTransmit is not null || claims.SegmentedReceive is not null)
        {
            _log.Expect($"{key}.device", g, $"Vendor, Max APDU and segmentation in the {from}", "135 Annex A", facts);
        }

        if (claims.Objects.Count == 0)
        {
            return;
        }

        _log.Start();
        var inDevice = _objectList.ToHashSet();
        var absent = claims.Objects.Where(o => !inDevice.Contains(o.Id)).Select(o => $"{Name(o.Id)}{(o.Name is { } n ? $" \"{n}\"" : "")}").ToList();
        var extra = claims.ObjectsComplete ? _objectList.Where(id => claims.Objects.All(o => o.Id != id)).Select(Name).ToList() : [];
        Report($"{key}.objects", g, $"Objects in the {from} exist in the device", "135 Annex A", absent, extra.Select(x => $"{x} is in the device but not in the {g}").ToList(),
            $"{claims.Objects.Count} objects listed");

        _log.Start();
        var names = new List<string>();
        var values = new List<string>();
        int compared = 0, uncompared = 0;
        foreach (var o in claims.Objects.Where(o => inDevice.Contains(o.Id)))
        {
            ct.ThrowIfCancellationRequested();
            if (o.Name is { } want)
            {
                var have = await ReadCachedAsync(o.Id, PropertyIdentifier.ObjectName, ct).ConfigureAwait(false);
                if (have.Value is [BacnetValue.CharacterStringValue s] && s.Value.Value != want)
                {
                    names.Add($"{Name(o.Id)} is \"{s.Value.Value}\", the {g} says \"{want}\"");
                }
            }

            foreach (var (property, text) in o.Values)
            {
                if (property is PropertyIdentifier.ObjectName or PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectType)
                {
                    continue;
                }

                var have = await ReadCachedAsync(o.Id, property, ct).ConfigureAwait(false);
                if (have.Error is { } e)
                {
                    values.Add($"{Name(o.Id)} {BacnetNames.Of(property)}: the {g} gives a value, the device says {Name(e)}");
                    continue;
                }

                switch (Compare(o.Id, property, text, have.Value!))
                {
                    case true:
                        compared++;
                        break;
                    case false:
                        compared++;
                        values.Add($"{Name(o.Id)} {BacnetNames.Of(property)} is {string.Join(", ", BacnetText.FormatProperty(o.Id, property, null, have.Value!))}, the {g} says {text.Trim()}");
                        break;
                    default:
                        uncompared++;
                        break;
                }
            }
        }

        _log.Expect($"{key}.names", g, $"Object names match the {from}", "135 Annex A", names);
        _log.Expect($"{key}.values", g, $"Property values match the {from}", "135 Annex A", values,
            $"{compared} values compared" + (uncompared > 0 ? $", {uncompared} not comparable (lists, constructed values or '?')" : ""));
    }

    private void Report(string id, string group, string title, string reference, List<string> problems, List<string> warnings, string passDetail = "")
    {
        if (problems.Count > 0)
        {
            _log.Expect(id, group, title, reference, [.. problems, .. warnings]);
        }
        else if (warnings.Count > 0)
        {
            _log.Add(id, group, title, reference, CheckStatus.Warn, string.Join("; ", warnings.Take(20)) + (warnings.Count > 20 ? $"; … {warnings.Count - 20} more" : ""));
        }
        else
        {
            _log.Pass(id, group, title, reference, passDetail);
        }
    }

    private async Task<ReadResult> ReadCachedAsync(ObjectIdentifier id, PropertyIdentifier p, CancellationToken ct)
    {
        if (_read.GetValueOrDefault(id)?.FirstOrDefault(r => r.Property == p) is { } row)
        {
            return row;
        }

        try
        {
            return await _explorer.ReadOneAsync(_at, id, p, ct).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            return new ReadResult(p, null, null, new BacnetError(ErrorClass.Communication, ErrorCode.Timeout));
        }
    }

    private static string Norm(string s) => new([.. s.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant)]);

    /// <summary>
    /// True/false when the document's text can be compared with the value read; null when it cannot (lists,
    /// constructed values, '?' for "varies"). Numbers within 0.5 % (EPICS rounds); enumerations by name or number.
    /// </summary>
    public static bool? Compare(ObjectIdentifier id, PropertyIdentifier property, string text, IReadOnlyList<BacnetValue> value)
    {
        var t = text.Trim();
        if (t.Length == 0 || t == "?" || t.StartsWith('{') || t.StartsWith('(') && value is not [BacnetValue.ObjectIdValue] || value.Count != 1)
        {
            return null;
        }

        var unquoted = t.Length >= 2 && t[0] == '"' && t[^1] == '"' ? t[1..^1] : t;
        switch (value[0])
        {
            case BacnetValue.CharacterStringValue s:
                return s.Value.Value == unquoted;
            case BacnetValue.BooleanValue b:
                return Norm(t) switch
                {
                    "true" or "t" or "1" => b.Value,
                    "false" or "f" or "0" => !b.Value,
                    _ => null,
                };
            case BacnetValue.RealValue or BacnetValue.DoubleValue or BacnetValue.UnsignedValue or BacnetValue.SignedValue:
                if (!double.TryParse(unquoted, NumberStyles.Float, CultureInfo.InvariantCulture, out var want))
                {
                    return null;
                }

                var have = value[0] switch
                {
                    BacnetValue.RealValue r => r.Value,
                    BacnetValue.DoubleValue d => d.Value,
                    BacnetValue.UnsignedValue u => u.Value,
                    BacnetValue.SignedValue n => (double)n.Value,
                    _ => double.NaN,
                };
                return Math.Abs(have - want) <= Math.Max(0.005 * Math.Abs(want), 0.01);
            case BacnetValue.EnumeratedValue e:
                if (uint.TryParse(unquoted, NumberStyles.None, CultureInfo.InvariantCulture, out var n2))
                {
                    return n2 == e.Value;
                }

                var formatted = BacnetText.FormatValue(id, property, value[0]);
                var name = formatted.Contains(" (", StringComparison.Ordinal) ? formatted[..formatted.IndexOf(" (", StringComparison.Ordinal)] : null;
                return name is null ? null : Norm(name) == Norm(unquoted);
            case BacnetValue.ObjectIdValue o:
                var parts = t.Trim('(', ')').Split(',', StringSplitOptions.TrimEntries);
                return parts.Length == 2 && uint.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var inst)
                    ? inst == o.Value.Instance && (Norm(parts[0]) == Norm(BacnetNames.Of(o.Value.Type)) || parts[0] == ((int)o.Value.Type).ToString(CultureInfo.InvariantCulture))
                    : null;
            default:
                return null;
        }
    }
}
