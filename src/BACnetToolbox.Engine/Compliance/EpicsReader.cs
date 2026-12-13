using System.Globalization;
using System.Text;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Engine.Compliance;

/// <summary>
/// Reads an EPICS file [135.1 Annex A]: the text PICS vendors ship and the BTL test tools read. Tolerant: unknown
/// sections, proprietary properties and odd spacing are skipped, not refused. What it understands becomes
/// <see cref="DeviceClaims"/> for the compliance check.
/// </summary>
public static class EpicsReader
{
    public static DeviceClaims Read(string path) => Parse(File.ReadAllText(path), path);

    public static DeviceClaims Parse(string text, string? fileName = null)
    {
        var body = StripComments(text);
        var sections = Sections(body);

        IReadOnlySet<int>? services = null;
        if (Find(sections, "standardapplicationservicessupported") is { } svc)
        {
            var set = new HashSet<int>();
            foreach (var line in Lines(svc))
            {
                var words = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                var roles = words.Where(w => w.Equals("Initiate", StringComparison.OrdinalIgnoreCase) || w.Equals("Execute", StringComparison.OrdinalIgnoreCase)).ToList();
                var name = string.Concat(words.TakeWhile(w => !roles.Contains(w)));
                if (ServiceBits.Find(name) is not { } bit)
                {
                    continue;
                }

                // I-Am and I-Have are only ever initiated; their bit means "supported".
                var execute = roles.Any(r => r.Equals("Execute", StringComparison.OrdinalIgnoreCase));
                if (execute || bit is 26 or 27 && roles.Count > 0)
                {
                    set.Add(bit);
                }
            }

            services = set;
        }

        IReadOnlySet<ObjectType>? types = null;
        if (Find(sections, "standardobjecttypessupported") is { } ot)
        {
            types = Lines(ot).Select(ObjectTypeOf).Where(t => t is not null).Select(t => t!.Value).ToHashSet();
        }

        bool? segTx = null, segRx = null;
        if (Find(sections, "segmentationcapability") is { } seg)
        {
            var lines = Lines(seg).Select(Norm).ToList();
            segTx = lines.Any(l => l.Contains("transmit", StringComparison.Ordinal));
            segRx = lines.Any(l => l.Contains("receive", StringComparison.Ordinal));
        }

        var objects = new List<ExpectedObject>();
        if (Find(sections, "listofobjectsintestdevice") is { } list)
        {
            foreach (var block in Groups(list))
            {
                if (ParseObject(block) is { } o)
                {
                    objects.Add(o);
                }
            }
        }

        uint? vendor = null, maxApdu = null;
        if (objects.FirstOrDefault(o => o.Id.Type == ObjectType.Device) is { } dev)
        {
            vendor = Unsigned(dev.Values.GetValueOrDefault(PropertyIdentifier.VendorIdentifier));
            maxApdu = Unsigned(dev.Values.GetValueOrDefault(PropertyIdentifier.MaxApduLengthAccepted));
            if (dev.Values.GetValueOrDefault(PropertyIdentifier.SegmentationSupported) is { } s)
            {
                var n = Norm(s);
                segTx = n is "segmentedboth" or "segmentedtransmit";
                segRx = n is "segmentedboth" or "segmentedreceive";
            }

            if (services is null && dev.Values.GetValueOrDefault(PropertyIdentifier.ProtocolServicesSupported) is { } pss)
            {
                services = Bits(pss);
            }

            if (types is null && dev.Values.GetValueOrDefault(PropertyIdentifier.ProtocolObjectTypesSupported) is { } pots)
            {
                types = Bits(pots)?.Select(b => (ObjectType)b).ToHashSet();
            }
        }

        return new DeviceClaims
        {
            Source = "PICS",
            FileName = fileName,
            ServicesExecuted = services,
            ObjectTypes = types,
            Objects = objects,
            VendorId = vendor,
            MaxApdu = maxApdu,
            SegmentedTransmit = segTx,
            SegmentedReceive = segRx,
            ObjectsComplete = objects.Count > 0,
        };
    }

    private static string Norm(string s) => new([.. s.Where(char.IsLetterOrDigit).Select(char.ToLowerInvariant)]);

    private static uint? Unsigned(string? s) =>
        uint.TryParse(s?.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v) ? v : null;

    /// <summary>"(T,F,T)" or "{T,F,T}" → set bit numbers.</summary>
    private static HashSet<int>? Bits(string s)
    {
        var parts = s.Trim().Trim('(', ')', '{', '}').Split(',', StringSplitOptions.TrimEntries);
        if (parts.Any(p => p is not ("T" or "F" or "t" or "f" or "TRUE" or "FALSE" or "true" or "false")))
        {
            return null;
        }

        return [.. parts.Select((p, i) => (p, i)).Where(x => x.p.StartsWith('T') || x.p.StartsWith('t')).Select(x => x.i)];
    }

    private static readonly Lazy<List<(string Key, ObjectType Type)>> TypeNames = new(() =>
        [.. Enum.GetValues<ObjectType>().Select(t => (Norm(BacnetNames.Of(t)), t)).Where(x => x.Item1.Length > 0).OrderByDescending(x => x.Item1.Length)]);

    /// <summary>"Analog Input   Createable Deleteable" → AnalogInput (longest name wins: Trend Log Multiple, not Trend Log).</summary>
    private static ObjectType? ObjectTypeOf(string line)
    {
        var n = Norm(line);
        foreach (var (key, type) in TypeNames.Value)
        {
            if (n.StartsWith(key, StringComparison.Ordinal))
            {
                return type;
            }
        }

        return null;
    }

    private static ExpectedObject? ParseObject(string block)
    {
        var values = new Dictionary<PropertyIdentifier, string>();
        ObjectIdentifier? id = null;
        string? name = null;
        foreach (var (prop, rawValue) in Assignments(block))
        {
            var value = StripAccess(rawValue);
            PropertyIdentifier p;
            try
            {
                p = BacnetParse.ParseProperty(prop.Trim());
            }
            catch (FormatException)
            {
                continue;
            }

            switch (p)
            {
                case PropertyIdentifier.ObjectIdentifier:
                    var inner = value.Trim().Trim('(', ')');
                    var comma = inner.LastIndexOf(',');
                    if (comma > 0)
                    {
                        try
                        {
                            id = BacnetParse.ParseObject($"{inner[..comma].Trim()}:{inner[(comma + 1)..].Trim()}");
                        }
                        catch (FormatException)
                        {
                        }
                    }

                    break;
                case PropertyIdentifier.ObjectName:
                    name = value.Trim().Trim('"');
                    break;
                default:
                    values[p] = value.Trim();
                    break;
            }
        }

        return id is { } oid ? new ExpectedObject(oid, name, values) : null;
    }

    /// <summary>"72.5 W" → "72.5": EPICS marks writable properties with a trailing W (or O for "optionally writable").</summary>
    private static string StripAccess(string v)
    {
        var t = v.TrimEnd();
        return t.Length > 2 && t[^1] is 'W' or 'O' && char.IsWhiteSpace(t[^2]) && !t.EndsWith('"') ? t[..^1].TrimEnd() : t;
    }

    private static string StripComments(string text)
    {
        var sb = new StringBuilder(text.Length);
        foreach (var line in text.Split('\n'))
        {
            var inQuote = false;
            var cut = line.Length;
            for (var i = 0; i < line.Length; i++)
            {
                if (line[i] == '"')
                {
                    inQuote = !inQuote;
                }
                else if (!inQuote && line[i] == '-' && i + 1 < line.Length && line[i + 1] == '-')
                {
                    cut = i;
                    break;
                }
            }

            sb.Append(line.AsSpan(0, cut).TrimEnd('\r')).Append('\n');
        }

        return sb.ToString();
    }

    /// <summary>Top-level "Header: { ... }" sections, by normalized header.</summary>
    private static List<(string Key, string Body)> Sections(string text)
    {
        var result = new List<(string, string)>();
        var i = 0;
        while (i < text.Length)
        {
            var open = IndexOutsideQuotes(text, '{', i);
            if (open < 0)
            {
                break;
            }

            var lineStart = text.LastIndexOf('\n', Math.Max(0, open - 1));
            var header = text[(lineStart + 1)..open];
            if (string.IsNullOrWhiteSpace(header))
            {
                // Brace on its own line: the header is the previous non-blank line.
                var prevEnd = lineStart;
                while (prevEnd > 0)
                {
                    var prevStart = text.LastIndexOf('\n', prevEnd - 1);
                    var candidate = text[(prevStart + 1)..prevEnd];
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        header = candidate;
                        break;
                    }

                    prevEnd = prevStart;
                }
            }

            var close = Matching(text, open);
            if (close < 0)
            {
                break;
            }

            result.Add((Norm(header), text[(open + 1)..close]));
            i = close + 1;
        }

        return result;
    }

    private static string? Find(List<(string Key, string Body)> sections, string key) =>
        sections.FirstOrDefault(s => s.Key.Contains(key, StringComparison.Ordinal)).Body;

    private static IEnumerable<string> Lines(string body) =>
        body.Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0);

    /// <summary>The "{ ... }" groups at the top of <paramref name="body"/>.</summary>
    private static IEnumerable<string> Groups(string body)
    {
        var i = 0;
        while ((i = IndexOutsideQuotes(body, '{', i)) >= 0)
        {
            var close = Matching(body, i);
            if (close < 0)
            {
                yield break;
            }

            yield return body[(i + 1)..close];
            i = close + 1;
        }
    }

    /// <summary>"name: value" pairs; a value runs to the end of the line, or further while brackets are open.</summary>
    private static IEnumerable<(string Property, string Value)> Assignments(string block)
    {
        var i = 0;
        while (i < block.Length)
        {
            while (i < block.Length && char.IsWhiteSpace(block[i]))
            {
                i++;
            }

            var colon = block.IndexOf(':', i);
            var eol = block.IndexOf('\n', i);
            if (colon < 0)
            {
                yield break;
            }

            if (eol >= 0 && eol < colon)
            {
                i = eol + 1;
                continue;
            }

            var prop = block[i..colon];
            var j = colon + 1;
            int depth = 0;
            var inQuote = false;
            for (; j < block.Length; j++)
            {
                var c = block[j];
                if (c == '"')
                {
                    inQuote = !inQuote;
                }
                else if (!inQuote && c is '{' or '(')
                {
                    depth++;
                }
                else if (!inQuote && c is '}' or ')')
                {
                    depth--;
                }
                else if (c == '\n' && depth <= 0 && !inQuote)
                {
                    break;
                }
            }

            yield return (prop, block[(colon + 1)..j].Replace('\n', ' ').Trim());
            i = j + 1;
        }
    }

    private static int IndexOutsideQuotes(string s, char c, int from)
    {
        var inQuote = false;
        for (var i = from; i < s.Length; i++)
        {
            if (s[i] == '"')
            {
                inQuote = !inQuote;
            }
            else if (!inQuote && s[i] == c)
            {
                return i;
            }
        }

        return -1;
    }

    private static int Matching(string s, int open)
    {
        var depth = 0;
        var inQuote = false;
        for (var i = open; i < s.Length; i++)
        {
            if (s[i] == '"')
            {
                inQuote = !inQuote;
            }
            else if (!inQuote && s[i] == '{')
            {
                depth++;
            }
            else if (!inQuote && s[i] == '}' && --depth == 0)
            {
                return i;
            }
        }

        return -1;
    }
}
