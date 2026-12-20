using System.Globalization;
using System.Text;
using BACnetToolbox.Engine.Compliance;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Project.Export;

/// <summary>One data point of an EDE list: the 17 columns of layout 2.3.</summary>
public sealed record EdeRow
{
    public required string Key { get; init; }

    public required uint DeviceInstance { get; init; }

    public required string ObjectName { get; init; }

    public required ObjectType ObjectType { get; init; }

    public required uint ObjectInstance { get; init; }

    public string Description { get; init; } = "";

    public string PresentValueDefault { get; init; } = "";

    public string MinPresentValue { get; init; } = "";

    public string MaxPresentValue { get; init; } = "";

    /// <summary>"W" if the point can be written (commanded), "R" if not.</summary>
    public string Settable { get; init; } = "";

    /// <summary>"W" if COV subscriptions are supported for the point, else empty.</summary>
    public string SupportsCov { get; init; } = "";

    public string HiLimit { get; init; } = "";

    public string LowLimit { get; init; } = "";

    public string StateTextReference { get; init; } = "";

    public string UnitCode { get; init; } = "";

    public string VendorAddress { get; init; } = "";

    public string NotificationClass { get; init; } = "";

    public ObjectIdentifier Id => new(ObjectType, ObjectInstance);
}

/// <summary>
/// Engineering Data Exchange point lists [B.I.G.-EU EDE 2.3]: semicolon-separated text, a short header, then one
/// row per object. Read for "EDE vs reality" in the compliance check; written from a device for integrators.
/// </summary>
public static class EdeFile
{
    private const string ColumnHeader =
        "# keyname;device obj.-instance;object-name;object-type;object-instance;description;present-value-default;min-present-value;max-present-value;settable;supports COV;hi-limit;low-limit;state-text-reference;unit-code;vendor-specific-address;notification-class";

    public static void Write(TextWriter output, string projectName, IEnumerable<EdeRow> rows, string author = "BACnet Tool Box", DateTime? stamp = null)
    {
        var when = (stamp ?? DateTime.Now).ToString("dd.MM.yyyy HH:mm:ss", CultureInfo.InvariantCulture);
        output.WriteLine("#Engineering-Data-Exchange - B.I.G.-EU");
        output.WriteLine($"PROJECT_NAME;{Clean(projectName)}");
        output.WriteLine("VERSION_OF_REFERENCEFILE;1");
        output.WriteLine($"TIMESTAMP_OF_LAST_CHANGE;{when}");
        output.WriteLine($"AUTHOR_OF_LAST_CHANGE;{Clean(author)}");
        output.WriteLine("VERSION_OF_LAYOUT;2.3");
        output.WriteLine("#mandatory;mandatory;mandatory;mandatory;mandatory;optional;optional;optional;optional;optional;optional;optional;optional;optional;optional;optional;optional");
        output.WriteLine(ColumnHeader);
        foreach (var r in rows)
        {
            output.WriteLine(string.Join(';',
                Clean(r.Key), r.DeviceInstance.ToString(CultureInfo.InvariantCulture), Clean(r.ObjectName), ((int)r.ObjectType).ToString(CultureInfo.InvariantCulture),
                r.ObjectInstance.ToString(CultureInfo.InvariantCulture), Clean(r.Description), Clean(r.PresentValueDefault), Clean(r.MinPresentValue), Clean(r.MaxPresentValue),
                r.Settable, r.SupportsCov, Clean(r.HiLimit), Clean(r.LowLimit), Clean(r.StateTextReference), Clean(r.UnitCode), Clean(r.VendorAddress), Clean(r.NotificationClass)));
        }
    }

    /// <summary>EDE has no quoting: a semicolon or line break in a name would split the row.</summary>
    private static string Clean(string s) => s.Replace(';', ',').Replace('\r', ' ').Replace('\n', ' ');

    public static IReadOnlyList<EdeRow> Read(string path)
    {
        using var reader = new StreamReader(path, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return Read(reader);
    }

    /// <summary>Data rows; header lines and comments (#) are skipped. Rows whose mandatory columns do not parse are skipped too.</summary>
    public static IReadOnlyList<EdeRow> Read(TextReader input)
    {
        var rows = new List<EdeRow>();
        while (input.ReadLine() is { } line)
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var c = line.Split(';');
            if (c.Length < 5
                || !uint.TryParse(c[1].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var device)
                || !ushort.TryParse(c[3].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var type)
                || !uint.TryParse(c[4].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var instance))
            {
                continue;
            }

            string At(int i) => i < c.Length ? c[i].Trim() : "";
            rows.Add(new EdeRow
            {
                Key = At(0), DeviceInstance = device, ObjectName = At(2), ObjectType = (ObjectType)type, ObjectInstance = instance,
                Description = At(5), PresentValueDefault = At(6), MinPresentValue = At(7), MaxPresentValue = At(8), Settable = At(9),
                SupportsCov = At(10), HiLimit = At(11), LowLimit = At(12), StateTextReference = At(13), UnitCode = At(14),
                VendorAddress = At(15), NotificationClass = At(16),
            });
        }

        return rows;
    }

    /// <summary>The rows for one device as claims: names, units, description, limits and notification class.</summary>
    public static DeviceClaims ToClaims(IEnumerable<EdeRow> rows, uint deviceInstance, string? fileName = null)
    {
        var objects = new List<ExpectedObject>();
        foreach (var r in rows.Where(r => r.DeviceInstance == deviceInstance))
        {
            var values = new Dictionary<PropertyIdentifier, string>();
            void Put(PropertyIdentifier p, string v)
            {
                if (v.Length > 0)
                {
                    values[p] = v;
                }
            }

            Put(PropertyIdentifier.Description, r.Description);
            Put(PropertyIdentifier.Units, r.UnitCode);
            Put(PropertyIdentifier.MinPresValue, r.MinPresentValue);
            Put(PropertyIdentifier.MaxPresValue, r.MaxPresentValue);
            Put(PropertyIdentifier.HighLimit, r.HiLimit);
            Put(PropertyIdentifier.LowLimit, r.LowLimit);
            Put(PropertyIdentifier.NotificationClass, r.NotificationClass);
            objects.Add(new ExpectedObject(r.Id, r.ObjectName.Length > 0 ? r.ObjectName : null, values));
        }

        return new DeviceClaims { Source = "EDE", FileName = fileName, Objects = objects };
    }

    private static readonly PropertyIdentifier[] Wanted =
    [
        PropertyIdentifier.ObjectName, PropertyIdentifier.Description, PropertyIdentifier.Units, PropertyIdentifier.RelinquishDefault,
        PropertyIdentifier.MinPresValue, PropertyIdentifier.MaxPresValue, PropertyIdentifier.HighLimit, PropertyIdentifier.LowLimit,
        PropertyIdentifier.NotificationClass, PropertyIdentifier.PriorityArray,
    ];

    /// <summary>
    /// Builds the point list of a device by reading it (read-only). <paramref name="covSupported"/>: the device has
    /// SubscribeCOV in Protocol_Services_Supported; COV is then marked for the object types that report it.
    /// </summary>
    public static async Task<IReadOnlyList<EdeRow>> FromDeviceAsync(DeviceExplorer explorer, BacnetAddress address, ObjectIdentifier device, bool covSupported,
        IProgress<(int Done, int Total)>? progress = null, CancellationToken ct = default)
    {
        var list = await explorer.ReadObjectListAsync(address, device, null, ct).ConfigureAwait(false);
        var rows = new List<EdeRow>();
        var done = 0;
        foreach (var id in list)
        {
            ct.ThrowIfCancellationRequested();
            var props = await explorer.ReadPropertiesAsync(address, id, Wanted, ct).ConfigureAwait(false);
            string Text(PropertyIdentifier p)
            {
                var row = props.FirstOrDefault(r => r.Property == p);
                return row?.Value switch
                {
                    null => "",
                    [BacnetValue.CharacterStringValue s] => s.Value.Value,
                    [BacnetValue.EnumeratedValue e] => e.Value.ToString(CultureInfo.InvariantCulture),
                    [BacnetValue.UnsignedValue u] => u.Value.ToString(CultureInfo.InvariantCulture),
                    [BacnetValue.SignedValue n] => n.Value.ToString(CultureInfo.InvariantCulture),
                    [BacnetValue.RealValue r] => r.Value.ToString("R", CultureInfo.InvariantCulture),
                    [BacnetValue.DoubleValue d] => d.Value.ToString("R", CultureInfo.InvariantCulture),
                    _ => "",
                };
            }

            var commandable = props.FirstOrDefault(r => r.Property == PropertyIdentifier.PriorityArray) is { Error: null, Value: not null };
            rows.Add(new EdeRow
            {
                Key = $"{device.Instance}_{BacnetNames.Of(id.Type)}_{id.Instance}",
                DeviceInstance = device.Instance,
                ObjectName = Text(PropertyIdentifier.ObjectName),
                ObjectType = id.Type,
                ObjectInstance = id.Instance,
                Description = Text(PropertyIdentifier.Description),
                PresentValueDefault = Text(PropertyIdentifier.RelinquishDefault),
                MinPresentValue = Text(PropertyIdentifier.MinPresValue),
                MaxPresentValue = Text(PropertyIdentifier.MaxPresValue),
                Settable = id.Type == ObjectType.Device ? "" : commandable ? "W" : "R",
                SupportsCov = covSupported && CovTypes.Contains(id.Type) ? "W" : "",
                HiLimit = Text(PropertyIdentifier.HighLimit),
                LowLimit = Text(PropertyIdentifier.LowLimit),
                UnitCode = Text(PropertyIdentifier.Units),
                NotificationClass = Text(PropertyIdentifier.NotificationClass),
            });
            progress?.Report((++done, list.Count));
        }

        return rows;
    }

    /// <summary>A device's name and point list; COV is marked when the device claims SubscribeCOV.</summary>
    public static async Task<(string Name, IReadOnlyList<EdeRow> Rows)> ReadDeviceAsync(DeviceExplorer explorer, BacnetAddress address, ObjectIdentifier device,
        IProgress<(int Done, int Total)>? progress = null, CancellationToken ct = default)
    {
        var top = await explorer.ReadPropertiesAsync(address, device, [PropertyIdentifier.ObjectName, PropertyIdentifier.ProtocolServicesSupported], ct).ConfigureAwait(false);
        var name = top.FirstOrDefault(r => r.Property == PropertyIdentifier.ObjectName)?.Value is [BacnetValue.CharacterStringValue s] ? s.Value.Value : $"Device {device.Instance}";
        var cov = top.FirstOrDefault(r => r.Property == PropertyIdentifier.ProtocolServicesSupported)?.Value is [BacnetValue.BitStringValue bits] && bits.Value.Count > 5 && bits.Value[5];
        return (name, await FromDeviceAsync(explorer, address, device, cov, progress, ct).ConfigureAwait(false));
    }

    private static readonly HashSet<ObjectType> CovTypes =
    [
        ObjectType.AnalogInput, ObjectType.AnalogOutput, ObjectType.AnalogValue, ObjectType.BinaryInput, ObjectType.BinaryOutput, ObjectType.BinaryValue,
        ObjectType.MultiStateInput, ObjectType.MultiStateOutput, ObjectType.MultiStateValue, ObjectType.Loop,
    ];
}
