using System.Globalization;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

public enum ValueFunctionKind
{
    Ramp,
    Sine,
    Random,
    Square,
}

/// <summary>A value that follows time: ramp, sine, random walk inside a range, or a square wave.</summary>
public sealed record ValueFunction(ValueFunctionKind Kind, double Min, double Max, TimeSpan Period)
{
    public double At(TimeSpan t, Random random)
    {
        var phase = Period > TimeSpan.Zero ? t.TotalSeconds / Period.TotalSeconds % 1.0 : 0;
        return Kind switch
        {
            ValueFunctionKind.Ramp => Min + ((Max - Min) * phase),
            ValueFunctionKind.Sine => ((Min + Max) / 2) + ((Max - Min) / 2 * Math.Sin(2 * Math.PI * phase)),
            ValueFunctionKind.Random => Min + (random.NextDouble() * (Max - Min)),
            _ => phase < 0.5 ? Min : Max,
        };
    }

    /// <summary>"sine:15:25:60" = kind:min:max:period-seconds.</summary>
    public static ValueFunction Parse(string text)
    {
        var p = text.Split(':');
        if (p.Length != 4 || !Enum.TryParse<ValueFunctionKind>(p[0], true, out var kind))
        {
            throw new FormatException($"Function '{text}' should look like sine:15:25:60 (ramp, sine, random or square : min : max : period in seconds).");
        }

        var inv = CultureInfo.InvariantCulture;
        return new ValueFunction(kind, double.Parse(p[1], inv), double.Parse(p[2], inv), TimeSpan.FromSeconds(double.Parse(p[3], inv)));
    }

    public override string ToString() => string.Create(CultureInfo.InvariantCulture, $"{Kind.ToString().ToLowerInvariant()}:{Min}:{Max}:{Period.TotalSeconds}");
}

/// <summary>
/// One object of a simulated device: its properties in order, which of them are required and writable,
/// and, for commandable objects, a working priority array. Object_Identifier, Object_Type, Property_List,
/// Status_Flags and the commandable properties are worked out on read.
/// </summary>
public sealed class SimObject
{
    private static readonly PropertyIdentifier[] Header = [PropertyIdentifier.ObjectIdentifier, PropertyIdentifier.ObjectName, PropertyIdentifier.ObjectType];
    private readonly List<PropertyIdentifier> _order = [];
    private readonly Dictionary<PropertyIdentifier, IReadOnlyList<BacnetValue>> _values = [];
    private readonly Dictionary<PropertyIdentifier, Func<IReadOnlyList<BacnetValue>>> _computed = [];
    private readonly HashSet<PropertyIdentifier> _required = [.. Header];
    private readonly HashSet<PropertyIdentifier> _writable = [];
    private readonly Dictionary<PropertyIdentifier, BacnetError> _errors = [];
    private readonly Dictionary<PropertyIdentifier, BacnetError> _writeErrors = [];

    public SimObject(ObjectIdentifier id, string name)
    {
        Id = id;
        _values[PropertyIdentifier.ObjectName] = [BacnetValue.String(name)];
    }

    /// <summary>
    /// An object recorded from a real device: it has exactly the properties added, in the order added
    /// (header properties included), and stored values are served as they are, Property_List too.
    /// </summary>
    public static SimObject Recorded(ObjectIdentifier id) => new(id, "") { Verbatim = true };

    /// <summary>Properties, their order and Property_List come from a recording (see <see cref="Recorded"/>).</summary>
    public bool Verbatim { get; private init; }

    public ObjectIdentifier Id { get; }

    public ObjectType Type => Id.Type;

    public string Name => _values[PropertyIdentifier.ObjectName] is [BacnetValue.CharacterStringValue s] ? s.Value.Value : "";

    /// <summary>The 16 priority slots (null slots are relinquished); null when the object is not commandable.</summary>
    public BacnetValue?[]? PriorityArray { get; private set; }

    public bool IsCommandable => PriorityArray is not null;

    /// <summary>Optional function Present_Value follows while the object is in service and not commanded.</summary>
    public ValueFunction? Function { get; set; }

    /// <summary>Trend log buffer (Trend Log objects only).</summary>
    public SimTrendLog? Trend { get; set; }

    /// <summary>Audit log buffer (Audit Log objects only).</summary>
    public SimAuditLog? Audit { get; set; }

    /// <summary>Contents of a File object (File objects only).</summary>
    public SimFile? File { get; set; }

    public bool OutOfService => Get(PropertyIdentifier.OutOfService) is [BacnetValue.BooleanValue { Value: true }];

    /// <summary>Every property the object has, in the order ReadPropertyMultiple ALL returns them.</summary>
    public IEnumerable<PropertyIdentifier> Properties => Verbatim ? _order :
        Header.Concat(_order).Concat(IsCommandable ? [PropertyIdentifier.PresentValue, PropertyIdentifier.PriorityArray, PropertyIdentifier.RelinquishDefault, PropertyIdentifier.CurrentCommandPriority] : [])
            .Concat(_computed.Keys).Append(PropertyIdentifier.PropertyList).Distinct();

    public bool IsRequired(PropertyIdentifier p) => _required.Contains(p) || p is PropertyIdentifier.PropertyList
        || (IsCommandable && p is PropertyIdentifier.PresentValue or PropertyIdentifier.PriorityArray or PropertyIdentifier.RelinquishDefault);

    public bool IsWritable(PropertyIdentifier p) => _writable.Contains(p);

    public bool Has(PropertyIdentifier p) => Properties.Contains(p);

    /// <summary>The error a read of <paramref name="p"/> gives (recorded from a real device), if any.</summary>
    public BacnetError? ErrorOf(PropertyIdentifier p) => _errors.GetValueOrDefault(p);

    /// <summary>The error a write of <paramref name="p"/> gives when it is not writable, if recorded.</summary>
    public BacnetError? WriteErrorOf(PropertyIdentifier p) => _writeErrors.GetValueOrDefault(p);

    /// <summary>Reading <paramref name="p"/> gives <paramref name="error"/> (it is still listed, as ALL lists it).</summary>
    public SimObject SetError(PropertyIdentifier p, BacnetError error)
    {
        Place(p);
        _values.Remove(p);
        _errors[p] = error;
        return this;
    }

    public SimObject SetWriteError(PropertyIdentifier p, BacnetError error)
    {
        _writeErrors[p] = error;
        return this;
    }

    /// <summary>List <paramref name="p"/> at the end of a recorded object's properties (its value is worked out).</summary>
    public void Place(PropertyIdentifier p)
    {
        if (Verbatim ? !_order.Contains(p) : !Header.Contains(p) && !_order.Contains(p))
        {
            _order.Add(p);
        }
    }

    /// <summary>Add or replace a stored property.</summary>
    public SimObject Set(PropertyIdentifier p, IReadOnlyList<BacnetValue> value, bool required = false, bool writable = false)
    {
        if (IsCommandable && p == PropertyIdentifier.PresentValue)
        {
            throw new InvalidOperationException("Present_Value of a commandable object follows its priority array; use Command or RelinquishDefault.");
        }

        if (Verbatim ? !_order.Contains(p) : !_values.ContainsKey(p) && !Header.Contains(p))
        {
            _order.Add(p);
        }

        _errors.Remove(p);
        _values[p] = value;
        if (required)
        {
            _required.Add(p);
        }

        if (writable)
        {
            _writable.Add(p);
        }

        return this;
    }

    public SimObject Set(PropertyIdentifier p, BacnetValue value, bool required = false, bool writable = false) => Set(p, [value], required, writable);

    /// <summary>A property whose value is worked out on each read (Object_List, Local_Time, …).</summary>
    public SimObject Computed(PropertyIdentifier p, Func<IReadOnlyList<BacnetValue>> value, bool required = false)
    {
        _computed[p] = value;
        if (required)
        {
            _required.Add(p);
        }

        return this;
    }

    public void Writable(params PropertyIdentifier[] properties) => _writable.UnionWith(properties);

    public void ReadOnly(params PropertyIdentifier[] properties) => _writable.ExceptWith(properties);

    /// <summary>Give the object a priority array with <paramref name="relinquishDefault"/> as its Relinquish_Default.</summary>
    public SimObject MakeCommandable(BacnetValue relinquishDefault)
    {
        _values.Remove(PropertyIdentifier.PresentValue);
        if (!Verbatim)
        {
            _order.Remove(PropertyIdentifier.PresentValue);
        }

        PriorityArray = new BacnetValue?[16];
        _values[PropertyIdentifier.RelinquishDefault] = [relinquishDefault];
        _writable.UnionWith([PropertyIdentifier.PresentValue, PropertyIdentifier.RelinquishDefault]);
        return this;
    }

    /// <summary>Write a priority slot (null relinquishes it).</summary>
    public void Command(int priority, BacnetValue? value)
    {
        if (PriorityArray is null || priority is < 1 or > 16)
        {
            throw new InvalidOperationException($"{Id} is not commandable at priority {priority}.");
        }

        PriorityArray[priority - 1] = value is BacnetValue.NullValue ? null : value;
    }

    /// <summary>The highest active priority, or null when Relinquish_Default is in effect.</summary>
    public int? ActivePriority => PriorityArray is null ? null : Array.FindIndex(PriorityArray, v => v is not null) is var i and >= 0 ? i + 1 : null;

    /// <summary>Set Present_Value directly (inputs, functions, out-of-service writes); for commandable objects, Relinquish_Default.</summary>
    public void SetPresentValue(BacnetValue value)
    {
        if (IsCommandable)
        {
            _values[PropertyIdentifier.RelinquishDefault] = [value];
        }
        else
        {
            _values[PropertyIdentifier.PresentValue] = [value];
        }
    }

    public IReadOnlyList<BacnetValue>? Get(PropertyIdentifier p)
    {
        if (Verbatim)
        {
            if (_errors.ContainsKey(p) || (!_order.Contains(p) && p is not (PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectType or PropertyIdentifier.ObjectName)))
            {
                return null;
            }

            if (p is PropertyIdentifier.PropertyList or PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectType && _values.TryGetValue(p, out var recorded))
            {
                return recorded;
            }
        }

        switch (p)
        {
            case PropertyIdentifier.ObjectIdentifier:
                return [new BacnetValue.ObjectIdValue(Id)];
            case PropertyIdentifier.ObjectType:
                return [BacnetValue.Enumerated((uint)Type)];
            case PropertyIdentifier.PropertyList:
                return [.. Properties.Where(x => x is not (PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectName or PropertyIdentifier.ObjectType or PropertyIdentifier.PropertyList))
                    .Select(x => BacnetValue.Enumerated((uint)x))];
            case PropertyIdentifier.StatusFlags when _values.ContainsKey(p):
                var fault = Get(PropertyIdentifier.Reliability) is [BacnetValue.EnumeratedValue { Value: not 0 }];
                var overridden = _values[p] is [BacnetValue.BitStringValue b] && b.Value.Count > 2 && b.Value[2];
                var inAlarm = Get(PropertyIdentifier.EventState) is [BacnetValue.EnumeratedValue { Value: not 0 }];
                return [new BacnetValue.BitStringValue(new BacnetBitString([inAlarm, fault, overridden, OutOfService]))];
            case PropertyIdentifier.PresentValue when PriorityArray is { } pa:
                return [pa.FirstOrDefault(v => v is not null) ?? _values[PropertyIdentifier.RelinquishDefault][0]];
            case PropertyIdentifier.PriorityArray when PriorityArray is { } pa:
                return [.. pa.Select(v => v ?? BacnetValue.Null)];
            case PropertyIdentifier.CurrentCommandPriority when PriorityArray is not null:
                return [ActivePriority is { } prio ? BacnetValue.Unsigned((ulong)prio) : BacnetValue.Null];
        }

        if (_computed.TryGetValue(p, out var compute))
        {
            return compute();
        }

        return _values.GetValueOrDefault(p);
    }

    /// <summary>Present_Value as a number (Real, Enumerated or Unsigned), for COV increments and trend logs.</summary>
    public double? PresentNumber => Get(PropertyIdentifier.PresentValue) switch
    {
        [BacnetValue.RealValue r] => r.Value,
        [BacnetValue.EnumeratedValue e] => e.Value,
        [BacnetValue.UnsignedValue u] => u.Value,
        [BacnetValue.DoubleValue d] => d.Value,
        _ => null,
    };

    public override string ToString() => $"{Id} \"{Name}\"";
}

/// <summary>The buffer of a simulated Trend Log: samples one property of a local object every interval.</summary>
public sealed class SimTrendLog(ObjectIdentifier source, PropertyIdentifier property, int bufferSize, TimeSpan interval)
{
    private readonly List<(uint Sequence, DateTime Time, LogRecord Record)> _records = [];
    private uint _total;

    public ObjectIdentifier Source { get; } = source;

    public PropertyIdentifier Property { get; } = property;

    public int BufferSize { get; } = bufferSize;

    public TimeSpan Interval { get; set; } = interval;

    public bool Enabled { get; set; } = true;

    public DateTime NextSample { get; set; }

    public uint TotalRecordCount => _total;

    public IReadOnlyList<(uint Sequence, DateTime Time, LogRecord Record)> Records => _records;

    public void Add(DateTime time, LogRecord record)
    {
        _total = _total == uint.MaxValue ? 1 : _total + 1;
        _records.Add((_total, time, record));
        if (_records.Count > BufferSize)
        {
            _records.RemoveAt(0);
        }
    }

    public void Clear() => _records.Clear();
}

/// <summary>
/// The contents of a simulated File object [135 §12.13]: octets for stream access, or records for record access.
/// </summary>
public sealed class SimFile
{
    private readonly List<byte[]> _records = [];
    private byte[] _octets = [];

    public SimFile(bool recordAccess, IEnumerable<byte[]>? content = null)
    {
        RecordAccess = recordAccess;
        if (content is not null)
        {
            if (recordAccess)
            {
                _records.AddRange(content);
            }
            else
            {
                _octets = [.. content.SelectMany(c => c)];
            }
        }
    }

    public bool RecordAccess { get; }

    /// <summary>File_Size in octets (records counted by their lengths).</summary>
    public long Size => RecordAccess ? _records.Sum(r => (long)r.Length) : _octets.Length;

    public int RecordCount => _records.Count;

    public byte[] Octets => _octets;

    public IReadOnlyList<byte[]> Records => _records;

    public DateTime Modified { get; set; } = DateTime.Now;

    /// <summary>Read up to <paramref name="count"/> octets (or records) from <paramref name="start"/>; null if start is past the end.</summary>
    public (IReadOnlyList<byte[]> Data, bool EndOfFile)? Read(int start, uint count)
    {
        var length = RecordAccess ? _records.Count : _octets.Length;
        if (start < 0 || start > length)
        {
            return null;
        }

        var n = (int)Math.Min(count, (uint)(length - start));
        return RecordAccess
            ? ([.. _records.Skip(start).Take(n)], start + n >= length)
            : ([_octets.AsSpan(start, n).ToArray()], start + n >= length);
    }

    /// <summary>Write at <paramref name="start"/> (-1 appends); returns the start actually used, or null if start is past the end.</summary>
    public int? Write(int start, IReadOnlyList<byte[]> data)
    {
        var length = RecordAccess ? _records.Count : _octets.Length;
        if (start == -1)
        {
            start = length;
        }

        if (start < 0 || start > length)
        {
            return null;
        }

        if (RecordAccess)
        {
            for (var i = 0; i < data.Count; i++)
            {
                if (start + i < _records.Count)
                {
                    _records[start + i] = data[i];
                }
                else
                {
                    _records.Add(data[i]);
                }
            }
        }
        else
        {
            var block = data.Count > 0 ? data[0] : [];
            var end = start + block.Length;
            if (end > _octets.Length)
            {
                Array.Resize(ref _octets, end);
            }

            block.CopyTo(_octets, start);
        }

        Modified = DateTime.Now;
        return start;
    }

    /// <summary>Set File_Size (stream) or Record_Count (records): truncate, or pad with zeros / empty records.</summary>
    public void Resize(int length)
    {
        if (RecordAccess)
        {
            if (length < _records.Count)
            {
                _records.RemoveRange(length, _records.Count - length);
            }

            while (_records.Count < length)
            {
                _records.Add([]);
            }
        }
        else
        {
            Array.Resize(ref _octets, length);
        }

        Modified = DateTime.Now;
    }

    public SimFile Copy() => new(RecordAccess, RecordAccess ? _records.Select(r => r.ToArray()) : [_octets.ToArray()]) { Modified = Modified };
}
