using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>The basic Error production: error-class, error-code (application-tagged ENUMERATED) [135 §21].</summary>
public sealed record BacnetError(ErrorClass Class, ErrorCode Code) : IBacnetService<BacnetError>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteEnumerated((uint)Class);
        w.WriteEnumerated((uint)Code);
    }

    public static BacnetError Decode(BacnetReader r) => new((ErrorClass)r.ReadEnumerated(), (ErrorCode)r.ReadEnumerated());

    public override string ToString() => $"{BacnetNames.Of(Class)}/{BacnetNames.Of(Code)}";
}

/// <summary>ReadProperty-Request [135 §15.5].</summary>
public sealed record ReadPropertyRequest(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex = null) : IBacnetService<ReadPropertyRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, ObjectId);
        w.WriteContextEnumerated(1, (uint)Property);
        if (ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(2, i);
        }
    }

    public static ReadPropertyRequest Decode(BacnetReader r)
    {
        var id = r.ReadContextObjectId(0);
        var prop = (PropertyIdentifier)r.ReadContextEnumerated(1);
        var at = r.AbsolutePosition;
        var index = r.ReadOptionalContextUnsigned(2);
        return new ReadPropertyRequest(id, prop, index is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null);
    }
}

/// <summary>ReadProperty-ACK [135 §15.5].</summary>
public sealed record ReadPropertyAck(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex, IReadOnlyList<BacnetValue> Value) : IBacnetService<ReadPropertyAck>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, ObjectId);
        w.WriteContextEnumerated(1, (uint)Property);
        if (ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(2, i);
        }

        w.WriteOpeningTag(3);
        foreach (var v in Value)
        {
            w.WriteValue(v);
        }

        w.WriteClosingTag(3);
    }

    public static ReadPropertyAck Decode(BacnetReader r)
    {
        var req = ReadPropertyRequest.Decode(r);
        r.ReadOpeningTag(3);
        return new ReadPropertyAck(req.ObjectId, req.Property, req.ArrayIndex, r.ReadValuesUntilClosing(3));
    }

    public bool Equals(ReadPropertyAck? other) =>
        other is not null && ObjectId == other.ObjectId && Property == other.Property && ArrayIndex == other.ArrayIndex && Value.SequenceEqual(other.Value);

    public override int GetHashCode() => HashCode.Combine(ObjectId, Property, ArrayIndex);
}

/// <summary>BACnetPropertyValue [135 §21]: used by WritePropertyMultiple and COV notifications.</summary>
public sealed record PropertyValue(PropertyIdentifier Property, uint? ArrayIndex, IReadOnlyList<BacnetValue> Value, byte? Priority = null)
{
    internal void Encode(BacnetWriter w)
    {
        w.WriteContextEnumerated(0, (uint)Property);
        if (ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(1, i);
        }

        w.WriteOpeningTag(2);
        foreach (var v in Value)
        {
            w.WriteValue(v);
        }

        w.WriteClosingTag(2);
        if (Priority is { } p)
        {
            w.WriteContextUnsigned(3, p);
        }
    }

    internal static PropertyValue Decode(BacnetReader r)
    {
        var prop = (PropertyIdentifier)r.ReadContextEnumerated(0);
        var at = r.AbsolutePosition;
        var index = r.ReadOptionalContextUnsigned(1);
        r.ReadOpeningTag(2);
        var value = r.ReadValuesUntilClosing(2);
        at = r.AbsolutePosition;
        var priority = r.ReadOptionalContextUnsigned(3);
        if (priority is < 1 or > 16)
        {
            throw new BacnetDecodeException(at, $"priority {priority} outside 1–16");
        }

        return new PropertyValue(prop, index is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null, value, (byte?)priority);
    }

    public bool Equals(PropertyValue? other) =>
        other is not null && Property == other.Property && ArrayIndex == other.ArrayIndex && Priority == other.Priority && Value.SequenceEqual(other.Value);

    public override int GetHashCode() => HashCode.Combine(Property, ArrayIndex, Priority);
}

/// <summary>WriteProperty-Request [135 §15.9]. <see cref="Priority"/> 1–16 for commandable properties.</summary>
public sealed record WritePropertyRequest(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex, IReadOnlyList<BacnetValue> Value, byte? Priority = null) : IBacnetService<WritePropertyRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, ObjectId);
        w.WriteContextEnumerated(1, (uint)Property);
        if (ArrayIndex is { } i)
        {
            w.WriteContextUnsigned(2, i);
        }

        w.WriteOpeningTag(3);
        foreach (var v in Value)
        {
            w.WriteValue(v);
        }

        w.WriteClosingTag(3);
        if (Priority is { } p)
        {
            w.WriteContextUnsigned(4, p);
        }
    }

    public static WritePropertyRequest Decode(BacnetReader r)
    {
        var req = ReadPropertyRequest.Decode(r);
        r.ReadOpeningTag(3);
        var value = r.ReadValuesUntilClosing(3);
        var at = r.AbsolutePosition;
        var priority = r.ReadOptionalContextUnsigned(4);
        if (priority is < 1 or > 16)
        {
            throw new BacnetDecodeException(at, $"priority {priority} outside 1–16");
        }

        return new WritePropertyRequest(req.ObjectId, req.Property, req.ArrayIndex, value, (byte?)priority);
    }

    public bool Equals(WritePropertyRequest? other) =>
        other is not null && ObjectId == other.ObjectId && Property == other.Property && ArrayIndex == other.ArrayIndex
        && Priority == other.Priority && Value.SequenceEqual(other.Value);

    public override int GetHashCode() => HashCode.Combine(ObjectId, Property, ArrayIndex, Priority);
}

/// <summary>BACnetPropertyReference [135 §21].</summary>
public sealed record PropertyReference(PropertyIdentifier Property, uint? ArrayIndex = null);

/// <summary>ReadAccessSpecification [135 §21].</summary>
public sealed record ReadAccessSpecification(ObjectIdentifier ObjectId, IReadOnlyList<PropertyReference> Properties)
{
    public bool Equals(ReadAccessSpecification? other) => other is not null && ObjectId == other.ObjectId && Properties.SequenceEqual(other.Properties);

    public override int GetHashCode() => ObjectId.GetHashCode();
}

/// <summary>ReadPropertyMultiple-Request [135 §15.7].</summary>
public sealed record ReadPropertyMultipleRequest(IReadOnlyList<ReadAccessSpecification> Specifications) : IBacnetService<ReadPropertyMultipleRequest>
{
    public void Encode(BacnetWriter w)
    {
        foreach (var spec in Specifications)
        {
            w.WriteContextObjectId(0, spec.ObjectId);
            w.WriteOpeningTag(1);
            foreach (var p in spec.Properties)
            {
                w.WriteContextEnumerated(0, (uint)p.Property);
                if (p.ArrayIndex is { } i)
                {
                    w.WriteContextUnsigned(1, i);
                }
            }

            w.WriteClosingTag(1);
        }
    }

    public static ReadPropertyMultipleRequest Decode(BacnetReader r)
    {
        var specs = new List<ReadAccessSpecification>();
        do
        {
            var id = r.ReadContextObjectId(0);
            r.ReadOpeningTag(1);
            var props = new List<PropertyReference>();
            while (!r.NextIsClosing(1))
            {
                var prop = (PropertyIdentifier)r.ReadContextEnumerated(0);
                var at = r.AbsolutePosition;
                var index = r.ReadOptionalContextUnsigned(1);
                props.Add(new PropertyReference(prop, index is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : null));
            }

            r.ReadClosingTag(1);
            if (props.Count == 0)
            {
                throw new BacnetDecodeException(r.AbsolutePosition, "ReadAccessSpecification with an empty property list");
            }

            specs.Add(new ReadAccessSpecification(id, props));
        }
        while (!r.EndOfData);

        return new ReadPropertyMultipleRequest(specs);
    }

    public bool Equals(ReadPropertyMultipleRequest? other) => other is not null && Specifications.SequenceEqual(other.Specifications);

    public override int GetHashCode() => Specifications.Count;
}

/// <summary>One property result in a ReadPropertyMultiple-ACK: a value or an access error.</summary>
public sealed record ReadResult(PropertyIdentifier Property, uint? ArrayIndex, IReadOnlyList<BacnetValue>? Value, BacnetError? Error)
{
    public bool Equals(ReadResult? other) =>
        other is not null && Property == other.Property && ArrayIndex == other.ArrayIndex && Error == other.Error
        && (Value is null ? other.Value is null : other.Value is not null && Value.SequenceEqual(other.Value));

    public override int GetHashCode() => HashCode.Combine(Property, ArrayIndex);
}

/// <summary>ReadAccessResult [135 §21].</summary>
public sealed record ReadAccessResult(ObjectIdentifier ObjectId, IReadOnlyList<ReadResult> Results)
{
    public bool Equals(ReadAccessResult? other) => other is not null && ObjectId == other.ObjectId && Results.SequenceEqual(other.Results);

    public override int GetHashCode() => ObjectId.GetHashCode();
}

/// <summary>ReadPropertyMultiple-ACK [135 §15.7].</summary>
public sealed record ReadPropertyMultipleAck(IReadOnlyList<ReadAccessResult> Results) : IBacnetService<ReadPropertyMultipleAck>
{
    public void Encode(BacnetWriter w)
    {
        foreach (var obj in Results)
        {
            w.WriteContextObjectId(0, obj.ObjectId);
            w.WriteOpeningTag(1);
            foreach (var res in obj.Results)
            {
                w.WriteContextEnumerated(2, (uint)res.Property);
                if (res.ArrayIndex is { } i)
                {
                    w.WriteContextUnsigned(3, i);
                }

                if (res.Error is { } err)
                {
                    w.WriteOpeningTag(5);
                    err.Encode(w);
                    w.WriteClosingTag(5);
                }
                else
                {
                    w.WriteOpeningTag(4);
                    foreach (var v in res.Value ?? [])
                    {
                        w.WriteValue(v);
                    }

                    w.WriteClosingTag(4);
                }
            }

            w.WriteClosingTag(1);
        }
    }

    public static ReadPropertyMultipleAck Decode(BacnetReader r)
    {
        var results = new List<ReadAccessResult>();
        do
        {
            var id = r.ReadContextObjectId(0);
            var list = new List<ReadResult>();
            if (r.NextIsOpening(1))
            {
                r.ReadOpeningTag(1);
                while (!r.NextIsClosing(1))
                {
                    var prop = (PropertyIdentifier)r.ReadContextEnumerated(2);
                    var at = r.AbsolutePosition;
                    var idx = r.ReadOptionalContextUnsigned(3);
                    var index = idx is { } v ? ServiceCodec.ToUInt32(v, at, "array index") : (uint?)null;
                    if (r.NextIsOpening(4))
                    {
                        r.ReadOpeningTag(4);
                        list.Add(new ReadResult(prop, index, r.ReadValuesUntilClosing(4), null));
                    }
                    else
                    {
                        r.ReadOpeningTag(5);
                        var err = BacnetError.Decode(r);
                        r.ReadClosingTag(5);
                        list.Add(new ReadResult(prop, index, null, err));
                    }
                }

                r.ReadClosingTag(1);
            }

            results.Add(new ReadAccessResult(id, list));
        }
        while (!r.EndOfData);

        return new ReadPropertyMultipleAck(results);
    }

    public bool Equals(ReadPropertyMultipleAck? other) => other is not null && Results.SequenceEqual(other.Results);

    public override int GetHashCode() => Results.Count;
}

/// <summary>WriteAccessSpecification [135 §21].</summary>
public sealed record WriteAccessSpecification(ObjectIdentifier ObjectId, IReadOnlyList<PropertyValue> Properties)
{
    public bool Equals(WriteAccessSpecification? other) => other is not null && ObjectId == other.ObjectId && Properties.SequenceEqual(other.Properties);

    public override int GetHashCode() => ObjectId.GetHashCode();
}

/// <summary>WritePropertyMultiple-Request [135 §15.10].</summary>
public sealed record WritePropertyMultipleRequest(IReadOnlyList<WriteAccessSpecification> Specifications) : IBacnetService<WritePropertyMultipleRequest>
{
    public void Encode(BacnetWriter w)
    {
        foreach (var spec in Specifications)
        {
            w.WriteContextObjectId(0, spec.ObjectId);
            w.WriteOpeningTag(1);
            foreach (var p in spec.Properties)
            {
                p.Encode(w);
            }

            w.WriteClosingTag(1);
        }
    }

    public static WritePropertyMultipleRequest Decode(BacnetReader r)
    {
        var specs = new List<WriteAccessSpecification>();
        do
        {
            var id = r.ReadContextObjectId(0);
            r.ReadOpeningTag(1);
            var props = new List<PropertyValue>();
            while (!r.NextIsClosing(1))
            {
                props.Add(PropertyValue.Decode(r));
            }

            r.ReadClosingTag(1);
            specs.Add(new WriteAccessSpecification(id, props));
        }
        while (!r.EndOfData);

        return new WritePropertyMultipleRequest(specs);
    }

    public bool Equals(WritePropertyMultipleRequest? other) => other is not null && Specifications.SequenceEqual(other.Specifications);

    public override int GetHashCode() => Specifications.Count;
}
