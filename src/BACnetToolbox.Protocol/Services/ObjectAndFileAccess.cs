using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>
/// AddListElement-Request and RemoveListElement-Request [135 §15.1–15.2]; the two bodies are the same.
/// </summary>
public sealed record ListElementRequest(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex, IReadOnlyList<BacnetValue> Elements) : IBacnetService<ListElementRequest>
{
    public void Encode(BacnetWriter w)
    {
        new ObjectPropertyReference(ObjectId, Property, ArrayIndex).Encode(w);
        ServiceHelpers.WriteAbstract(w, 3, Elements);
    }

    public static ListElementRequest Decode(BacnetReader r)
    {
        var target = ObjectPropertyReference.Decode(r);
        return new ListElementRequest(target.ObjectId, target.Property, target.ArrayIndex, ServiceHelpers.ReadAbstract(r, 3));
    }

    public bool Equals(ListElementRequest? other) =>
        other is not null && ObjectId == other.ObjectId && Property == other.Property && ArrayIndex == other.ArrayIndex && Elements.SequenceEqual(other.Elements);

    public override int GetHashCode() => HashCode.Combine(ObjectId, Property, ArrayIndex);
}

/// <summary>
/// CreateObject-Request [135 §15.3]. Give either <see cref="ObjectType"/> (the device picks the
/// instance) or <see cref="ObjectId"/>.
/// </summary>
public sealed record CreateObjectRequest(ObjectType? ObjectType, ObjectIdentifier? ObjectId, IReadOnlyList<PropertyValue>? InitialValues) : IBacnetService<CreateObjectRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteOpeningTag(0);
        if (ObjectId is { } id)
        {
            w.WriteContextObjectId(1, id);
        }
        else
        {
            w.WriteContextEnumerated(0, (uint)(ObjectType ?? throw new InvalidOperationException("CreateObject needs an object type or identifier.")));
        }

        w.WriteClosingTag(0);
        if (InitialValues is { } values)
        {
            w.WriteOpeningTag(1);
            foreach (var v in values)
            {
                v.Encode(w);
            }

            w.WriteClosingTag(1);
        }
    }

    public static CreateObjectRequest Decode(BacnetReader r)
    {
        r.ReadOpeningTag(0);
        ObjectType? type = null;
        ObjectIdentifier? id = null;
        if (r.NextIsContext(0))
        {
            var at = r.AbsolutePosition;
            var t = r.ReadContextEnumerated(0);
            type = t <= ObjectIdentifier.MaxType ? (ObjectType)t : throw new BacnetDecodeException(at, $"object type {t} exceeds 10 bits");
        }
        else
        {
            id = r.ReadContextObjectId(1);
        }

        r.ReadClosingTag(0);
        List<PropertyValue>? values = null;
        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            values = [];
            while (!r.NextIsClosing(1))
            {
                values.Add(PropertyValue.Decode(r));
            }

            r.ReadClosingTag(1);
        }

        return new CreateObjectRequest(type, id, values);
    }

    public bool Equals(CreateObjectRequest? other) =>
        other is not null && ObjectType == other.ObjectType && ObjectId == other.ObjectId && ServiceHelpers.SameList(InitialValues, other.InitialValues);

    public override int GetHashCode() => HashCode.Combine(ObjectType, ObjectId);
}

/// <summary>
/// A body that is one application-tagged object identifier: CreateObject-ACK and
/// DeleteObject-Request [135 §15.3–15.4].
/// </summary>
public sealed record ObjectIdentifierBody(ObjectIdentifier ObjectId) : IBacnetService<ObjectIdentifierBody>
{
    public void Encode(BacnetWriter w) => w.WriteObjectId(ObjectId);

    public static ObjectIdentifierBody Decode(BacnetReader r) => new(r.ReadObjectId());
}

/// <summary>ReadRange-Request [135 §15.8]. With no range, the whole list is requested.</summary>
public sealed record ReadRangeRequest(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex, ReadRangeRequest.RangeSpec? Range) : IBacnetService<ReadRangeRequest>
{
    public enum RangeKind : byte
    {
        ByPosition = 3,
        BySequenceNumber = 6,
        ByTime = 7,
    }

    /// <summary>
    /// The range: by position or sequence number uses <see cref="Reference"/>; by time uses
    /// <see cref="ReferenceTime"/>. A negative <see cref="Count"/> reads backwards.
    /// </summary>
    public sealed record RangeSpec(RangeKind Kind, uint Reference, BacnetDateTime? ReferenceTime, int Count);

    public void Encode(BacnetWriter w)
    {
        new ObjectPropertyReference(ObjectId, Property, ArrayIndex).Encode(w);
        if (Range is not { } range)
        {
            return;
        }

        w.WriteOpeningTag((byte)range.Kind);
        if (range.Kind == RangeKind.ByTime)
        {
            (range.ReferenceTime ?? throw new InvalidOperationException("ReadRange by time needs a reference time.")).Encode(w);
        }
        else
        {
            w.WriteUnsigned(range.Reference);
        }

        w.WriteSigned(range.Count);
        w.WriteClosingTag((byte)range.Kind);
    }

    public static ReadRangeRequest Decode(BacnetReader r)
    {
        var target = ObjectPropertyReference.Decode(r);
        RangeSpec? range = null;
        if (!r.EndOfData)
        {
            var at = r.AbsolutePosition;
            var kind = r.NextIsOpening(3) ? RangeKind.ByPosition
                : r.NextIsOpening(6) ? RangeKind.BySequenceNumber
                : r.NextIsOpening(7) ? RangeKind.ByTime
                : r.NextIsOpening(4) ? throw new BacnetDecodeException(at, "range [4] (by-time, deprecated) is not supported; use [7]")
                : throw new BacnetDecodeException(at, "expected range choice [3], [6] or [7]");
            r.ReadOpeningTag((byte)kind);
            uint reference = 0;
            BacnetDateTime? time = null;
            if (kind == RangeKind.ByTime)
            {
                time = BacnetDateTime.Decode(r);
            }
            else
            {
                at = r.AbsolutePosition;
                reference = ServiceCodec.ToUInt32(r.ReadUnsigned(), at, "reference");
            }

            at = r.AbsolutePosition;
            var count = r.ReadSigned();
            if (count is < short.MinValue or > short.MaxValue)
            {
                throw new BacnetDecodeException(at, $"count {count} outside INTEGER16");
            }

            r.ReadClosingTag((byte)kind);
            range = new RangeSpec(kind, reference, time, (int)count);
        }

        return new ReadRangeRequest(target.ObjectId, target.Property, target.ArrayIndex, range);
    }
}

/// <summary>ReadRange-ACK [135 §15.8]. Result flags: bit 0 first-item, 1 last-item, 2 more-items.</summary>
public sealed record ReadRangeAck(ObjectIdentifier ObjectId, PropertyIdentifier Property, uint? ArrayIndex, BacnetBitString ResultFlags, uint ItemCount, IReadOnlyList<BacnetValue> ItemData, uint? FirstSequenceNumber) : IBacnetService<ReadRangeAck>
{
    public bool FirstItem => ResultFlags.Count > 0 && ResultFlags[0];

    public bool LastItem => ResultFlags.Count > 1 && ResultFlags[1];

    public bool MoreItems => ResultFlags.Count > 2 && ResultFlags[2];

    public void Encode(BacnetWriter w)
    {
        new ObjectPropertyReference(ObjectId, Property, ArrayIndex).Encode(w);
        w.WriteContextBitString(3, ResultFlags);
        w.WriteContextUnsigned(4, ItemCount);
        ServiceHelpers.WriteAbstract(w, 5, ItemData);
        if (FirstSequenceNumber is { } n)
        {
            w.WriteContextUnsigned(6, n);
        }
    }

    public static ReadRangeAck Decode(BacnetReader r)
    {
        var target = ObjectPropertyReference.Decode(r);
        var flags = r.ReadContextBitString(3);
        var at = r.AbsolutePosition;
        var count = ServiceCodec.ToUInt32(r.ReadContextUnsigned(4), at, "item count");
        var data = ServiceHelpers.ReadAbstract(r, 5);
        at = r.AbsolutePosition;
        var first = r.ReadOptionalContextUnsigned(6);
        return new ReadRangeAck(target.ObjectId, target.Property, target.ArrayIndex, flags, count, data, first is { } f ? ServiceCodec.ToUInt32(f, at, "first sequence number") : null);
    }

    public bool Equals(ReadRangeAck? other) =>
        other is not null && ObjectId == other.ObjectId && Property == other.Property && ArrayIndex == other.ArrayIndex && ResultFlags.Equals(other.ResultFlags)
        && ItemCount == other.ItemCount && FirstSequenceNumber == other.FirstSequenceNumber && ItemData.SequenceEqual(other.ItemData);

    public override int GetHashCode() => HashCode.Combine(ObjectId, Property, ItemCount);
}

/// <summary>AtomicReadFile-Request [135 §14.1]: stream access [0] (octets) or record access [1] (records).</summary>
public sealed record AtomicReadFileRequest(ObjectIdentifier FileId, bool RecordAccess, int Start, uint Count) : IBacnetService<AtomicReadFileRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteObjectId(FileId);
        var tag = (byte)(RecordAccess ? 1 : 0);
        w.WriteOpeningTag(tag);
        w.WriteSigned(Start);
        w.WriteUnsigned(Count);
        w.WriteClosingTag(tag);
    }

    public static AtomicReadFileRequest Decode(BacnetReader r)
    {
        var file = r.ReadObjectId();
        var record = FileAccess.ReadChoice(r);
        var start = FileAccess.ReadStart(r);
        var at = r.AbsolutePosition;
        var count = ServiceCodec.ToUInt32(r.ReadUnsigned(), at, "count");
        r.ReadClosingTag((byte)(record ? 1 : 0));
        return new AtomicReadFileRequest(file, record, start, count);
    }
}

/// <summary>
/// AtomicReadFile-ACK [135 §14.1]. Stream access carries one block in <see cref="Data"/>[0]; record
/// access carries one entry per record.
/// </summary>
public sealed record AtomicReadFileAck(bool EndOfFile, bool RecordAccess, int Start, IReadOnlyList<byte[]> Data) : IBacnetService<AtomicReadFileAck>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteBoolean(EndOfFile);
        FileAccess.Write(w, RecordAccess, Start, Data);
    }

    public static AtomicReadFileAck Decode(BacnetReader r)
    {
        var eof = r.ReadBoolean();
        var (record, start, data) = FileAccess.Read(r);
        return new AtomicReadFileAck(eof, record, start, data);
    }

    public bool Equals(AtomicReadFileAck? other) =>
        other is not null && EndOfFile == other.EndOfFile && RecordAccess == other.RecordAccess && Start == other.Start && FileAccess.SameData(Data, other.Data);

    public override int GetHashCode() => HashCode.Combine(EndOfFile, RecordAccess, Start);
}

/// <summary>AtomicWriteFile-Request [135 §14.2]. Data layout as in <see cref="AtomicReadFileAck"/>.</summary>
public sealed record AtomicWriteFileRequest(ObjectIdentifier FileId, bool RecordAccess, int Start, IReadOnlyList<byte[]> Data) : IBacnetService<AtomicWriteFileRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteObjectId(FileId);
        FileAccess.Write(w, RecordAccess, Start, Data);
    }

    public static AtomicWriteFileRequest Decode(BacnetReader r)
    {
        var file = r.ReadObjectId();
        var (record, start, data) = FileAccess.Read(r);
        return new AtomicWriteFileRequest(file, record, start, data);
    }

    public bool Equals(AtomicWriteFileRequest? other) =>
        other is not null && FileId == other.FileId && RecordAccess == other.RecordAccess && Start == other.Start && FileAccess.SameData(Data, other.Data);

    public override int GetHashCode() => HashCode.Combine(FileId, RecordAccess, Start);
}

/// <summary>AtomicWriteFile-ACK [135 §14.2]: the start position [0] or start record [1] actually written.</summary>
public sealed record AtomicWriteFileAck(bool RecordAccess, int Start) : IBacnetService<AtomicWriteFileAck>
{
    public void Encode(BacnetWriter w) => w.WriteContextSigned((byte)(RecordAccess ? 1 : 0), Start);

    public static AtomicWriteFileAck Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var record = r.NextIsContext(1);
        if (!record && !r.NextIsContext(0))
        {
            throw new BacnetDecodeException(at, "expected file start position [0] or record [1]");
        }

        var start = r.ReadContextSigned((byte)(record ? 1 : 0));
        return new AtomicWriteFileAck(record, start is >= int.MinValue and <= int.MaxValue ? (int)start : throw new BacnetDecodeException(at, $"file start {start} exceeds 32 bits"));
    }
}

internal static class FileAccess
{
    public static bool ReadChoice(BacnetReader r)
    {
        if (r.NextIsOpening(0))
        {
            r.ReadOpeningTag(0);
            return false;
        }

        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            return true;
        }

        throw ServiceHelpers.Expected(r, "stream access [0] or record access [1]");
    }

    public static int ReadStart(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var start = r.ReadSigned();
        return start is >= int.MinValue and <= int.MaxValue ? (int)start : throw new BacnetDecodeException(at, $"file start {start} exceeds 32 bits");
    }

    public static void Write(BacnetWriter w, bool record, int start, IReadOnlyList<byte[]> data)
    {
        var tag = (byte)(record ? 1 : 0);
        w.WriteOpeningTag(tag);
        w.WriteSigned(start);
        if (record)
        {
            w.WriteUnsigned((uint)data.Count);
            foreach (var d in data)
            {
                w.WriteOctetString(d);
            }
        }
        else
        {
            if (data.Count != 1)
            {
                throw new InvalidOperationException("Stream access carries exactly one data block.");
            }

            w.WriteOctetString(data[0]);
        }

        w.WriteClosingTag(tag);
    }

    public static (bool Record, int Start, List<byte[]> Data) Read(BacnetReader r)
    {
        var record = ReadChoice(r);
        var start = ReadStart(r);
        var data = new List<byte[]>();
        if (record)
        {
            var at = r.AbsolutePosition;
            var count = r.ReadUnsigned();
            while (!r.NextIsClosing(1))
            {
                data.Add(r.ReadOctetString());
            }

            if (count != (ulong)data.Count)
            {
                throw new BacnetDecodeException(at, $"record count {count} but {data.Count} records follow");
            }
        }
        else
        {
            data.Add(r.ReadOctetString());
        }

        r.ReadClosingTag((byte)(record ? 1 : 0));
        return (record, start, data);
    }

    public static bool SameData(IReadOnlyList<byte[]> a, IReadOnlyList<byte[]> b) =>
        a.Count == b.Count && a.Zip(b).All(p => p.First.AsSpan().SequenceEqual(p.Second));
}
