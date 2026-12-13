using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>Who-Is-Request [135 §16.10]. Both limits present, or neither (= all devices).</summary>
public sealed record WhoIs(uint? LowLimit = null, uint? HighLimit = null) : IBacnetService<WhoIs>
{
    public void Encode(BacnetWriter w)
    {
        if (LowLimit is null != HighLimit is null)
        {
            throw new InvalidOperationException("Who-Is needs both limits or neither.");
        }

        if (LowLimit is { } low && HighLimit is { } high)
        {
            w.WriteContextUnsigned(0, low);
            w.WriteContextUnsigned(1, high);
        }
    }

    public static WhoIs Decode(BacnetReader r)
    {
        if (r.EndOfData)
        {
            return new WhoIs();
        }

        var at = r.AbsolutePosition;
        var low = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "low limit");
        at = r.AbsolutePosition;
        var high = ServiceCodec.ToUInt32(r.ReadContextUnsigned(1), at, "high limit");
        return new WhoIs(low, high);
    }
}

/// <summary>I-Am-Request [135 §16.10].</summary>
public sealed record IAm(ObjectIdentifier Device, uint MaxApduLengthAccepted, Segmentation Segmentation, ushort VendorId) : IBacnetService<IAm>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteObjectId(Device);
        w.WriteUnsigned(MaxApduLengthAccepted);
        w.WriteEnumerated((uint)Segmentation);
        w.WriteUnsigned(VendorId);
    }

    public static IAm Decode(BacnetReader r)
    {
        var device = r.ReadObjectId();
        var at = r.AbsolutePosition;
        var maxApdu = ServiceCodec.ToUInt32(r.ReadUnsigned(), at, "max APDU");
        var seg = r.ReadEnumerated();
        at = r.AbsolutePosition;
        var vendor = r.ReadUnsigned();
        if (vendor > ushort.MaxValue)
        {
            throw new BacnetDecodeException(at, $"vendor ID {vendor} exceeds 16 bits");
        }

        return new IAm(device, maxApdu, (Segmentation)seg, (ushort)vendor);
    }
}

/// <summary>Who-Has-Request [135 §16.9]. Exactly one of <see cref="ObjectId"/> / <see cref="ObjectName"/>.</summary>
public sealed record WhoHas(ObjectIdentifier? ObjectId, BacnetCharacterString? ObjectName, uint? LowLimit = null, uint? HighLimit = null) : IBacnetService<WhoHas>
{
    public void Encode(BacnetWriter w)
    {
        if (LowLimit is { } low && HighLimit is { } high)
        {
            w.WriteContextUnsigned(0, low);
            w.WriteContextUnsigned(1, high);
        }

        if (ObjectId is { } id)
        {
            w.WriteContextObjectId(2, id);
        }
        else
        {
            w.WriteContextCharacterString(3, ObjectName ?? throw new InvalidOperationException("Who-Has needs an object ID or name."));
        }
    }

    public static WhoHas Decode(BacnetReader r)
    {
        uint? low = null, high = null;
        if (r.NextIsContext(0))
        {
            var at = r.AbsolutePosition;
            low = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "low limit");
            at = r.AbsolutePosition;
            high = ServiceCodec.ToUInt32(r.ReadContextUnsigned(1), at, "high limit");
        }

        if (r.NextIsContext(2))
        {
            return new WhoHas(r.ReadContextObjectId(2), null, low, high);
        }

        return new WhoHas(null, r.ReadContextCharacterString(3), low, high);
    }
}

/// <summary>I-Have-Request [135 §16.9].</summary>
public sealed record IHave(ObjectIdentifier Device, ObjectIdentifier ObjectId, BacnetCharacterString ObjectName) : IBacnetService<IHave>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteObjectId(Device);
        w.WriteObjectId(ObjectId);
        w.WriteCharacterString(ObjectName);
    }

    public static IHave Decode(BacnetReader r) => new(r.ReadObjectId(), r.ReadObjectId(), r.ReadCharacterString());
}
