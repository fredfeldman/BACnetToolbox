using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

internal static class ErrorTypeCodec
{
    public static void Write(BacnetWriter w, byte tag, BacnetError e)
    {
        w.WriteOpeningTag(tag);
        e.Encode(w);
        w.WriteClosingTag(tag);
    }

    public static BacnetError Read(BacnetReader r, byte tag)
    {
        r.ReadOpeningTag(tag);
        var e = BacnetError.Decode(r);
        r.ReadClosingTag(tag);
        return e;
    }
}

/// <summary>
/// CreateObject-Error and ChangeList-Error (AddListElement / RemoveListElement) [135 §21]: the error
/// and the 1-based number of the first element that failed (0 = not element-specific).
/// </summary>
public sealed record ElementError(BacnetError Error, uint FirstFailedElement) : IBacnetService<ElementError>
{
    public void Encode(BacnetWriter w)
    {
        ErrorTypeCodec.Write(w, 0, Error);
        w.WriteContextUnsigned(1, FirstFailedElement);
    }

    public static ElementError Decode(BacnetReader r)
    {
        var e = ErrorTypeCodec.Read(r, 0);
        var at = r.AbsolutePosition;
        return new ElementError(e, ServiceCodec.ToUInt32(r.ReadContextUnsigned(1), at, "first failed element number"));
    }

    public override string ToString() => $"{Error} at element {FirstFailedElement}";
}

/// <summary>WritePropertyMultiple-Error [135 §21]: the error and the first write that failed.</summary>
public sealed record WritePropertyMultipleError(BacnetError Error, ObjectPropertyReference FirstFailedWrite) : IBacnetService<WritePropertyMultipleError>
{
    public void Encode(BacnetWriter w)
    {
        ErrorTypeCodec.Write(w, 0, Error);
        w.WriteOpeningTag(1);
        FirstFailedWrite.Encode(w);
        w.WriteClosingTag(1);
    }

    public static WritePropertyMultipleError Decode(BacnetReader r)
    {
        var e = ErrorTypeCodec.Read(r, 0);
        r.ReadOpeningTag(1);
        var reference = ObjectPropertyReference.Decode(r);
        r.ReadClosingTag(1);
        return new WritePropertyMultipleError(e, reference);
    }

    public override string ToString() => $"{Error} at {FirstFailedWrite.ObjectId} {BacnetNames.Of(FirstFailedWrite.Property)}";
}

/// <summary>ConfirmedPrivateTransfer-Error [135 §21].</summary>
public sealed record PrivateTransferError(BacnetError Error, ushort VendorId, uint ServiceNumber, IReadOnlyList<BacnetValue>? ErrorParameters) : IBacnetService<PrivateTransferError>
{
    public void Encode(BacnetWriter w)
    {
        ErrorTypeCodec.Write(w, 0, Error);
        w.WriteContextUnsigned(1, VendorId);
        w.WriteContextUnsigned(2, ServiceNumber);
        if (ErrorParameters is { } p)
        {
            ServiceHelpers.WriteAbstract(w, 3, p);
        }
    }

    public static PrivateTransferError Decode(BacnetReader r)
    {
        var e = ErrorTypeCodec.Read(r, 0);
        var at = r.AbsolutePosition;
        var vendor = ServiceHelpers.ReadUInt16(r.ReadContextUnsigned(1), at, "vendor ID");
        at = r.AbsolutePosition;
        var service = ServiceCodec.ToUInt32(r.ReadContextUnsigned(2), at, "service number");
        return new PrivateTransferError(e, vendor, service, r.NextIsOpening(3) ? ServiceHelpers.ReadAbstract(r, 3) : null);
    }

    public bool Equals(PrivateTransferError? other) =>
        other is not null && Error == other.Error && VendorId == other.VendorId && ServiceNumber == other.ServiceNumber
        && ServiceHelpers.SameValues(ErrorParameters, other.ErrorParameters);

    public override int GetHashCode() => HashCode.Combine(Error, VendorId, ServiceNumber);
}

/// <summary>VT-Close-Error [135 §21]: the error and the sessions that could not be closed.</summary>
public sealed record VtCloseError(BacnetError Error, IReadOnlyList<byte>? SessionIds) : IBacnetService<VtCloseError>
{
    public void Encode(BacnetWriter w)
    {
        ErrorTypeCodec.Write(w, 0, Error);
        if (SessionIds is { } ids)
        {
            w.WriteOpeningTag(1);
            foreach (var id in ids)
            {
                w.WriteUnsigned(id);
            }

            w.WriteClosingTag(1);
        }
    }

    public static VtCloseError Decode(BacnetReader r)
    {
        var e = ErrorTypeCodec.Read(r, 0);
        List<byte>? ids = null;
        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            ids = [];
            while (!r.NextIsClosing(1))
            {
                var at = r.AbsolutePosition;
                ids.Add(ServiceHelpers.ReadByte(r.ReadUnsigned(), at, "session ID"));
            }

            r.ReadClosingTag(1);
        }

        return new VtCloseError(e, ids);
    }

    public bool Equals(VtCloseError? other) => other is not null && Error == other.Error && ServiceHelpers.SameList(SessionIds, other.SessionIds);

    public override int GetHashCode() => Error.GetHashCode();
}

/// <summary>SubscribeCOVPropertyMultiple-Error [135 §21]: the error and the first subscription that failed.</summary>
public sealed record SubscribeCovPropertyMultipleError(BacnetError Error, ObjectIdentifier FailedObject, PropertyReference FailedProperty, BacnetError FailedError) : IBacnetService<SubscribeCovPropertyMultipleError>
{
    public void Encode(BacnetWriter w)
    {
        ErrorTypeCodec.Write(w, 0, Error);
        w.WriteOpeningTag(1);
        w.WriteContextObjectId(0, FailedObject);
        PropertyReferenceCodec.Write(w, 1, FailedProperty);
        ErrorTypeCodec.Write(w, 2, FailedError);
        w.WriteClosingTag(1);
    }

    public static SubscribeCovPropertyMultipleError Decode(BacnetReader r)
    {
        var e = ErrorTypeCodec.Read(r, 0);
        r.ReadOpeningTag(1);
        var obj = r.ReadContextObjectId(0);
        var prop = PropertyReferenceCodec.Read(r, 1);
        var failed = ErrorTypeCodec.Read(r, 2);
        r.ReadClosingTag(1);
        return new SubscribeCovPropertyMultipleError(e, obj, prop, failed);
    }
}
