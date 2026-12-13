using BACnetToolbox.Protocol.Encoding;

namespace BACnetToolbox.Protocol.Services;

/// <summary>
/// (Un)ConfirmedPrivateTransfer-Request and ConfirmedPrivateTransfer-ACK [135 §16.2–16.3]; all three
/// share this body. <see cref="Parameters"/> is the service-parameters / result-block [2].
/// </summary>
public sealed record PrivateTransfer(ushort VendorId, uint ServiceNumber, IReadOnlyList<BacnetValue>? Parameters) : IBacnetService<PrivateTransfer>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, VendorId);
        w.WriteContextUnsigned(1, ServiceNumber);
        if (Parameters is { } p)
        {
            ServiceHelpers.WriteAbstract(w, 2, p);
        }
    }

    public static PrivateTransfer Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var vendor = ServiceHelpers.ReadUInt16(r.ReadContextUnsigned(0), at, "vendor ID");
        at = r.AbsolutePosition;
        var service = ServiceCodec.ToUInt32(r.ReadContextUnsigned(1), at, "service number");
        return new PrivateTransfer(vendor, service, r.NextIsOpening(2) ? ServiceHelpers.ReadAbstract(r, 2) : null);
    }

    public bool Equals(PrivateTransfer? other) =>
        other is not null && VendorId == other.VendorId && ServiceNumber == other.ServiceNumber && ServiceHelpers.SameValues(Parameters, other.Parameters);

    public override int GetHashCode() => HashCode.Combine(VendorId, ServiceNumber);
}

public enum MessagePriority : byte
{
    Normal = 0,
    Urgent = 1,
}

/// <summary>
/// (Un)ConfirmedTextMessage-Request [135 §16.5–16.6]. The optional message class is numeric or a
/// string; set at most one.
/// </summary>
public sealed record TextMessageRequest(ObjectIdentifier SourceDevice, uint? NumericClass, BacnetCharacterString? CharacterClass, MessagePriority Priority, BacnetCharacterString Message) : IBacnetService<TextMessageRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextObjectId(0, SourceDevice);
        if (NumericClass is { } n)
        {
            w.WriteOpeningTag(1);
            w.WriteContextUnsigned(0, n);
            w.WriteClosingTag(1);
        }
        else if (CharacterClass is { } c)
        {
            w.WriteOpeningTag(1);
            w.WriteContextCharacterString(1, c);
            w.WriteClosingTag(1);
        }

        w.WriteContextEnumerated(2, (uint)Priority);
        w.WriteContextCharacterString(3, Message);
    }

    public static TextMessageRequest Decode(BacnetReader r)
    {
        var source = r.ReadContextObjectId(0);
        uint? numeric = null;
        BacnetCharacterString? text = null;
        if (r.NextIsOpening(1))
        {
            r.ReadOpeningTag(1);
            var at = r.AbsolutePosition;
            if (r.NextIsContext(0))
            {
                numeric = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "message class");
            }
            else
            {
                text = r.ReadContextCharacterString(1);
            }

            r.ReadClosingTag(1);
        }

        var priority = (MessagePriority)r.ReadContextEnumerated(2);
        return new TextMessageRequest(source, numeric, text, priority, r.ReadContextCharacterString(3));
    }
}

/// <summary>
/// BACnetGroupChannelValue [135 §21]. <see cref="Value"/> is the BACnetChannelValue: an application
/// primitive, or a constructed lighting [0] / color [1] / xy-color [2] command.
/// </summary>
public sealed record GroupChannelValue(ushort Channel, byte? OverridingPriority, BacnetValue Value);

/// <summary>WriteGroup-Request [135 §15.11].</summary>
public sealed record WriteGroupRequest(uint GroupNumber, byte WritePriority, IReadOnlyList<GroupChannelValue> ChangeList, bool? InhibitDelay) : IBacnetService<WriteGroupRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextUnsigned(0, GroupNumber);
        w.WriteContextUnsigned(1, WritePriority);
        w.WriteOpeningTag(2);
        foreach (var c in ChangeList)
        {
            w.WriteContextUnsigned(0, c.Channel);
            if (c.OverridingPriority is { } p)
            {
                w.WriteContextUnsigned(1, p);
            }

            w.WriteValue(c.Value);
        }

        w.WriteClosingTag(2);
        if (InhibitDelay is { } d)
        {
            w.WriteContextBoolean(3, d);
        }
    }

    public static WriteGroupRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var group = ServiceCodec.ToUInt32(r.ReadContextUnsigned(0), at, "group number");
        at = r.AbsolutePosition;
        var priority = ServiceHelpers.Priority(r.ReadContextUnsigned(1), at);
        r.ReadOpeningTag(2);
        var list = new List<GroupChannelValue>();
        while (!r.NextIsClosing(2))
        {
            at = r.AbsolutePosition;
            var channel = ServiceHelpers.ReadUInt16(r.ReadContextUnsigned(0), at, "channel");
            byte? overriding = null;
            if (r.NextIsContext(1))
            {
                at = r.AbsolutePosition;
                overriding = ServiceHelpers.Priority(r.ReadContextUnsigned(1), at);
            }

            at = r.AbsolutePosition;
            var value = r.ReadAnyValue();
            if (value is BacnetValue.ContextValue)
            {
                throw new BacnetDecodeException(at, "channel value must be an application primitive or a constructed command");
            }

            list.Add(new GroupChannelValue(channel, overriding, value));
        }

        r.ReadClosingTag(2);
        bool? inhibit = r.NextIsContext(3) ? r.ReadContextBoolean(3) : null;
        return new WriteGroupRequest(group, priority, list, inhibit);
    }

    public bool Equals(WriteGroupRequest? other) =>
        other is not null && GroupNumber == other.GroupNumber && WritePriority == other.WritePriority && InhibitDelay == other.InhibitDelay
        && ChangeList.SequenceEqual(other.ChangeList);

    public override int GetHashCode() => HashCode.Combine(GroupNumber, WritePriority);
}

/// <summary>Who-Am-I-Request [135 §16]: a device without an identity asks to be assigned one.</summary>
public sealed record WhoAmI(ushort VendorId, BacnetCharacterString ModelName, BacnetCharacterString SerialNumber) : IBacnetService<WhoAmI>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteUnsigned(VendorId);
        w.WriteCharacterString(ModelName);
        w.WriteCharacterString(SerialNumber);
    }

    public static WhoAmI Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        return new WhoAmI(ServiceHelpers.ReadUInt16(r.ReadUnsigned(), at, "vendor ID"), r.ReadCharacterString(), r.ReadCharacterString());
    }
}

/// <summary>
/// You-Are-Request [135 §16]: assigns a device identifier and/or MAC address to the device that
/// matches vendor, model and serial number. Check the field order against the purchased standard.
/// </summary>
public sealed record YouAre(ushort VendorId, BacnetCharacterString ModelName, BacnetCharacterString SerialNumber, ObjectIdentifier? DeviceId, byte[]? MacAddress) : IBacnetService<YouAre>
{
    public void Encode(BacnetWriter w)
    {
        new WhoAmI(VendorId, ModelName, SerialNumber).Encode(w);
        if (DeviceId is { } id)
        {
            w.WriteObjectId(id);
        }

        if (MacAddress is { } mac)
        {
            w.WriteOctetString(mac);
        }
    }

    public static YouAre Decode(BacnetReader r)
    {
        var who = WhoAmI.Decode(r);
        ObjectIdentifier? id = r.NextIsApplication(ApplicationTag.ObjectIdentifier) ? r.ReadObjectId() : null;
        var mac = r.NextIsApplication(ApplicationTag.OctetString) ? r.ReadOctetString() : null;
        return new YouAre(who.VendorId, who.ModelName, who.SerialNumber, id, mac);
    }

    public bool Equals(YouAre? other) =>
        other is not null && VendorId == other.VendorId && ModelName == other.ModelName && SerialNumber == other.SerialNumber && DeviceId == other.DeviceId
        && (MacAddress is null ? other.MacAddress is null : other.MacAddress is not null && MacAddress.AsSpan().SequenceEqual(other.MacAddress));

    public override int GetHashCode() => HashCode.Combine(VendorId, DeviceId);
}

/// <summary>VT-Open-Request [135 §17.1].</summary>
public sealed record VtOpenRequest(VtClass VtClass, byte LocalSessionId) : IBacnetService<VtOpenRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteEnumerated((uint)VtClass);
        w.WriteUnsigned(LocalSessionId);
    }

    public static VtOpenRequest Decode(BacnetReader r)
    {
        var cls = (VtClass)r.ReadEnumerated();
        var at = r.AbsolutePosition;
        return new VtOpenRequest(cls, ServiceHelpers.ReadByte(r.ReadUnsigned(), at, "session ID"));
    }
}

/// <summary>
/// A body that is a list of application Unsigned8 VT session IDs: VT-Open-ACK (one entry) and
/// VT-Close-Request [135 §17.1–17.2].
/// </summary>
public sealed record VtSessionIds(IReadOnlyList<byte> SessionIds) : IBacnetService<VtSessionIds>
{
    public void Encode(BacnetWriter w)
    {
        foreach (var id in SessionIds)
        {
            w.WriteUnsigned(id);
        }
    }

    public static VtSessionIds Decode(BacnetReader r)
    {
        var list = new List<byte>();
        do
        {
            var at = r.AbsolutePosition;
            list.Add(ServiceHelpers.ReadByte(r.ReadUnsigned(), at, "session ID"));
        }
        while (!r.EndOfData);

        return new VtSessionIds(list);
    }

    public bool Equals(VtSessionIds? other) => other is not null && SessionIds.SequenceEqual(other.SessionIds);

    public override int GetHashCode() => SessionIds.Count;
}

/// <summary>VT-Data-Request [135 §17.3].</summary>
public sealed record VtDataRequest(byte SessionId, byte[] Data, bool DataFlag) : IBacnetService<VtDataRequest>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteUnsigned(SessionId);
        w.WriteOctetString(Data);
        w.WriteUnsigned(DataFlag ? 1u : 0u);
    }

    public static VtDataRequest Decode(BacnetReader r)
    {
        var at = r.AbsolutePosition;
        var id = ServiceHelpers.ReadByte(r.ReadUnsigned(), at, "session ID");
        var data = r.ReadOctetString();
        at = r.AbsolutePosition;
        var flag = r.ReadUnsigned();
        return flag <= 1 ? new VtDataRequest(id, data, flag == 1) : throw new BacnetDecodeException(at, $"VT data flag {flag} is not 0 or 1");
    }

    public bool Equals(VtDataRequest? other) => other is not null && SessionId == other.SessionId && DataFlag == other.DataFlag && Data.AsSpan().SequenceEqual(other.Data);

    public override int GetHashCode() => HashCode.Combine(SessionId, Data.Length);
}

/// <summary>VT-Data-ACK [135 §17.3]. The accepted count is present only when not all data was accepted.</summary>
public sealed record VtDataAck(bool AllNewDataAccepted, uint? AcceptedOctetCount) : IBacnetService<VtDataAck>
{
    public void Encode(BacnetWriter w)
    {
        w.WriteContextBoolean(0, AllNewDataAccepted);
        if (AcceptedOctetCount is { } n)
        {
            w.WriteContextUnsigned(1, n);
        }
    }

    public static VtDataAck Decode(BacnetReader r)
    {
        var all = r.ReadContextBoolean(0);
        var at = r.AbsolutePosition;
        var n = r.ReadOptionalContextUnsigned(1);
        return new VtDataAck(all, n is { } v ? ServiceCodec.ToUInt32(v, at, "accepted octet count") : null);
    }
}
