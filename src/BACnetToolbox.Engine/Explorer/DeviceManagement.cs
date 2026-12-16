using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>An I-Have heard in answer to Who-Has, with where it came from.</summary>
public sealed record ObjectFound(BacnetAddress Address, ObjectIdentifier Device, ObjectIdentifier ObjectId, string Name);

/// <summary>A Who-Am-I heard from a device that has no device instance yet [135-2020 §16.11].</summary>
public sealed record UnconfiguredDevice(BacnetAddress Address, ushort VendorId, string ModelName, string SerialNumber);

/// <summary>
/// Device management from the client side: time synchronization, Who-Has, CreateObject and DeleteObject, text
/// messages, Who-Am-I / You-Are and ReadRange of any list property [135 §15.3, §15.4, §15.8, §16.5–16.12].
/// Callers decide what needs the user's confirmation; nothing here broadcasts unless given a broadcast address.
/// </summary>
public sealed class DeviceManagement(BacnetClient client)
{
    /// <summary>The device instance this tool names as the sender of a text message when none is given (4194303: none).</summary>
    public const uint NoDevice = ObjectIdentifier.MaxInstance;

    /// <summary>TimeSynchronization (local time) or UTCTimeSynchronization to one device or a broadcast address.</summary>
    public async Task SynchronizeTimeAsync(BacnetAddress to, DateTime time, bool utc, CancellationToken cancellationToken = default)
    {
        var t = utc ? time.ToUniversalTime() : time.Kind == DateTimeKind.Utc ? time.ToLocalTime() : time;
        var body = new TimeSynchronization(BacnetDate.FromDate(DateOnly.FromDateTime(t)), new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10)));
        await client.SendUnconfirmedAsync(to, utc ? UnconfirmedService.UtcTimeSynchronization : UnconfirmedService.TimeSynchronization, body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Who-Has by identifier or by name; every I-Have heard within <paramref name="listen"/>.</summary>
    public async Task<IReadOnlyList<ObjectFound>> WhoHasAsync(ObjectIdentifier? objectId, string? objectName, uint? low, uint? high, TimeSpan listen, BacnetAddress? to = null, CancellationToken cancellationToken = default)
    {
        if ((objectId is null) == (objectName is null))
        {
            throw new ArgumentException("Give an object identifier or an object name, not both.");
        }

        if ((low is null) != (high is null) || low > high || high > ObjectIdentifier.MaxInstance)
        {
            throw new ArgumentException("The instance range needs both limits, low ≤ high ≤ 4194303.");
        }

        var found = new List<ObjectFound>();
        void Collect(UnconfirmedReceived u)
        {
            if (u.Decoded is IHave h && (objectId is { } id ? h.ObjectId == id : string.Equals(h.ObjectName.Value, objectName, StringComparison.Ordinal))
                && (low is null || (h.Device.Instance >= low && h.Device.Instance <= high)))
            {
                lock (found)
                {
                    if (!found.Exists(f => f.Device == h.Device && f.ObjectId == h.ObjectId))
                    {
                        found.Add(new ObjectFound(u.Source, h.Device, h.ObjectId, h.ObjectName.Value));
                    }
                }
            }
        }

        client.UnconfirmedRequestReceived += Collect;
        try
        {
            var request = new WhoHas(objectId, objectName is null ? null : BacnetCharacterString.Utf8(objectName), low, high);
            await client.SendUnconfirmedAsync(to ?? BacnetAddress.GlobalBroadcast, UnconfirmedService.WhoHas, request, cancellationToken).ConfigureAwait(false);
            await Task.Delay(listen, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            client.UnconfirmedRequestReceived -= Collect;
        }

        lock (found)
        {
            return [.. found.OrderBy(f => f.Device.Instance).ThenBy(f => f.ObjectId.Type).ThenBy(f => f.ObjectId.Instance)];
        }
    }

    /// <summary>
    /// CreateObject by type (the device picks the instance) or by identifier, with optional initial values. Returns
    /// the identifier of the new object.
    /// </summary>
    public async Task<ObjectIdentifier> CreateObjectAsync(BacnetAddress device, ObjectType type, uint? instance, IReadOnlyList<PropertyValue>? initialValues, CancellationToken cancellationToken = default)
    {
        var request = instance is { } i
            ? new CreateObjectRequest(null, new ObjectIdentifier(type, i), initialValues is { Count: > 0 } ? initialValues : null)
            : new CreateObjectRequest(type, null, initialValues is { Count: > 0 } ? initialValues : null);
        var reply = await client.SendConfirmedAsync(device, ConfirmedService.CreateObject, ServiceCodec.Encode(request), cancellationToken).ConfigureAwait(false);
        return ServiceCodec.Decode<ObjectIdentifierBody>(reply.ServiceData ?? []).Value?.ObjectId
            ?? throw new InvalidDataException("CreateObject-ACK did not carry an object identifier.");
    }

    /// <summary>DeleteObject.</summary>
    public async Task DeleteObjectAsync(BacnetAddress device, ObjectIdentifier objectId, CancellationToken cancellationToken = default) =>
        await client.SendConfirmedAsync(device, ConfirmedService.DeleteObject, ServiceCodec.Encode(new ObjectIdentifierBody(objectId)), cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// ConfirmedTextMessage to one device, or UnconfirmedTextMessage (also to a broadcast address). The class is
    /// a number, text, or none.
    /// </summary>
    public async Task SendTextAsync(BacnetAddress to, string message, bool confirmed, MessagePriority priority = MessagePriority.Normal, uint? numericClass = null, string? textClass = null, uint fromDevice = NoDevice, CancellationToken cancellationToken = default)
    {
        if (numericClass is not null && textClass is not null)
        {
            throw new ArgumentException("A message class is a number or text, not both.");
        }

        var request = new TextMessageRequest(new ObjectIdentifier(ObjectType.Device, fromDevice), numericClass,
            textClass is null ? null : BacnetCharacterString.Utf8(textClass), priority, BacnetCharacterString.Utf8(message));
        if (confirmed)
        {
            await client.SendConfirmedAsync(to, ConfirmedService.ConfirmedTextMessage, ServiceCodec.Encode(request), cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await client.SendUnconfirmedAsync(to, UnconfirmedService.UnconfirmedTextMessage, request, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Listen for Who-Am-I from devices without an instance; one entry per device (address, vendor, model, serial).</summary>
    public async Task<IReadOnlyList<UnconfiguredDevice>> ListenWhoAmIAsync(TimeSpan listen, CancellationToken cancellationToken = default)
    {
        var heard = new List<UnconfiguredDevice>();
        void Collect(UnconfirmedReceived u)
        {
            if (u.Decoded is WhoAmI w)
            {
                var d = new UnconfiguredDevice(u.Source, w.VendorId, w.ModelName.Value, w.SerialNumber.Value);
                lock (heard)
                {
                    if (!heard.Contains(d))
                    {
                        heard.Add(d);
                    }
                }
            }
        }

        client.UnconfirmedRequestReceived += Collect;
        try
        {
            await Task.Delay(listen, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            client.UnconfirmedRequestReceived -= Collect;
        }

        lock (heard)
        {
            return [.. heard];
        }
    }

    /// <summary>
    /// You-Are: give the device that sent Who-Am-I a device instance and/or a MAC address. Sent to its address;
    /// it acts only if vendor, model and serial number match its own.
    /// </summary>
    public async Task YouAreAsync(UnconfiguredDevice device, uint? instance, byte[]? mac, CancellationToken cancellationToken = default)
    {
        if (instance is null && mac is not { Length: > 0 })
        {
            throw new ArgumentException("Give a device instance, a MAC address or both.");
        }

        if (instance > ObjectIdentifier.MaxInstance - 1)
        {
            throw new ArgumentException("A device instance is 0 … 4194302.");
        }

        var body = new YouAre(device.VendorId, BacnetCharacterString.Utf8(device.ModelName), BacnetCharacterString.Utf8(device.SerialNumber),
            instance is { } i ? new ObjectIdentifier(ObjectType.Device, i) : null, mac is { Length: > 0 } ? mac : null);
        await client.SendUnconfirmedAsync(device.Address, UnconfirmedService.YouAre, body, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>One ReadRange of any list property: the whole list, or by position, sequence number or time.</summary>
    public async Task<ReadRangeAck> ReadRangeAsync(BacnetAddress device, ObjectIdentifier objectId, PropertyIdentifier property, uint? arrayIndex, ReadRangeRequest.RangeSpec? range, CancellationToken cancellationToken = default)
    {
        var reply = await client.SendConfirmedAsync(device, ConfirmedService.ReadRange, ServiceCodec.Encode(new ReadRangeRequest(objectId, property, arrayIndex, range)), cancellationToken).ConfigureAwait(false);
        var data = reply.ServiceData ?? throw new InvalidDataException("ReadRange got a SimpleACK where a ComplexACK was expected.");
        var decoded = ServiceCodec.Decode<ReadRangeAck>(data);
        if (decoded.Success)
        {
            return decoded.Value!;
        }

        return LogRecordRepair.RepairReadRangeAck(data) is { } repaired && ServiceCodec.Decode<ReadRangeAck>(repaired) is { Success: true, Value: { } ack }
            ? ack
            : throw new InvalidDataException($"ReadRange-ACK did not decode: {decoded.Error}");
    }
}
