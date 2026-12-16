using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Simulator;

/// <summary>A text message the simulated device received [135 §16.5–16.6].</summary>
public sealed record SimTextMessage(DateTime TimeUtc, BacnetAddress From, uint SourceDevice, bool Confirmed, MessagePriority Priority, string? MessageClass, string Message);

/// <summary>
/// Device management on the simulator: CreateObject and DeleteObject [135 §15.3–15.4], text messages
/// [135 §16.5–16.6], and the unconfigured state with Who-Am-I / You-Are [135-2020 §16.11–16.12].
/// </summary>
public sealed partial class SimulatedDevice
{
    /// <summary>Object types CreateObject makes; the other supported types need set-up a request cannot give (file data, references).</summary>
    public static readonly ObjectType[] Creatable =
    [
        ObjectType.AnalogInput, ObjectType.AnalogOutput, ObjectType.AnalogValue,
        ObjectType.BinaryInput, ObjectType.BinaryOutput, ObjectType.BinaryValue,
        ObjectType.MultiStateInput, ObjectType.MultiStateOutput, ObjectType.MultiStateValue,
        ObjectType.Calendar, ObjectType.NotificationClass,
    ];

    private const int TextMessagesKept = 50;

    private readonly HashSet<ObjectIdentifier> _created = [];
    private readonly Queue<SimTextMessage> _texts = new();
    private Task? _whoAmI;

    /// <summary>A text message arrived (raised outside the device lock).</summary>
    public event Action<SimTextMessage>? TextMessageReceived;

    /// <summary>The device was given its instance by You-Are.</summary>
    public event Action<ObjectIdentifier>? Configured;

    /// <summary>The last 50 text messages, oldest first.</summary>
    public IReadOnlyList<SimTextMessage> TextMessages
    {
        get
        {
            lock (_gate)
            {
                return [.. _texts];
            }
        }
    }

    /// <summary>No device instance yet: waiting for You-Are.</summary>
    public bool IsUnconfigured => Id.Instance == ObjectIdentifier.MaxInstance;

    private async Task WhoAmILoopAsync(CancellationToken ct)
    {
        var whoAmI = new WhoAmI(Options.VendorId, BacnetCharacterString.Utf8(Options.ModelName), BacnetCharacterString.Utf8(Options.SerialNumber));
        try
        {
            while (IsUnconfigured && !ct.IsCancellationRequested)
            {
                if (!IsOffline)
                {
                    await SendUnconfirmedAsync(BacnetAddress.GlobalBroadcast, UnconfirmedService.WhoAmI, ServiceCodec.Encode(whoAmI), ct).ConfigureAwait(false);
                }

                await Task.Delay(Options.WhoAmIInterval, ct).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private void HeardYouAre(BacnetAddress from, YouAre youAre)
    {
        if (youAre.VendorId != Options.VendorId || youAre.ModelName.Value != Options.ModelName || youAre.SerialNumber.Value != Options.SerialNumber)
        {
            return;
        }

        if (youAre.MacAddress is { Length: > 0 })
        {
            Log?.Invoke($"You-Are from {from} gave a MAC address; ignored, as this datalink's address is fixed");
        }

        if (youAre.DeviceId is not { } id)
        {
            return;
        }

        if (!IsUnconfigured)
        {
            Log?.Invoke($"You-Are from {from} for {id} ignored: already device {Id.Instance}");
            return;
        }

        if (id.Type != ObjectType.Device || id.Instance >= ObjectIdentifier.MaxInstance)
        {
            Log?.Invoke($"You-Are from {from} ignored: {id} is not a device instance this device can take");
            return;
        }

        lock (_gate)
        {
            var at = _objects.IndexOf(Device);
            _objects.RemoveAt(at);
            _byId.Remove(Device.Id);
            Device = BuildDevice(id.Instance);
            _objects.Insert(at, Device);
            _byId[Device.Id] = Device;
            _databaseRevision++;
        }

        Log?.Invoke($"Configured as device {id.Instance} by You-Are from {from}");
        Configured?.Invoke(Device.Id);
        _ = SendIAmAsync(CancellationToken.None, Options.IAmToAsker ? from : null);
    }

    private ServerReply.Simple ReceivedText(BacnetAddress from, TextMessageRequest request, bool confirmed)
    {
        var message = new SimTextMessage(DateTime.UtcNow, from, request.SourceDevice.Instance, confirmed, request.Priority,
            request.NumericClass?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? request.CharacterClass?.Value, request.Message.Value);
        lock (_gate)
        {
            _texts.Enqueue(message);
            while (_texts.Count > TextMessagesKept)
            {
                _texts.Dequeue();
            }
        }

        var sender = request.SourceDevice.Instance == ObjectIdentifier.MaxInstance ? $"{from}" : $"device {request.SourceDevice.Instance} at {from}";
        Log?.Invoke($"Text message ({(request.Priority == MessagePriority.Urgent ? "urgent" : "normal")}{(message.MessageClass is { } c ? $", class {c}" : "")}) from {sender}: {message.Message}");
        TextMessageReceived?.Invoke(message);
        return new ServerReply.Simple();
    }

    // Called under the device lock (Execute).
    private ServerReply CreateObject(CreateObjectRequest request)
    {
        var type = request.ObjectId?.Type ?? request.ObjectType ?? ObjectType.Device;
        if (Array.IndexOf(Creatable, type) < 0)
        {
            var code = type == ObjectType.Device || Array.IndexOf(SimObjectFactory.Supported, type) >= 0 ? ErrorCode.DynamicCreationNotSupported : ErrorCode.UnsupportedObjectType;
            return ElementFailure(new BacnetError(ErrorClass.Object, code), 0);
        }

        uint instance;
        if (request.ObjectId is { } wanted)
        {
            if (wanted.Instance >= ObjectIdentifier.MaxInstance)
            {
                return ElementFailure(new BacnetError(ErrorClass.Object, ErrorCode.ValueOutOfRange), 0);
            }

            if (_byId.ContainsKey(wanted))
            {
                return ElementFailure(new BacnetError(ErrorClass.Object, ErrorCode.ObjectIdentifierAlreadyExists), 0);
            }

            instance = wanted.Instance;
        }
        else
        {
            instance = _objects.Where(o => o.Type == type).Select(o => o.Id.Instance + 1).DefaultIfEmpty(1u).Max();
            while (_byId.ContainsKey(new ObjectIdentifier(type, instance)))
            {
                instance++;
            }

            if (instance >= ObjectIdentifier.MaxInstance)
            {
                return ElementFailure(new BacnetError(ErrorClass.Resources, ErrorCode.NoSpaceForObject), 0);
            }
        }

        var created = SimObjectFactory.Create(type, instance);
        var name = created.Name;
        var values = request.InitialValues ?? [];
        for (var i = 0; i < values.Count; i++)
        {
            if (values[i] is { Property: PropertyIdentifier.ObjectName, Value: [BacnetValue.CharacterStringValue s] })
            {
                name = s.Value.Value;
            }
        }

        if (name.Length == 0 || _objects.Exists(o => o.Name == name))
        {
            var at = values.ToList().FindIndex(v => v.Property == PropertyIdentifier.ObjectName);
            return ElementFailure(new BacnetError(ErrorClass.Property, name.Length == 0 ? ErrorCode.ValueOutOfRange : ErrorCode.DuplicateName), (uint)(at + 1));
        }

        Add(created);
        for (var i = 0; i < values.Count; i++)
        {
            var v = values[i];
            BacnetError? error = null;
            if (v.Property is PropertyIdentifier.ObjectIdentifier or PropertyIdentifier.ObjectType)
            {
                error = v.Value is [BacnetValue.ObjectIdValue { Value: var oid }] && oid == created.Id
                    || v.Value is [BacnetValue.EnumeratedValue { Value: var t }] && t == (uint)type
                    ? null
                    : new BacnetError(ErrorClass.Property, ErrorCode.WriteAccessDenied);
            }
            else if (v.Property == PropertyIdentifier.ObjectName)
            {
                error = v.Value is [BacnetValue.CharacterStringValue] ? null : new BacnetError(ErrorClass.Property, ErrorCode.InvalidDataType);
                if (error is null)
                {
                    created.Set(PropertyIdentifier.ObjectName, v.Value);
                }
            }
            else if (!created.IsWritable(v.Property) && created.Has(v.Property) && v.ArrayIndex is null && v.Priority is null)
            {
                // Settable once, at creation (Units, State_Text …): same datatype as the default.
                error = created.Get(v.Property) is [var current, ..] && v.Value is [var given, ..] && current.GetType() != given.GetType()
                    ? new BacnetError(ErrorClass.Property, ErrorCode.InvalidDataType)
                    : null;
                if (error is null)
                {
                    created.Set(v.Property, v.Value);
                }
            }
            else
            {
                error = Write(created.Id, v.Property, v.ArrayIndex, v.Value, v.Priority);
            }

            if (error is not null)
            {
                Remove(created.Id);
                return ElementFailure(error, (uint)(i + 1));
            }
        }

        _created.Add(created.Id);
        Log?.Invoke($"Created {created.Id} \"{created.Name}\" by CreateObject");
        return new ServerReply.Complex(ServiceCodec.Encode(new ObjectIdentifierBody(created.Id)));
    }

    // Called under the device lock (Execute).
    private ServerReply DeleteObject(ObjectIdentifierBody request)
    {
        var id = request.ObjectId;
        if (id.Type == ObjectType.Device)
        {
            return Error(ErrorClass.Object, ErrorCode.ObjectDeletionNotPermitted);
        }

        if (!_byId.ContainsKey(id))
        {
            return Error(Behaviour.UnknownObject.Class, Behaviour.UnknownObject.Code);
        }

        if (!_created.Contains(id) && !Options.AllowDeleteAll)
        {
            return Error(ErrorClass.Object, ErrorCode.ObjectDeletionNotPermitted);
        }

        Remove(id);
        Log?.Invoke($"Deleted {id} by DeleteObject");
        return new ServerReply.Simple();
    }

    /// <summary>Take an object out of the device with its COV subscriptions (not the Device object).</summary>
    public bool Remove(ObjectIdentifier id)
    {
        lock (_gate)
        {
            if (id.Type == ObjectType.Device || !_byId.Remove(id, out var o))
            {
                return false;
            }

            _objects.Remove(o);
            _created.Remove(id);
            foreach (var key in _cov.Keys.Where(k => k.Item3 == id).ToList())
            {
                _cov.Remove(key);
            }

            _databaseRevision++;
            return true;
        }
    }

    private static ServerReply.ErrorReply ElementFailure(BacnetError error, uint element) =>
        new(ServiceCodec.Encode(new ElementError(error, element)));
}
