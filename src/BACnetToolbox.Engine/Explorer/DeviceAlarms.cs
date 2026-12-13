using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Engine.Explorer;

/// <summary>
/// A device's alarms and events from the client side [135 §13]: GetEventInformation (all pages), GetAlarmSummary,
/// AcknowledgeAlarm, and adding or removing this tool in a Notification Class's Recipient_List.
/// </summary>
public sealed class DeviceAlarms(BacnetClient client)
{
    /// <summary>Every object with an active or unacknowledged event, through GetEventInformation's pages.</summary>
    public async Task<IReadOnlyList<EventSummary>> EventsAsync(BacnetAddress device, CancellationToken cancellationToken = default)
    {
        var all = new List<EventSummary>();
        ObjectIdentifier? last = null;
        for (var page = 0; page < 1000; page++)
        {
            var reply = await client.SendConfirmedAsync(device, ConfirmedService.GetEventInformation, ServiceCodec.Encode(new GetEventInformationRequest(last)), cancellationToken).ConfigureAwait(false);
            var ack = ServiceCodec.Decode<GetEventInformationAck>(reply.ServiceData ?? []).Value ?? throw new InvalidDataException("GetEventInformation-ACK did not decode.");
            all.AddRange(ack.Summaries);
            if (!ack.MoreEvents || ack.Summaries.Count == 0)
            {
                break;
            }

            last = ack.Summaries[^1].ObjectId;
        }

        return all;
    }

    /// <summary>GetAlarmSummary: objects in an alarm state whose Notify_Type is alarm (an older service; some devices only have this).</summary>
    public async Task<IReadOnlyList<AlarmSummary>> AlarmSummaryAsync(BacnetAddress device, CancellationToken cancellationToken = default)
    {
        var reply = await client.SendConfirmedAsync(device, ConfirmedService.GetAlarmSummary, ServiceCodec.Encode(new EmptyBody()), cancellationToken).ConfigureAwait(false);
        return ServiceCodec.Decode<GetAlarmSummaryAck>(reply.ServiceData ?? []).Value?.Summaries ?? throw new InvalidDataException("GetAlarmSummary-ACK did not decode.");
    }

    /// <summary>
    /// GetEnrollmentSummary [135 §13.11]: every object enrolled for event reporting (in any state, unlike
    /// GetEventInformation), narrowed by the request's filters.
    /// </summary>
    public async Task<IReadOnlyList<EnrollmentSummary>> EnrollmentsAsync(BacnetAddress device, GetEnrollmentSummaryRequest filter, CancellationToken cancellationToken = default)
    {
        var reply = await client.SendConfirmedAsync(device, ConfirmedService.GetEnrollmentSummary, ServiceCodec.Encode(filter), cancellationToken).ConfigureAwait(false);
        return ServiceCodec.Decode<GetEnrollmentSummaryAck>(reply.ServiceData ?? []).Value?.Summaries ?? throw new InvalidDataException("GetEnrollmentSummary-ACK did not decode.");
    }

    /// <summary>An Event Enrollment's algorithm (Event_Parameters) and what it monitors (Object_Property_Reference).</summary>
    public async Task<(EventParameter? Parameter, DeviceObjectPropertyReference? Monitored)> EnrollmentAsync(BacnetAddress device, ObjectIdentifier enrollment, CancellationToken cancellationToken = default)
    {
        var parameters = await client.ReadPropertyAsync(device, enrollment, PropertyIdentifier.EventParameters, cancellationToken: cancellationToken).ConfigureAwait(false);
        var reference = await client.ReadPropertyAsync(device, enrollment, PropertyIdentifier.ObjectPropertyReference, cancellationToken: cancellationToken).ConfigureAwait(false);
        return (PropertyDatatypes.Decode(PropertyIdentifier.EventParameters, null, parameters, ObjectType.EventEnrollment).Value?.Items.OfType<EventParameter>().FirstOrDefault(),
            PropertyDatatypes.Decode(PropertyIdentifier.ObjectPropertyReference, null, reference, ObjectType.EventEnrollment).Value?.Items.OfType<DeviceObjectPropertyReference>().FirstOrDefault());
    }

    /// <summary>
    /// Change an Event Enrollment: what it monitors and/or its algorithm (either may be null to leave it). The reference
    /// is written first. This changes the device.
    /// </summary>
    public async Task ConfigureEnrollmentAsync(BacnetAddress device, ObjectIdentifier enrollment, DeviceObjectPropertyReference? monitored, EventParameter? parameter, CancellationToken cancellationToken = default)
    {
        if (monitored is not null)
        {
            await client.WritePropertyAsync(device, enrollment, PropertyIdentifier.ObjectPropertyReference,
                PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.ObjectPropertyReference, ObjectType.EventEnrollment)!, [monitored])), cancellationToken: cancellationToken).ConfigureAwait(false);
        }

        if (parameter is not null)
        {
            await client.WritePropertyAsync(device, enrollment, PropertyIdentifier.EventParameters,
                PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.EventParameters, ObjectType.EventEnrollment)!, [parameter])), cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Acknowledge one transition. <paramref name="timeStamp"/> must be the transition's own time stamp, as the device
    /// reported it (Event_Time_Stamps, GetEventInformation or the notification); the device refuses any other.
    /// </summary>
    public Task AcknowledgeAsync(BacnetAddress device, ObjectIdentifier obj, EventState state, BacnetTimeStamp timeStamp, string source, uint processId = 0, CancellationToken cancellationToken = default)
    {
        var now = DateTime.Now;
        var ackTime = BacnetTimeStamp.OfDateTime(new BacnetDateTime(BacnetDate.FromDate(DateOnly.FromDateTime(now)), BacnetTime.FromTime(TimeOnly.FromDateTime(now))));
        var req = new AcknowledgeAlarmRequest(processId, obj, state, timeStamp, BacnetCharacterString.Utf8(source), ackTime);
        return client.SendConfirmedAsync(device, ConfirmedService.AcknowledgeAlarm, ServiceCodec.Encode(req), cancellationToken);
    }

    /// <summary>The transition an acknowledgement is for: to-offnormal, to-fault or to-normal, from the event state.</summary>
    public static int TransitionIndex(EventState state) => state switch
    {
        EventState.Normal => 2,
        EventState.Fault => 1,
        _ => 0,
    };

    /// <summary>A Recipient_List entry for this tool: every day, all day, all transitions.</summary>
    public static Destination Everything(BacnetRecipient recipient, uint processId, bool confirmed) =>
        new(new BacnetBitString([true, true, true, true, true, true, true]), new BacnetTime(0, 0, 0, 0), new BacnetTime(23, 59, 59, 99),
            recipient, processId, confirmed, new BacnetBitString([true, true, true]));

    /// <summary>This client as a recipient: its own MAC on the local network.</summary>
    public BacnetRecipient Me => BacnetRecipient.OfAddress(0, client.Network.Port.LocalMac);

    public async Task<IReadOnlyList<Destination>> RecipientsAsync(BacnetAddress device, ObjectIdentifier notificationClass, CancellationToken cancellationToken = default)
    {
        var values = await client.ReadPropertyAsync(device, notificationClass, PropertyIdentifier.RecipientList, cancellationToken: cancellationToken).ConfigureAwait(false);
        var decoded = PropertyDatatypes.Decode(PropertyIdentifier.RecipientList, null, values, ObjectType.NotificationClass);
        return decoded.Value?.Items.OfType<Destination>().ToList() ?? throw new InvalidDataException($"Recipient_List of {notificationClass} did not decode: {decoded.Error}");
    }

    /// <summary>Add <paramref name="entry"/> to the Recipient_List (read, append, write back). This changes the device.</summary>
    public async Task EnrolAsync(BacnetAddress device, ObjectIdentifier notificationClass, Destination entry, CancellationToken cancellationToken = default)
    {
        var list = (await RecipientsAsync(device, notificationClass, cancellationToken).ConfigureAwait(false)).Where(d => !SameRecipient(d, entry)).Append(entry).ToList();
        await WriteAsync(device, notificationClass, list, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Remove the entries for <paramref name="entry"/>'s recipient and process. Returns how many were removed.</summary>
    public async Task<int> UnenrolAsync(BacnetAddress device, ObjectIdentifier notificationClass, Destination entry, CancellationToken cancellationToken = default)
    {
        var current = await RecipientsAsync(device, notificationClass, cancellationToken).ConfigureAwait(false);
        var kept = current.Where(d => !SameRecipient(d, entry)).ToList();
        if (kept.Count != current.Count)
        {
            await WriteAsync(device, notificationClass, kept, cancellationToken).ConfigureAwait(false);
        }

        return current.Count - kept.Count;
    }

    private Task WriteAsync(BacnetAddress device, ObjectIdentifier notificationClass, List<Destination> list, CancellationToken ct) =>
        client.WritePropertyAsync(device, notificationClass, PropertyIdentifier.RecipientList,
            PropertyDatatypes.Encode(new TypedPropertyValue(PropertyDatatypes.Find(PropertyIdentifier.RecipientList, ObjectType.NotificationClass)!, [.. list.Cast<object>()])),
            cancellationToken: ct);

    /// <summary>
    /// Remove every entry addressed to <paramref name="mac"/> on the local network, whatever its process id: what a
    /// listener leaves behind when it is killed before it can unenrol. On B/IP the UDP port is ignored (the 6-octet
    /// MAC is IP then port), since a later run may use another port. Returns the entries removed.
    /// </summary>
    public async Task<IReadOnlyList<Destination>> RemoveAddressedToAsync(BacnetAddress device, ObjectIdentifier notificationClass, byte[] mac, CancellationToken cancellationToken = default)
    {
        var current = await RecipientsAsync(device, notificationClass, cancellationToken).ConfigureAwait(false);
        var gone = current.Where(d => IsAddressedTo(d, mac)).ToList();
        if (gone.Count > 0)
        {
            await WriteAsync(device, notificationClass, [.. current.Where(d => !IsAddressedTo(d, mac))], cancellationToken).ConfigureAwait(false);
        }

        return gone;
    }

    /// <summary>Whether an entry sends to this MAC on the local network (B/IP: the same IP address, any port).</summary>
    public static bool IsAddressedTo(Destination entry, byte[] mac) =>
        entry.Recipient is { Device: null, Mac: { } m } r && (r.Network ?? 0) == 0
        && (m.Length == 6 && mac.Length == 6 ? m.AsSpan(0, 4).SequenceEqual(mac.AsSpan(0, 4)) : m.AsSpan().SequenceEqual(mac));

    private static bool SameRecipient(Destination a, Destination b) =>
        a.ProcessId == b.ProcessId && a.Recipient.Device == b.Recipient.Device && a.Recipient.Network == b.Recipient.Network
        && (a.Recipient.Mac ?? []).AsSpan().SequenceEqual(b.Recipient.Mac ?? []);
}

/// <summary>An event notification as received.</summary>
public sealed record EventReceived(BacnetAddress Source, EventNotification Notification, bool Confirmed, DateTime ReceivedUtc);

/// <summary>
/// Receives (Un)ConfirmedEventNotification [135 §13.8, §13.9] and answers confirmed ones with a SimpleACK.
/// Dispose it to stop.
/// </summary>
public sealed class EventListener : IDisposable
{
    private readonly BacnetClient _client;

    public EventListener(BacnetClient client)
    {
        _client = client;
        _client.UnconfirmedRequestReceived += OnUnconfirmed;
        _client.ConfirmedRequestReceived += OnConfirmed;
    }

    public event Action<EventReceived>? Received;

    private void OnUnconfirmed(UnconfirmedReceived e)
    {
        if (e.Decoded is EventNotification n)
        {
            Received?.Invoke(new EventReceived(e.Source, n, false, DateTime.UtcNow));
        }
    }

    private void OnConfirmed(ApduReceived e)
    {
        if (e.Apdu is not ConfirmedRequestPdu { Service: ConfirmedService.ConfirmedEventNotification, Segmented: false } request)
        {
            return;
        }

        var decoded = ServiceCodec.Decode<EventNotification>(request.ServiceData);
        Apdu reply = decoded.Value is not null
            ? new SimpleAckPdu(request.InvokeId, request.Service)
            : new RejectPdu(request.InvokeId, RejectReason.InvalidTag);
        _ = _client.Network.SendApduAsync(e.Source, reply, false).AsTask();
        if (decoded.Value is { } n)
        {
            Received?.Invoke(new EventReceived(e.Source, n, true, DateTime.UtcNow));
        }
    }

    public void Dispose()
    {
        _client.UnconfirmedRequestReceived -= OnUnconfirmed;
        _client.ConfirmedRequestReceived -= OnConfirmed;
    }
}
