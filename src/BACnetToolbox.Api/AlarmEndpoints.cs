using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;

namespace BACnetToolbox.Api;

/// <summary>
/// Alarms and events (M13, PLAN §3.16). Read level: GetEventInformation, GetAlarmSummary, GetEnrollmentSummary and an
/// Event Enrollment's algorithm. Event notifications heard by the session's listener go to the event stream as
/// "event" events (see <see cref="ApiServer"/>).
/// </summary>
internal static class AlarmEndpoints
{
    /// <summary>The transitions, in the order of Acked_Transitions, Event_Time_Stamps and Event_Priorities.</summary>
    internal static readonly string[] Transitions = ["to-offnormal", "to-fault", "to-normal"];

    public static void Map(WebApplication app, ApiServer server)
    {
        var api = app.MapGroup(ApiServer.BasePath);
        var session = server.Session;

        MapChanges(api, server);

        api.MapGet("/devices/{instance}/events", async (uint instance, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var client = session.ConnectedClient;
            var events = await server.Gate.RunAsync(instance, server.SlowLink, () => new DeviceAlarms(client).EventsAsync(device.Address, ctx.RequestAborted), ctx.RequestAborted);
            return events.Select(Event).ToList();
        });

        api.MapGet("/devices/{instance}/alarm-summary", async (uint instance, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var client = session.ConnectedClient;
            var alarms = await server.Gate.RunAsync(instance, server.SlowLink, () => new DeviceAlarms(client).AlarmSummaryAsync(device.Address, ctx.RequestAborted), ctx.RequestAborted);
            return alarms.Select(a => new AlarmSummaryView(a.ObjectId.ToString(), BacnetNames.Of(a.AlarmState), Unacked(a.AcknowledgedTransitions))).ToList();
        });

        api.MapPost("/devices/{instance}/enrollments", async (uint instance, EnrollmentsRequest? body, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var client = session.ConnectedClient;
            var filter = await Filter(session, body ?? new EnrollmentsRequest(), ctx.RequestAborted);
            var list = await server.Gate.RunAsync(instance, server.SlowLink, () => new DeviceAlarms(client).EnrollmentsAsync(device.Address, filter, ctx.RequestAborted), ctx.RequestAborted);
            return list.Select(e => new EnrollmentView(e.ObjectId.ToString(), BacnetNames.Of(e.EventType), BacnetNames.Of(e.EventState), e.Priority, e.NotificationClass)).ToList();
        });

        api.MapGet("/devices/{instance}/enrollments/{obj}", async (uint instance, string obj, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
            if (id.Type != ObjectType.EventEnrollment)
            {
                throw new ArgumentException($"{id} is not an Event Enrollment (e.g. event-enrollment:1 or ee:1).");
            }

            var client = session.ConnectedClient;
            return await server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                var (parameter, monitored) = await new DeviceAlarms(client).EnrollmentAsync(device.Address, id, ctx.RequestAborted);
                var state = await client.ReadPropertyAsync(device.Address, id, PropertyIdentifier.EventState, cancellationToken: ctx.RequestAborted);
                var reliability = await client.ReadPropertyAsync(device.Address, id, PropertyIdentifier.Reliability, cancellationToken: ctx.RequestAborted);
                return new EnrollmentDetailView(id.ToString(), parameter?.ToString(), monitored is { } m ? Monitored(m) : null,
                    state is [BacnetValue.EnumeratedValue es] ? BacnetNames.Of((EventState)es.Value) : BacnetText.FormatValue(id, PropertyIdentifier.EventState, state[0]),
                    reliability is [BacnetValue.EnumeratedValue r] ? BacnetNames.Of((Reliability)r.Value) : BacnetText.FormatValue(id, PropertyIdentifier.Reliability, reliability[0]));
            }, ctx.RequestAborted);
        });
    }

    /// <summary>The process id this API enrols with unless told otherwise (not the app window's own).</summary>
    internal static uint DefaultProcess => (uint)Environment.ProcessId | 0x8000_0000;

    private static void MapChanges(Microsoft.AspNetCore.Routing.RouteGroupBuilder api, ApiServer server)
    {
        var session = server.Session;

        api.MapPost("/devices/{instance}/objects/{obj}/acknowledge", async (uint instance, string obj, AcknowledgeRequest? body, HttpContext ctx) =>
        {
            body ??= new AcknowledgeRequest(null, null);
            var (device, id, wanted, source, client) = server.Prepare(ctx, ApiLevel.Write, $"acknowledge an alarm in device {instance}", () =>
            {
                var id = BacnetParse.ParseObject(Uri.UnescapeDataString(obj));
                int? wanted = string.IsNullOrWhiteSpace(body.Transition) ? null
                    : Array.IndexOf(Transitions, body.Transition.Trim().ToLowerInvariant()) is >= 0 and var i ? i
                    : throw new ArgumentException("transition is to-offnormal, to-fault or to-normal (or leave it out for the first unacknowledged one).");
                var source = string.IsNullOrWhiteSpace(body.Source) ? ApiServer.ClientName(ctx) : body.Source.Trim();
                return (ApiEndpoints.Device(session, instance), id, wanted, source, session.ConnectedClient);
            });
            server.RequireLevel(ctx, ApiLevel.Write, $"acknowledge {id} in device {instance}");

            // The transition's own time stamp, as the device reports it: the device refuses any other.
            var alarms = new DeviceAlarms(client);
            var events = await server.Gate.RunAsync(instance, server.SlowLink, () => alarms.EventsAsync(device.Address, ctx.RequestAborted), ctx.RequestAborted);
            var e = events.FirstOrDefault(x => x.ObjectId == id)
                ?? throw new ApiException(StatusCodes.Status409Conflict, $"{id} has no active or unacknowledged event in device {instance}.");
            bool Acked(int i) => i < e.AcknowledgedTransitions.Count && e.AcknowledgedTransitions[i];
            var index = wanted ?? Enumerable.Range(0, 3).Where(i => !Acked(i)).Select(i => (int?)i).FirstOrDefault()
                ?? throw new ApiException(StatusCodes.Status409Conflict, $"Every transition of {id} is acknowledged already.");
            if (Acked(index) || index >= e.EventTimeStamps.Count)
            {
                throw new ApiException(StatusCodes.Status409Conflict, $"The {Transitions[index]} transition of {id} is acknowledged already.");
            }

            // The state acknowledged: the present one when it belongs to that transition, else the transition's own.
            var state = DeviceAlarms.TransitionIndex(e.EventState) == index ? e.EventState : index switch { 0 => EventState.Offnormal, 1 => EventState.Fault, _ => EventState.Normal };
            var stamp = e.EventTimeStamps[index];
            var action = $"AcknowledgeAlarm {id} {Transitions[index]} ({stamp}) as \"{source}\" in device {instance}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                try
                {
                    await alarms.AcknowledgeAsync(device.Address, id, state, stamp, source, cancellationToken: ctx.RequestAborted);
                }
                catch (BacnetServiceException ex) when (ex.BasicError?.Code == ErrorCode.InvalidTimeStamp)
                {
                    throw new ApiException(StatusCodes.Status409Conflict, $"{id} made a newer {Transitions[index]} transition since its time stamp was read; read the events again and acknowledge that one.");
                }

                return new DoneView(instance, action);
            }, ctx.RequestAborted));
        });

        api.MapGet("/devices/{instance}/notification-classes/{nc}/recipients", async (uint instance, string nc, HttpContext ctx) =>
        {
            var device = ApiEndpoints.Device(session, instance);
            var id = NotificationClass(nc);
            var client = session.ConnectedClient;
            var alarms = new DeviceAlarms(client);
            var list = await server.Gate.RunAsync(instance, server.SlowLink, () => alarms.RecipientsAsync(device.Address, id, ctx.RequestAborted), ctx.RequestAborted);
            return list.Select(d => Recipient(d, client)).ToList();
        });

        api.MapPost("/devices/{instance}/notification-classes/{nc}/recipients", async (uint instance, string nc, EnrolRequest? body, HttpContext ctx) =>
        {
            body ??= new EnrolRequest(null, null);
            var (device, id, client) = server.Prepare(ctx, ApiLevel.Write, $"add this PC to a Recipient_List in device {instance}", () =>
                (ApiEndpoints.Device(session, instance), NotificationClass(nc), session.ConnectedClient));
            var alarms = new DeviceAlarms(client);
            var entry = DeviceAlarms.Everything(alarms.Me, body.Process ?? DefaultProcess, body.Confirmed ?? false);
            var action = $"add this PC ({alarms.Me}, process {entry.ProcessId}, {(entry.IssueConfirmedNotifications ? "confirmed" : "unconfirmed")} notifications) to {id}'s Recipient_List in device {instance}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                await alarms.EnrolAsync(device.Address, id, entry, ctx.RequestAborted);
                session.Remember(new Enrolment(device.Address, instance, id, entry, ApiServer.EnrolmentOwner));
                return Recipient(entry, client);
            }, ctx.RequestAborted));
        });

        api.MapDelete("/devices/{instance}/notification-classes/{nc}/recipients", async (uint instance, string nc, uint? process, HttpContext ctx) =>
        {
            var (device, id, client) = server.Prepare(ctx, ApiLevel.Write, $"remove this PC from a Recipient_List in device {instance}", () =>
                (ApiEndpoints.Device(session, instance), NotificationClass(nc), session.ConnectedClient));
            var alarms = new DeviceAlarms(client);
            var action = process is { } p
                ? $"remove this PC ({alarms.Me}, process {p}) from {id}'s Recipient_List in device {instance}"
                : $"remove every entry for this PC ({alarms.Me}, any process) from {id}'s Recipient_List in device {instance}";
            return await server.ChangeAsync(ctx, ApiLevel.Write, action, false, () => server.Gate.RunAsync(instance, server.SlowLink, async () =>
            {
                int removed;
                if (process is { } p)
                {
                    removed = await alarms.UnenrolAsync(device.Address, id, DeviceAlarms.Everything(alarms.Me, p, false), ctx.RequestAborted);
                    session.Forget(e => e.Device == device.Address && e.NotificationClass == id && e.Entry.ProcessId == p);
                }
                else
                {
                    removed = (await alarms.RemoveAddressedToAsync(device.Address, id, client.Network.Port.LocalMac, ctx.RequestAborted)).Count;
                    session.Forget(e => e.Device == device.Address && e.NotificationClass == id);
                }

                return new RemovedView(instance, id.ToString(), removed);
            }, ctx.RequestAborted));
        });
    }

    /// <summary>A Notification Class: "notification-class:1", "nc:1" or just the instance number.</summary>
    private static ObjectIdentifier NotificationClass(string text)
    {
        var t = Uri.UnescapeDataString(text).Trim();
        var id = uint.TryParse(t, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)
            ? new ObjectIdentifier(ObjectType.NotificationClass, n)
            : BacnetParse.ParseObject(t);
        return id.Type == ObjectType.NotificationClass ? id : throw new ArgumentException($"{id} is not a Notification Class (e.g. nc:1 or 1).");
    }

    private static RecipientView Recipient(Destination d, BacnetClient client)
    {
        string Bits(BacnetBitString b) => string.Concat(Enumerable.Range(0, b.Count).Select(i => b[i] ? '1' : '0'));
        return new RecipientView(d.Recipient.ToString() ?? "", d.Recipient.Device?.Instance, d.ProcessId, d.IssueConfirmedNotifications,
            [.. Enumerable.Range(0, 3).Where(i => i < d.Transitions.Count && d.Transitions[i]).Select(i => Transitions[i])],
            Bits(d.ValidDays), d.FromTime.ToString(), d.ToTime.ToString(), DeviceAlarms.IsAddressedTo(d, client.Network.Port.LocalMac));
    }

    internal static EventView Event(EventSummary e)
    {
        var index = DeviceAlarms.TransitionIndex(e.EventState);
        return new EventView(e.ObjectId.ToString(), BacnetNames.Of(e.EventState), BacnetNames.Of(e.NotifyType),
            index < e.EventTimeStamps.Count ? e.EventTimeStamps[index].ToString() : null,
            index < e.EventPriorities.Count ? e.EventPriorities[index] : null,
            Unacked(e.AcknowledgedTransitions),
            [.. Enumerable.Range(0, 3).Select(i => new TransitionView(Transitions[i],
                i < e.AcknowledgedTransitions.Count && e.AcknowledgedTransitions[i],
                i < e.EventEnable.Count && e.EventEnable[i],
                i < e.EventTimeStamps.Count ? e.EventTimeStamps[i].ToString() : null,
                i < e.EventPriorities.Count ? e.EventPriorities[i] : null))]);
    }

    /// <summary>An event notification heard by the session: the data of an "event" event.</summary>
    internal static EventNotificationView Notification(EventReceived r)
    {
        var n = r.Notification;
        return new EventNotificationView(r.ReceivedUtc, r.Source.ToString(), r.Confirmed, n.InitiatingDevice.Instance, n.EventObject.ToString(),
            BacnetNames.Of(n.EventType), n.FromState is { } from ? BacnetNames.Of(from) : null, BacnetNames.Of(n.ToState), BacnetNames.Of(n.NotifyType),
            n.Priority, n.NotificationClass, n.AckRequired, n.TimeStamp.ToString(), n.MessageText?.Value, n.ProcessId);
    }

    private static List<string> Unacked(BacnetBitString bits) => [.. Enumerable.Range(0, 3).Where(i => i < bits.Count && !bits[i]).Select(i => Transitions[i])];

    private static string Monitored(DeviceObjectPropertyReference w) =>
        $"{w.ObjectId} {BacnetNames.Of(w.Property)}{(w.ArrayIndex is { } i ? $"[{i}]" : "")}{(w.DeviceId is { } d ? $" on {d}" : "")}";

    private static async Task<GetEnrollmentSummaryRequest> Filter(ToolboxSession session, EnrollmentsRequest body, CancellationToken ct)
    {
        var ack = string.IsNullOrWhiteSpace(body.Acknowledgment) ? AcknowledgmentFilter.All : BacnetParse.ParseEnum<AcknowledgmentFilter>(body.Acknowledgment.Trim());
        EventStateFilter? state = string.IsNullOrWhiteSpace(body.State) ? null : BacnetParse.ParseEnum<EventStateFilter>(body.State.Trim());
        EventType? type = string.IsNullOrWhiteSpace(body.EventType) ? null : BacnetParse.ParseEnum<EventType>(body.EventType.Trim());
        if (body.PriorityLow is null != body.PriorityHigh is null || body.PriorityLow > body.PriorityHigh || body.PriorityHigh > 255)
        {
            throw new ArgumentException("Give both priorityLow and priorityHigh (0 … 255, low ≤ high), or neither.");
        }

        (byte, byte)? priority = body.PriorityLow is { } lo ? ((byte)lo, (byte)body.PriorityHigh!.Value) : null;
        RecipientProcess? recipient = null;
        var hasDevice = body.RecipientDevice is not null;
        var hasAddress = !string.IsNullOrWhiteSpace(body.RecipientAddress);
        if (hasDevice || hasAddress || body.Process is not null)
        {
            if (hasDevice == hasAddress || body.Process is not { } pid)
            {
                throw new ArgumentException("A recipient filter is recipientDevice or recipientAddress (one of them) with process.");
            }

            recipient = new RecipientProcess(hasDevice
                ? BacnetRecipient.OfDevice(new ObjectIdentifier(ObjectType.Device, body.RecipientDevice!.Value))
                : BacnetRecipient.OfAddress(0, await LinkAddress.ParseAsync(session.ConnectedClient.Network.Port, body.RecipientAddress!.Trim(), ct)), pid);
        }

        return new GetEnrollmentSummaryRequest(ack, recipient, state, type, priority, body.NotificationClass);
    }
}
