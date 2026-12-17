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
