using System.CommandLine;
using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Constructed;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Cli;

/// <summary>Alarms and events [135 §13]: list a device's active and unacknowledged events, acknowledge one, receive notifications.</summary>
internal static class AlarmCommands
{
    private static readonly string[] Transitions = ["to-offnormal", "to-fault", "to-normal"];

    public static Command Build()
    {
        var alarms = new Command("alarms", "A device's alarms and events: list (GetEventInformation), acknowledge (AcknowledgeAlarm), listen for event notifications.");
        alarms.Add(List());
        alarms.Add(Enrollments());
        alarms.Add(Enrollment());
        alarms.Add(Unenrol());
        alarms.Add(Ack());
        alarms.Add(Listen());
        return alarms;
    }

    private static void AddConnection(Command cmd)
    {
        foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
        {
            cmd.Add(o);
        }
    }

    private static string Acked(BacnetBitString bits) =>
        string.Join(", ", Enumerable.Range(0, 3).Where(i => i < bits.Count && !bits[i]).Select(i => Transitions[i])) is { Length: > 0 } open ? $"unacknowledged: {open}" : "acknowledged";

    private static Command List()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var summary = new Option<bool>("--summary") { Description = "Use GetAlarmSummary (older devices) instead of GetEventInformation." };
        var cmd = new Command("list", "List objects with an active or unacknowledged event. Reads only.") { device, summary };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            var alarms = new DeviceAlarms(client);
            if (p.GetValue(summary))
            {
                var list = await alarms.AlarmSummaryAsync(address, ct);
                foreach (var a in list)
                {
                    Console.WriteLine($"{a.ObjectId,-22} {BacnetNames.Of(a.AlarmState),-11} {Acked(a.AcknowledgedTransitions)}");
                }

                Console.WriteLine($"{list.Count} object(s) in alarm.");
                return Commands.Ok;
            }

            var events = await alarms.EventsAsync(address, ct);
            foreach (var e in events)
            {
                var index = DeviceAlarms.TransitionIndex(e.EventState);
                Console.WriteLine($"{e.ObjectId,-22} {BacnetNames.Of(e.EventState),-11} {BacnetNames.Of(e.NotifyType),-6} since {e.EventTimeStamps[index]}  priority {e.EventPriorities[index]}  {Acked(e.AcknowledgedTransitions)}");
            }

            Console.WriteLine($"{events.Count} object(s) with an active or unacknowledged event.");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Enrollments()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var ack = new Option<string>("--ack") { Description = "all, acked or not-acked.", DefaultValueFactory = _ => "all" };
        var state = new Option<string?>("--state") { Description = "offnormal, fault, normal, active (not normal) or all." };
        var type = new Option<string?>("--type") { Description = "Event type, e.g. out-of-range or change-of-state." };
        var priority = new Option<string?>("--priority") { Description = "Priority range MIN-MAX, e.g. 0-100." };
        var nclass = new Option<uint?>("--class") { Description = "Notification class number." };
        var recipientDevice = new Option<uint?>("--recipient-device") { Description = "Only objects whose Notification Class sends to this device instance (with --process)." };
        var recipientIp = new Option<string?>("--recipient-ip") { Description = "Only objects whose Notification Class sends to this B/IP address, e.g. 192.168.1.20:47808 (with --process)." };
        var process = new Option<uint?>("--process") { Description = "The recipient's process ID for --recipient-device or --recipient-ip." };
        var cmd = new Command("enrollments", "List every object enrolled for event reporting, in any state (GetEnrollmentSummary), with optional filters. Reads only.")
        {
            device, ack, state, type, priority, nclass, recipientDevice, recipientIp, process,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            RecipientProcess? recipient = null;
            if (p.GetValue(recipientDevice) is not null || p.GetValue(recipientIp) is not null)
            {
                if (p.GetValue(process) is not { } pid || (p.GetValue(recipientDevice) is not null && p.GetValue(recipientIp) is not null))
                {
                    Console.Error.WriteLine("Give one of --recipient-device or --recipient-ip, with --process.");
                    return Commands.UsageError;
                }

                recipient = new RecipientProcess(p.GetValue(recipientDevice) is { } rd ? BacnetRecipient.OfDevice(new ObjectIdentifier(ObjectType.Device, rd)) : BacnetRecipient.OfAddress(0, IpMac(p.GetValue(recipientIp)!)), pid);
            }

            (byte, byte)? range = null;
            if (p.GetValue(priority) is { } pr)
            {
                var parts = pr.Split('-');
                range = parts.Length == 2 && byte.TryParse(parts[0], CultureInfo.InvariantCulture, out var lo) && byte.TryParse(parts[1], CultureInfo.InvariantCulture, out var hi) && lo <= hi
                    ? (lo, hi)
                    : throw new FormatException($"'{pr}' is not a priority range like 0-100.");
            }

            var filter = new GetEnrollmentSummaryRequest(BacnetParse.ParseEnum<AcknowledgmentFilter>(p.GetValue(ack)!), recipient,
                p.GetValue(state) is { } st ? BacnetParse.ParseEnum<EventStateFilter>(st) : null,
                p.GetValue(type) is { } ty ? BacnetParse.ParseEnum<EventType>(ty) : null, range, p.GetValue(nclass));
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            var list = await new DeviceAlarms(client).EnrollmentsAsync(address, filter, ct);
            foreach (var e in list)
            {
                Console.WriteLine($"{e.ObjectId,-22} {BacnetNames.Of(e.EventType),-16} {BacnetNames.Of(e.EventState),-11} priority {e.Priority,-3}  class {e.NotificationClass?.ToString(CultureInfo.InvariantCulture) ?? "-"}");
            }

            Console.WriteLine($"{list.Count} enrolled object(s).");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Enrollment()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var obj = new Argument<string>("enrollment") { Description = "The Event Enrollment object, e.g. ee:1." };
        var monitor = new Option<string?>("--monitor") { Description = "Monitor this object's property instead, OBJECT[/PROPERTY[INDEX]], e.g. ao:1 or av:2/high-limit (default property present-value)." };
        var range = new Option<string?>("--out-of-range") { Description = "OUT_OF_RANGE with LOW:HIGH[:DEADBAND], e.g. 15:28:0.5." };
        var states = new Option<string?>("--states") { Description = "CHANGE_OF_STATE on these values, e.g. 3,4 (multi-state) or active (binary)." };
        var floating = new Option<string?>("--floating-limit") { Description = "FLOATING_LIMIT with LOW:HIGH[:DEADBAND], the distances below and above --setpoint, e.g. 2:2:0.5." };
        var setpoint = new Option<string?>("--setpoint") { Description = "The setpoint for --floating-limit, OBJECT[/PROPERTY[INDEX]], e.g. av:1." };
        var cov = new Option<string?>("--cov") { Description = "CHANGE_OF_VALUE: an increment, e.g. 0.5, or bits:MASK for a bit string, e.g. bits:0110." };
        var bits = new Option<string?>("--bits") { Description = "CHANGE_OF_BITSTRING with MASK=VALUE[,VALUE…] (bit 0 first), e.g. 0100=0100 to alarm on the fault flag of Status_Flags." };
        var delay = new Option<uint>("--delay") { Description = "Time delay in seconds for the algorithm.", DefaultValueFactory = _ => 0 };
        var yes = new Option<bool>("--yes") { Description = "Confirm changing the device (with --monitor or an algorithm)." };
        var cmd = new Command("enrollment", "Show an Event Enrollment's algorithm and what it monitors, or change them (Object_Property_Reference, Event_Parameters; needs --yes).")
        {
            device, obj, monitor, range, states, floating, setpoint, cov, bits, delay, yes,
        };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var enrollment = BacnetParse.ParseObject(p.GetValue(obj)!);
            var algorithms = new[] { p.GetValue(range), p.GetValue(states), p.GetValue(floating), p.GetValue(cov), p.GetValue(bits) }.Count(x => x is not null);
            if (algorithms > 1)
            {
                Console.Error.WriteLine("Give one of --out-of-range, --states, --floating-limit, --cov and --bits.");
                return Commands.UsageError;
            }

            if ((p.GetValue(floating) is null) != (p.GetValue(setpoint) is null))
            {
                Console.Error.WriteLine("--floating-limit and --setpoint go together.");
                return Commands.UsageError;
            }

            DeviceObjectPropertyReference? reference = p.GetValue(monitor) is { } m ? ParseReference(m) : null;
            var changing = reference is not null || algorithms > 0;
            if (changing && !p.GetValue(yes))
            {
                Console.Error.WriteLine($"This changes {enrollment} on device {p.GetValue(device)}. Add --yes to go ahead.");
                return Commands.UsageError;
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            var alarms = new DeviceAlarms(client);
            if (changing)
            {
                EventParameter? parameter = null;
                static float[] Numbers(string text)
                {
                    var n = text.Split(':').Select(x => float.Parse(x, NumberStyles.Float, CultureInfo.InvariantCulture)).ToArray();
                    return n.Length is 2 or 3 ? n : throw new FormatException($"'{text}' is not LOW:HIGH[:DEADBAND].");
                }

                static BacnetBitString BitsOf(string text) =>
                    text.Length > 0 && text.All(c => c is '0' or '1') ? BacnetBitString.Parse(text) : throw new FormatException($"'{text}' is not a bit string such as 0100.");

                if (p.GetValue(range) is { } r)
                {
                    var n = Numbers(r);
                    parameter = new EventParameter.OutOfRange(p.GetValue(delay), n[0], n[1], n.Length == 3 ? n[2] : 0.5f);
                }
                else if (p.GetValue(floating) is { } fl)
                {
                    var n = Numbers(fl);
                    parameter = new EventParameter.FloatingLimit(p.GetValue(delay), ParseReference(p.GetValue(setpoint)!), n[0], n[1], n.Length == 3 ? n[2] : 0.5f);
                }
                else if (p.GetValue(cov) is { } c)
                {
                    parameter = c.StartsWith("bits:", StringComparison.OrdinalIgnoreCase)
                        ? new EventParameter.ChangeOfValue(p.GetValue(delay), BitsOf(c[5..]), null)
                        : new EventParameter.ChangeOfValue(p.GetValue(delay), null, float.Parse(c, NumberStyles.Float, CultureInfo.InvariantCulture));
                }
                else if (p.GetValue(bits) is { } b)
                {
                    var eq = b.Split('=', 2);
                    parameter = eq.Length == 2
                        ? new EventParameter.ChangeOfBitstring(p.GetValue(delay), BitsOf(eq[0]), [.. eq[1].Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(BitsOf)])
                        : throw new FormatException($"'{b}' is not MASK=VALUE[,VALUE…].");
                }
                else if (p.GetValue(states) is { } st)
                {
                    var watched = reference ?? (await alarms.EnrollmentAsync(address, enrollment, ct)).Monitored;
                    var binary = watched?.ObjectId.Type is ObjectType.BinaryInput or ObjectType.BinaryOutput or ObjectType.BinaryValue;
                    parameter = new EventParameter.ChangeOfState(p.GetValue(delay), [.. st.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Select(x =>
                        EventParameter.StateOf(binary
                            ? BacnetValue.Enumerated(x switch { "active" => 1u, "inactive" => 0u, _ => uint.Parse(x, CultureInfo.InvariantCulture) })
                            : BacnetValue.Unsigned(uint.Parse(x, CultureInfo.InvariantCulture))))]);
                }

                await alarms.ConfigureEnrollmentAsync(address, enrollment, reference, parameter, ct);
                Console.WriteLine($"Changed {enrollment}.");
            }

            var (now, watching) = await alarms.EnrollmentAsync(address, enrollment, ct);
            Console.WriteLine($"{enrollment}: {now?.ToString() ?? "(Event_Parameters did not decode)"}");
            Console.WriteLine($"  monitors {(watching is { } w ? $"{w.ObjectId} {BacnetNames.Of(w.Property)}{(w.ArrayIndex is { } i ? $"[{i}]" : "")}{(w.DeviceId is { } d ? $" on {d}" : "")}" : "(Object_Property_Reference did not decode)")}");
            var state = await client.ReadPropertyAsync(address, enrollment, PropertyIdentifier.EventState, cancellationToken: ct);
            var reliability = await client.ReadPropertyAsync(address, enrollment, PropertyIdentifier.Reliability, cancellationToken: ct);
            Console.WriteLine($"  event state {BacnetText.FormatValue(enrollment, PropertyIdentifier.EventState, state[0])}, reliability {BacnetText.FormatValue(enrollment, PropertyIdentifier.Reliability, reliability[0])}");
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>"ao:1", "av:2/high-limit", "ao:1/priority-array[8]" → a reference in this device.</summary>
    private static DeviceObjectPropertyReference ParseReference(string text)
    {
        var parts = text.Split('/', 2);
        var obj = BacnetParse.ParseObject(parts[0]);
        if (parts.Length == 1)
        {
            return new DeviceObjectPropertyReference(obj, PropertyIdentifier.PresentValue);
        }

        var prop = parts[1];
        uint? index = null;
        if (prop.EndsWith(']') && prop.IndexOf('[', StringComparison.Ordinal) is var open and > 0)
        {
            index = uint.Parse(prop[(open + 1)..^1], CultureInfo.InvariantCulture);
            prop = prop[..open];
        }

        return new DeviceObjectPropertyReference(obj, BacnetParse.ParseProperty(prop), index);
    }

    /// <summary>"192.168.1.20:47808" → the 6-byte B/IP MAC.</summary>
    private static byte[] IpMac(string text)
    {
        var colon = text.LastIndexOf(':');
        var ip = System.Net.IPAddress.Parse(colon > 0 ? text[..colon] : text);
        var port = colon > 0 ? ushort.Parse(text[(colon + 1)..], CultureInfo.InvariantCulture) : (ushort)47808;
        return ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
            ? [.. ip.GetAddressBytes(), (byte)(port >> 8), (byte)port]
            : throw new FormatException($"'{text}' is not an IPv4 address.");
    }

    private static Command Ack()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var obj = new Argument<string>("object") { Description = "The object whose event to acknowledge, e.g. ai:1." };
        var state = new Option<string?>("--state") { Description = "Which transition: offnormal (also high-limit, low-limit), fault or normal. Default: the object's present event state." };
        var source = new Option<string>("--source") { Description = "Who acknowledges (Acknowledgment_Source).", DefaultValueFactory = _ => Environment.UserName };
        var cmd = new Command("ack", "Acknowledge an alarm (AcknowledgeAlarm), using the transition's time stamp from GetEventInformation. Changes the device's acknowledgement state.") { device, obj, state, source };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = BacnetParse.ParseObject(p.GetValue(obj)!);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            var alarms = new DeviceAlarms(client);
            var summary = (await alarms.EventsAsync(address, ct)).FirstOrDefault(e => e.ObjectId == id);
            if (summary is null)
            {
                Console.Error.WriteLine($"{id} has no active or unacknowledged event.");
                return Commands.DeviceError;
            }

            var which = p.GetValue(state) is { } text ? BacnetParse.ParseEnum<EventState>(text) : summary.EventState;
            var index = DeviceAlarms.TransitionIndex(which);
            await alarms.AcknowledgeAsync(address, id, which, summary.EventTimeStamps[index], p.GetValue(source)!, cancellationToken: ct);
            Console.WriteLine($"Acknowledged {id} {Transitions[index]} ({summary.EventTimeStamps[index]}) as \"{p.GetValue(source)}\".");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command Listen()
    {
        var device = new Argument<uint?>("device") { Description = "Device instance number (needed with --enrol).", Arity = ArgumentArity.ZeroOrOne };
        var enrol = new Option<string?>("--enrol") { Description = "Add this tool to that Notification Class's Recipient_List (e.g. nc:1) while listening, and remove it again on exit. Changes the device: needs --yes." };
        var yes = new Option<bool>("--yes") { Description = "Confirm the Recipient_List change made by --enrol." };
        var confirmed = new Option<bool>("--confirmed") { Description = "With --enrol: ask for confirmed notifications (each one answered with a SimpleACK)." };
        var seconds = Durations.Until();
        var cmd = new Command("listen", "Print event notifications as they arrive (to this tool's address, or broadcast).") { device, enrol, yes, confirmed, seconds };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            using var listener = new EventListener(client);
            var count = 0;
            listener.Received += r =>
            {
                Interlocked.Increment(ref count);
                Console.WriteLine(Describe(r));
            };

            Engine.Network.BacnetAddress? address = null;
            ObjectIdentifier? nc = null;
            Destination? entry = null;
            var alarms = new DeviceAlarms(client);
            if (p.GetValue(enrol) is { } ncText)
            {
                if (p.GetValue(device) is not { } instance)
                {
                    Console.Error.WriteLine("--enrol needs the device instance.");
                    return Commands.UsageError;
                }

                nc = BacnetParse.ParseObject(ncText);
                if (!p.GetValue(yes))
                {
                    Console.Error.WriteLine($"--enrol adds this PC ({alarms.Me}) to {nc}'s Recipient_List on device {instance} until you stop. Add --yes to go ahead.");
                    return Commands.UsageError;
                }

                address = await Connection.ResolveAsync(client, p, instance, ct);
                WarnAboutLeftovers(await alarms.RecipientsAsync(address, nc.Value, ct), alarms.Me.Mac!, nc.Value, instance);
                entry = DeviceAlarms.Everything(alarms.Me, (uint)Environment.ProcessId, p.GetValue(confirmed));
                await alarms.EnrolAsync(address, nc.Value, entry, ct);
                Console.Error.WriteLine($"Added {alarms.Me} (process {entry.ProcessId}) to {nc}'s Recipient_List on device {instance}.");
            }

            var stop = p.GetValue(seconds) ?? 0;
            Console.Error.WriteLine(stop > 0 ? $"Listening for {stop} s…" : "Listening; Ctrl+C to stop…");
            try
            {
                await Task.Delay(stop > 0 ? TimeSpan.FromSeconds(stop) : Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                if (address is not null && nc is { } ncId && entry is not null)
                {
                    // Ctrl+C lands here too: Program gives the process time for this before it ends.
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    try
                    {
                        var removed = await alarms.UnenrolAsync(address, ncId, entry, cleanup.Token);
                        Console.Error.WriteLine($"Removed {removed} Recipient_List entr{(removed == 1 ? "y" : "ies")} from {ncId}.");
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        Console.Error.WriteLine($"Could not remove this PC (process {entry.ProcessId}) from {ncId}'s Recipient_List: {ex.Message}");
                        Console.Error.WriteLine($"The device keeps sending this PC its events until it is removed: bactb alarms unenrol {p.GetValue(device)} {Engine.Emulation.ProfileValue.FormatObject(ncId)} --yes");
                    }
                }
            }

            Console.Error.WriteLine($"{count} notification(s).");
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>Say so when this PC is already on the list from an earlier run, e.g. one that was killed before it could unenrol.</summary>
    private static void WarnAboutLeftovers(IReadOnlyList<Destination> recipients, byte[] me, ObjectIdentifier nc, uint instance)
    {
        var old = recipients.Where(d => DeviceAlarms.IsAddressedTo(d, me)).ToList();
        if (old.Count > 0)
        {
            Console.Error.WriteLine($"Note: {nc}'s Recipient_List already has {old.Count} entr{(old.Count == 1 ? "y" : "ies")} for this PC (process {string.Join(", ", old.Select(d => d.ProcessId))}), "
                + $"probably left by an earlier listen that was stopped before it could clean up. Remove them with: bactb alarms unenrol {instance} {Engine.Emulation.ProfileValue.FormatObject(nc)} --yes");
        }
    }

    private static Command Unenrol()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var nc = new Argument<string>("notification-class") { Description = "The Notification Class, e.g. nc:1." };
        var yes = new Option<bool>("--yes") { Description = "Confirm the Recipient_List change." };
        var cmd = new Command("unenrol", "Remove every Recipient_List entry that sends to this PC (any process id; on B/IP any UDP port), e.g. one left by 'alarms listen --enrol' when it was killed. Changes the device: needs --yes.") { device, nc, yes };
        AddConnection(cmd);
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            var alarms = new DeviceAlarms(client);
            var instance = p.GetValue(device);
            var ncId = BacnetParse.ParseObject(p.GetValue(nc)!);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            var mine = (await alarms.RecipientsAsync(address, ncId, ct)).Where(d => DeviceAlarms.IsAddressedTo(d, alarms.Me.Mac!)).ToList();
            if (mine.Count == 0)
            {
                Console.WriteLine($"{ncId}'s Recipient_List on device {instance} has no entries for this PC ({alarms.Me}).");
                return Commands.Ok;
            }

            if (!p.GetValue(yes))
            {
                Console.Error.WriteLine($"This removes {mine.Count} entr{(mine.Count == 1 ? "y" : "ies")} for this PC (process {string.Join(", ", mine.Select(d => d.ProcessId))}) from {ncId}'s Recipient_List on device {instance}. Add --yes to go ahead.");
                return Commands.UsageError;
            }

            var gone = await alarms.RemoveAddressedToAsync(address, ncId, alarms.Me.Mac!, ct);
            Console.WriteLine($"Removed {gone.Count} entr{(gone.Count == 1 ? "y" : "ies")} from {ncId}'s Recipient_List on device {instance}.");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static string Describe(EventReceived r)
    {
        var n = r.Notification;
        var values = n.EventValues is { } v && NotificationParameters.Decode(v).Value is { } typed ? typed switch
        {
            NotificationParameters.OutOfRange o => $" value {o.ExceedingValue:0.##} limit {o.ExceededLimit:0.##} deadband {o.Deadband:0.##}",
            NotificationParameters.ChangeOfState s => $" new state {(s.NewState is BacnetValue.ContextValue { Content: [var b] } ? b : s.NewState)}",
            NotificationParameters.ChangeOfReliability c => $" reliability {BacnetNames.Of((Reliability)c.Reliability)}",
            NotificationParameters.FloatingLimit f => $" value {f.ReferenceValue:0.##} setpoint {f.SetpointValue:0.##} error limit {f.ErrorLimit:0.##}",
            NotificationParameters.ChangeOfValue c => c.ChangedBits is { } bits ? $" new bits {bits}" : $" new value {c.ChangedValue:0.##}",
            NotificationParameters.ChangeOfBitstring b => $" bits {b.ReferencedBitstring}",
            _ => $" {typed.EventType}",
        } : "";
        return $"{r.ReceivedUtc.ToLocalTime():HH:mm:ss}  {(r.Confirmed ? "confirmed  " : "unconfirmed")} {n.InitiatingDevice} {n.EventObject} "
            + $"{BacnetNames.Of(n.NotifyType)} {(n.FromState is { } from ? BacnetNames.Of(from) + " → " : "")}{BacnetNames.Of(n.ToState)} "
            + $"class {n.NotificationClass} priority {n.Priority}{(n.AckRequired == true ? " ack-required" : "")}{values}"
            + (n.MessageText is { } text ? $" \"{text.Value}\"" : "");
    }
}
