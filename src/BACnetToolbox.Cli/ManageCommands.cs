using System.CommandLine;
using System.Globalization;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Hosting;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Cli;

/// <summary>
/// Device management: time-sync, who-has, create-object, delete-object, text, who-am-i, you-are and read-range
/// [135 §15.3, §15.4, §15.8, §16.5–16.12]. Anything that changes a device needs --yes; nothing is broadcast
/// unless --broadcast (or --network) says so.
/// </summary>
internal static class ManageCommands
{
    private static readonly Option<bool> Yes = new("--yes") { Description = "Confirm the change to the device(s). Required." };

    public static IEnumerable<Command> Build()
    {
        foreach (var cmd in new[] { TimeSync(), WhoHas(), CreateObject(), DeleteObject(), Text(), WhoAmI(), YouAre(), ReadRange() })
        {
            foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
            {
                cmd.Add(o);
            }

            yield return cmd;
        }
    }

    private static int NeedYes(string what)
    {
        Console.Error.WriteLine($"{what} Add --yes to go ahead.");
        return Commands.UsageError;
    }

    /// <summary>One device (resolved by instance or --address), a broadcast, or a remote network's broadcast.</summary>
    private static async Task<(BacnetAddress Address, string Text)> TargetAsync(BacnetClient client, ParseResult p, uint? device, bool broadcast, ushort? network, CancellationToken ct)
    {
        if (device is { } instance)
        {
            return (await Connection.ResolveAsync(client, p, instance, ct), $"device {instance}");
        }

        return network is { } net ? (BacnetAddress.RemoteBroadcast(net), $"every device on network {net}")
            : broadcast ? (BacnetAddress.GlobalBroadcast, "every device (global broadcast)")
            : throw new FormatException("Give --device, or --broadcast / --network for many devices.");
    }

    // ---- time-sync -----------------------------------------------------------------------------

    private static Command TimeSync()
    {
        var device = new Option<uint?>("--device", "-d") { Description = "Device instance to set." };
        var broadcast = new Option<bool>("--broadcast") { Description = "Set every device that hears a global broadcast." };
        var network = new Option<ushort?>("--network") { Description = "Set every device on this remote network (its broadcast)." };
        var utc = new Option<bool>("--utc") { Description = "UTCTimeSynchronization (the device applies its own offset); default TimeSynchronization in local time." };
        var time = new Option<string?>("--time") { Description = "The time to send, e.g. 2026-12-15T08:00:00 (default: this PC's clock now)." };
        var cmd = new Command("time-sync", "Set devices' clocks: TimeSynchronization or UTCTimeSynchronization, to one device or a broadcast.")
        {
            device, broadcast, network, utc, time, Yes,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var at = p.GetValue(time) is { } text
                ? DateTime.Parse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal | DateTimeStyles.AdjustToUniversal).ToLocalTime()
                : DateTime.Now;
            if (p.GetValue(device) is null && !p.GetValue(broadcast) && p.GetValue(network) is null)
            {
                throw new FormatException("Give --device, or --broadcast / --network to set many devices.");
            }

            if (!p.GetValue(Yes))
            {
                return NeedYes($"This sets the clock of {(p.GetValue(device) is { } d ? $"device {d}" : "every device that hears it")} to {at:yyyy-MM-dd HH:mm:ss}.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var (to, who) = await TargetAsync(client, p, p.GetValue(device), p.GetValue(broadcast), p.GetValue(network), ct);
            await new DeviceManagement(client).SynchronizeTimeAsync(to, at, p.GetValue(utc), ct);
            Console.WriteLine($"Sent {(p.GetValue(utc) ? "UTCTimeSynchronization" : "TimeSynchronization")} {at:yyyy-MM-dd HH:mm:ss}{(p.GetValue(utc) ? $" (UTC {at.ToUniversalTime():HH:mm:ss})" : "")} to {who}.");
            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- who-has -------------------------------------------------------------------------------

    private static Command WhoHas()
    {
        var obj = new Argument<string?>("object") { Description = "Object to look for, e.g. av:1 (or use --name).", Arity = ArgumentArity.ZeroOrOne };
        var name = new Option<string?>("--name") { Description = "Object_Name to look for (exact)." };
        var low = new Option<uint?>("--low") { Description = "Lowest device instance." };
        var high = new Option<uint?>("--high") { Description = "Highest device instance." };
        var wait = new Option<double>("--wait", "-w") { Description = "Seconds to listen for I-Have.", DefaultValueFactory = _ => 3 };
        var network = new Option<ushort?>("--network") { Description = "Ask on this remote network only (default: global broadcast, or --address)." };
        var cmd = new Command("who-has", "Find which devices have an object, by identifier or name (Who-Has / I-Have).") { obj, name, low, high, wait, network };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            ObjectIdentifier? id = p.GetValue(obj) is { } o ? BacnetParse.ParseObject(o) : null;
            if ((id is null) == (p.GetValue(name) is null))
            {
                throw new FormatException("Give an object (e.g. av:1) or --name, not both.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            BacnetAddress? to = p.GetValue(network) is { } net ? BacnetAddress.RemoteBroadcast(net)
                : p.GetValue(Connection.Address) is { } text ? new BacnetAddress(await Connection.ParseAddressAsync(client.Network.Port, text, ct)) : null;
            var found = await new DeviceManagement(client).WhoHasAsync(id, p.GetValue(name), p.GetValue(low), p.GetValue(high), TimeSpan.FromSeconds(p.GetValue(wait)), to, ct);
            if (found.Count == 0)
            {
                Console.Error.WriteLine("No device said it has it.");
                return Commands.NoResponse;
            }

            Formatting.Table(Console.Out, ["Device", "Address", "Object", "Name"],
                found.Select(f => (IReadOnlyList<string>)[f.Device.Instance.ToString(CultureInfo.InvariantCulture), f.Address.ToString(), f.ObjectId.ToString(), f.Name]));
            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- create-object / delete-object ------------------------------------------------------------

    private static Command CreateObject()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var type = new Argument<string>("type") { Description = "Object type, e.g. analog-value or av." };
        var instance = new Option<uint?>("--instance") { Description = "Instance to create (default: the device picks one)." };
        var name = new Option<string?>("--name") { Description = "Object_Name." };
        var set = new Option<string[]>("--set") { Description = "Initial value PROPERTY=VALUE (repeatable), e.g. --set units=62 --set description=\"Spare\".", AllowMultipleArgumentsPerToken = false };
        var cmd = new Command("create-object", "Create an object in a device (CreateObject), with initial values.") { device, type, instance, name, set, Yes };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var t = ParseType(p.GetValue(type)!);
            var target = new ObjectIdentifier(t, p.GetValue(instance) ?? 0);
            var values = new List<PropertyValue>();
            if (p.GetValue(name) is { } n)
            {
                values.Add(new PropertyValue(PropertyIdentifier.ObjectName, null, [BacnetValue.String(n)]));
            }

            foreach (var item in p.GetValue(set) ?? [])
            {
                var eq = item.IndexOf('=', StringComparison.Ordinal);
                if (eq <= 0)
                {
                    throw new FormatException($"--set {item}: use PROPERTY=VALUE.");
                }

                var prop = BacnetParse.ParseProperty(item[..eq]);
                values.Add(new PropertyValue(prop, null, [BacnetParse.ParseValue(item[(eq + 1)..], null, target, prop)]));
            }

            var what = p.GetValue(instance) is not null ? $"{target}" : $"a new {BacnetNames.Of(t)}";
            if (!p.GetValue(Yes))
            {
                return NeedYes($"This creates {what} in device {p.GetValue(device)}.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            var created = await new DeviceManagement(client).CreateObjectAsync(address, t, p.GetValue(instance), values, ct);
            Console.WriteLine($"Created {created} in device {p.GetValue(device)}.");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static ObjectType ParseType(string text) => BacnetParse.ParseObjectType(text);

    private static Command DeleteObject()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var obj = new Argument<string>("object") { Description = "Object to delete, e.g. av:5." };
        var cmd = new Command("delete-object", "Delete an object from a device (DeleteObject).") { device, obj, Yes };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = BacnetParse.ParseObject(p.GetValue(obj)!);
            if (!p.GetValue(Yes))
            {
                return NeedYes($"This deletes {id} from device {p.GetValue(device)}; it cannot be undone from here.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            await new DeviceManagement(client).DeleteObjectAsync(address, id, ct);
            Console.WriteLine($"Deleted {id} from device {p.GetValue(device)}.");
            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- text ----------------------------------------------------------------------------------

    private static Command Text()
    {
        var message = new Argument<string>("message") { Description = "The message." };
        var device = new Option<uint?>("--device", "-d") { Description = "Device instance to send it to." };
        var broadcast = new Option<bool>("--broadcast") { Description = "Send to every device that hears a global broadcast (unconfirmed)." };
        var network = new Option<ushort?>("--network") { Description = "Send to every device on this remote network (unconfirmed)." };
        var unconfirmed = new Option<bool>("--unconfirmed") { Description = "UnconfirmedTextMessage to one device (default: ConfirmedTextMessage)." };
        var urgent = new Option<bool>("--urgent") { Description = "Priority urgent (default normal)." };
        var cls = new Option<string?>("--class") { Description = "Message class: a number, or text." };
        var from = new Option<uint>("--from") { Description = "Device instance to name as the sender (default 4194303: none).", DefaultValueFactory = _ => DeviceManagement.NoDevice };
        var cmd = new Command("text", "Send a text message (ConfirmedTextMessage, or UnconfirmedTextMessage to many devices).")
        {
            message, device, broadcast, network, unconfirmed, urgent, cls, from, Yes,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            if (p.GetValue(device) is null && !p.GetValue(broadcast) && p.GetValue(network) is null)
            {
                throw new FormatException("Give --device, or --broadcast / --network.");
            }

            if (!p.GetValue(Yes))
            {
                return NeedYes("A text message may show on an operator's screen.");
            }

            var c = p.GetValue(cls);
            uint? numeric = c is not null && uint.TryParse(c, NumberStyles.None, CultureInfo.InvariantCulture, out var n) ? n : null;
            await using var client = await Connection.OpenAsync(p, ct);
            var (to, who) = await TargetAsync(client, p, p.GetValue(device), p.GetValue(broadcast), p.GetValue(network), ct);
            var confirmed = p.GetValue(device) is not null && !p.GetValue(unconfirmed);
            await new DeviceManagement(client).SendTextAsync(to, p.GetValue(message)!, confirmed, p.GetValue(urgent) ? MessagePriority.Urgent : MessagePriority.Normal,
                numeric, numeric is null ? c : null, p.GetValue(from), ct);
            Console.WriteLine($"Sent {(confirmed ? "ConfirmedTextMessage (acknowledged)" : "UnconfirmedTextMessage")} to {who}.");
            return Commands.Ok;
        }));
        return cmd;
    }

    // ---- who-am-i / you-are --------------------------------------------------------------------

    private static Command WhoAmI()
    {
        var wait = new Option<double>("--wait", "-w") { Description = "Seconds to listen.", DefaultValueFactory = _ => 10 };
        var cmd = new Command("who-am-i", "Listen for Who-Am-I from devices that have no device instance yet (135-2020).") { wait };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            await using var client = await Connection.OpenAsync(p, ct);
            var heard = await new DeviceManagement(client).ListenWhoAmIAsync(TimeSpan.FromSeconds(p.GetValue(wait)), ct);
            if (heard.Count == 0)
            {
                Console.Error.WriteLine("No Who-Am-I heard.");
                return Commands.NoResponse;
            }

            Formatting.Table(Console.Out, ["Address", "Vendor", "Model", "Serial number"],
                heard.Select(h => (IReadOnlyList<string>)[h.Address.ToString(), h.VendorId.ToString(CultureInfo.InvariantCulture), h.ModelName, h.SerialNumber]));
            return Commands.Ok;
        }));
        return cmd;
    }

    private static Command YouAre()
    {
        var serial = new Argument<string>("serial") { Description = "Serial number the device gave in Who-Am-I." };
        var instance = new Argument<uint>("instance") { Description = "Device instance to give it." };
        var vendor = new Option<ushort?>("--vendor") { Description = "Vendor identifier, when several devices share the serial number." };
        var model = new Option<string?>("--model") { Description = "Model name, when several devices share the serial number." };
        var wait = new Option<double>("--wait", "-w") { Description = "Seconds to listen for its Who-Am-I.", DefaultValueFactory = _ => 15 };
        var cmd = new Command("you-are", "Give a device that sends Who-Am-I its device instance (You-Are), then check its I-Am.")
        {
            serial, instance, vendor, model, wait, Yes,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = p.GetValue(instance);
            if (id >= ObjectIdentifier.MaxInstance)
            {
                throw new FormatException("A device instance is 0 … 4194302.");
            }

            if (!p.GetValue(Yes))
            {
                return NeedYes($"This makes the device with serial number {p.GetValue(serial)} device {id}.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var manage = new DeviceManagement(client);
            using (var taken = new CancellationTokenSource(TimeSpan.FromSeconds(1)))
            {
                try
                {
                    var clash = await client.ResolveAsync(id, TimeSpan.FromSeconds(1), null, taken.Token);
                    Console.Error.WriteLine($"Device {id} already answers at {clash.Address}; pick another instance.");
                    return Commands.DeviceError;
                }
                catch (Exception e) when ((e is TimeoutException or OperationCanceledException) && !ct.IsCancellationRequested)
                {
                }
            }

            UnconfiguredDevice[] matches = [];
            var until = DateTime.UtcNow.AddSeconds(p.GetValue(wait));
            while (matches.Length == 0 && DateTime.UtcNow < until)
            {
                var heard = await manage.ListenWhoAmIAsync(TimeSpan.FromSeconds(Math.Min(2, Math.Max(0.1, (until - DateTime.UtcNow).TotalSeconds))), ct);
                matches = [.. heard.Where(h => h.SerialNumber == p.GetValue(serial)
                    && (p.GetValue(vendor) is not { } v || h.VendorId == v) && (p.GetValue(model) is not { } m || h.ModelName == m))];
            }

            if (matches.Length == 0)
            {
                Console.Error.WriteLine($"No Who-Am-I with serial number {p.GetValue(serial)} heard in {p.GetValue(wait)} s.");
                return Commands.NoResponse;
            }

            if (matches.Length > 1)
            {
                Console.Error.WriteLine($"{matches.Length} devices sent serial number {p.GetValue(serial)}; add --vendor and --model.");
                return Commands.UsageError;
            }

            var target = matches[0];
            await manage.YouAreAsync(target, id, null, ct);
            Console.WriteLine($"Sent You-Are (device {id}) to {target.Address} ({target.VendorId}, {target.ModelName}, {target.SerialNumber}).");
            try
            {
                var iam = await client.ResolveAsync(id, TimeSpan.FromSeconds(5), target.Address, ct);
                Console.WriteLine($"Device {id} answers at {iam.Address}.");
                return Commands.Ok;
            }
            catch (Exception e) when (e is TimeoutException && !ct.IsCancellationRequested)
            {
                Console.Error.WriteLine($"Device {id} did not answer Who-Is within 5 s; it may not have taken the instance.");
                return Commands.NoResponse;
            }
        }));
        return cmd;
    }

    // ---- read-range ----------------------------------------------------------------------------

    private static BacnetDateTime At(DateTime t) =>
        new(BacnetDate.FromDate(DateOnly.FromDateTime(t)), new BacnetTime((byte)t.Hour, (byte)t.Minute, (byte)t.Second, (byte)(t.Millisecond / 10)));

    private static Command ReadRange()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var obj = new Argument<string>("object") { Description = "Object, e.g. trend-log:1 or tl:1." };
        var prop = new Argument<string?>("property") { Description = "List property (default log-buffer).", Arity = ArgumentArity.ZeroOrOne };
        var position = new Option<uint?>("--position") { Description = "Start at this position (1 = first item)." };
        var sequence = new Option<uint?>("--sequence") { Description = "Start at this sequence number." };
        var time = new Option<string?>("--time") { Description = "Start at this time, e.g. 2026-12-15T08:00:00." };
        var count = new Option<int>("--count", "-n") { Description = "Items to read (negative: backwards from the start).", DefaultValueFactory = _ => 10 };
        var index = new Option<uint?>("--index") { Description = "Array index of the property." };
        var cmd = new Command("read-range", "Read part of a list property (ReadRange): the whole list, or by position, sequence number or time.")
        {
            device, obj, prop, position, sequence, time, count, index,
        };
        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = BacnetParse.ParseObject(p.GetValue(obj)!);
            var property = p.GetValue(prop) is { } text ? BacnetParse.ParseProperty(text) : PropertyIdentifier.LogBuffer;
            var given = new object?[] { p.GetValue(position), p.GetValue(sequence), p.GetValue(time) }.Count(x => x is not null);
            if (given > 1)
            {
                throw new FormatException("Give one of --position, --sequence and --time.");
            }

            if (p.GetValue(count) == 0 || Math.Abs((long)p.GetValue(count)) > short.MaxValue)
            {
                throw new FormatException("--count is 1 … 32767, or negative to read backwards.");
            }

            ReadRangeRequest.RangeSpec? range = p.GetValue(position) is { } pos ? new(ReadRangeRequest.RangeKind.ByPosition, pos, null, p.GetValue(count))
                : p.GetValue(sequence) is { } seq ? new(ReadRangeRequest.RangeKind.BySequenceNumber, seq, null, p.GetValue(count))
                : p.GetValue(time) is { } t ? new(ReadRangeRequest.RangeKind.ByTime, 0, At(DateTime.Parse(t, CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal)), p.GetValue(count))
                : null;

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(device), ct);
            var ack = await new DeviceManagement(client).ReadRangeAsync(address, id, property, p.GetValue(index), range, ct);
            var flags = string.Join(", ", new[] { ack.FirstItem ? "first item" : null, ack.LastItem ? "last item" : null, ack.MoreItems ? "more items" : null }.OfType<string>());
            Console.WriteLine($"{id} {BacnetNames.Of(property)}: {ack.ItemCount} item(s){(ack.FirstSequenceNumber is { } first ? $" from sequence {first}" : "")}{(flags.Length > 0 ? $" ({flags})" : "")}");
            if (ack.ItemCount > 0)
            {
                foreach (var line in BacnetText.FormatProperty(id, property, null, ack.ItemData))
                {
                    Console.WriteLine($"  {line}");
                }
            }

            return Commands.Ok;
        }));
        return cmd;
    }
}
