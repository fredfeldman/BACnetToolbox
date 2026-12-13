using System.CommandLine;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Cli;

/// <summary>
/// <c>bactb cov</c>: subscribe to COV [135 §13.14] or, with a property, SubscribeCOVProperty [135 §13.15], print each
/// notification, renew at 3/4 of the lifetime, and cancel the subscription on exit.
/// </summary>
internal static class CovCommand
{
    public static Command Build()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var obj = new Argument<string>("object") { Description = "Object, e.g. analog-input:1 or ai:1." };
        var property = new Argument<string?>("property") { Description = "A property to watch with SubscribeCOVProperty, e.g. high-limit or 87 (priority-array, with --index). Without it: SubscribeCOV (Present_Value and Status_Flags).", Arity = ArgumentArity.ZeroOrOne };
        var index = new Option<uint?>("--index") { Description = "Array index of the property (an element of an array)." };
        var increment = new Option<float?>("--increment") { Description = "COV increment for a REAL property: notify when it moves by at least this much (needs a property)." };
        var lifetime = new Option<uint>("--lifetime") { Description = "Subscription lifetime in seconds, renewed at 3/4 of it; 0 asks for an indefinite one.", DefaultValueFactory = _ => 300 };
        var confirmed = new Option<bool>("--confirmed") { Description = "Ask for confirmed notifications (each answered with a SimpleACK)." };
        var seconds = Durations.Until();
        var cmd = new Command("cov", "Watch an object (SubscribeCOV) or one of its properties (SubscribeCOVProperty) and print each notification. The subscription is cancelled on exit; it changes nothing else.")
        {
            device, obj, property, index, increment, lifetime, confirmed, seconds,
        };
        foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var id = BacnetParse.ParseObject(p.GetValue(obj)!);
            PropertyReference? reference = p.GetValue(property) is { } text ? new PropertyReference(BacnetParse.ParseProperty(text), p.GetValue(index)) : null;
            if (reference is null && (p.GetValue(index) is not null || p.GetValue(increment) is not null))
            {
                Console.Error.WriteLine("--index and --increment need a property (SubscribeCOVProperty).");
                return Commands.UsageError;
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var instance = p.GetValue(device);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            await using var monitor = new CovMonitor(client);
            var count = 0;
            monitor.Updated += u =>
            {
                Interlocked.Increment(ref count);
                var values = string.Join("  ", u.Values.Select(v => $"{BacnetNames.Of(v.Property)}{(v.ArrayIndex is { } i ? $"[{i}]" : "")} = {string.Join(", ", v.Value.Select(x => BacnetText.FormatValue(u.Watch.Object, v.Property, x)))}"));
                Console.WriteLine($"{u.ReceivedUtc.ToLocalTime():HH:mm:ss.fff}  {(u.Confirmed ? "confirmed  " : "unconfirmed")} {u.Watch.Describe()}  {values}");
            };
            monitor.RenewalFailed += w => Console.Error.WriteLine($"Renewal failed: {w.Error} (retrying)");

            var deviceId = new ObjectIdentifier(ObjectType.Device, instance);
            var watch = reference is { } r
                ? await monitor.SubscribePropertyAsync(address, deviceId, id, r, p.GetValue(increment), p.GetValue(lifetime), p.GetValue(confirmed), ct)
                : await monitor.SubscribeAsync(address, deviceId, id, p.GetValue(lifetime), p.GetValue(confirmed), ct);
            var stop = p.GetValue(seconds) ?? 0;
            Console.Error.WriteLine($"Subscribed to {watch.Describe()} on device {instance} ({(reference is null ? "SubscribeCOV" : "SubscribeCOVProperty")}, process {watch.ProcessId}, lifetime {watch.LifetimeSeconds} s{(watch.Increment is { } inc ? $", increment {inc}" : "")}). "
                + (stop > 0 ? $"Watching for {stop} s…" : "Ctrl+C to stop…"));
            try
            {
                await Task.Delay(stop > 0 ? TimeSpan.FromSeconds(stop) : Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                try
                {
                    await monitor.UnsubscribeAsync(watch, cleanup.Token);
                    Console.Error.WriteLine("Subscription cancelled.");
                }
                catch (Exception ex) when (ex is Engine.Application.BacnetServiceException or TimeoutException or OperationCanceledException)
                {
                    Console.Error.WriteLine($"Could not cancel the subscription: {ex.Message} (it ends by itself after its lifetime).");
                }
            }

            Console.Error.WriteLine($"{count} notification(s).");
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>
    /// <c>bactb cov-multiple</c>: SubscribeCOVPropertyMultiple [135 §13.16] for several properties of several objects,
    /// printing each value from the COV-multiple notifications; cancelled on exit.
    /// </summary>
    public static Command BuildMultiple()
    {
        var device = new Argument<uint>("device") { Description = "Device instance number." };
        var refs = new Argument<string[]>("properties") { Description = "What to watch, each OBJECT/PROPERTY[INDEX]@INCREMENT with index and increment optional, e.g. ai:1/present-value@0.5 av:1/high-limit ao:1/priority-array[8].", Arity = ArgumentArity.OneOrMore };
        var maxDelay = new Option<uint?>("--max-delay") { Description = "Max_Notification_Delay: the device may hold changes this many seconds to send them together." };
        var timestamped = new Option<bool>("--timestamped") { Description = "Ask for the time of each change with its value." };
        var lifetime = new Option<uint>("--lifetime") { Description = "Subscription lifetime in seconds, renewed at 3/4 of it; 0 asks for an indefinite one.", DefaultValueFactory = _ => 300 };
        var confirmed = new Option<bool>("--confirmed") { Description = "Ask for confirmed notifications (each answered with a SimpleACK)." };
        var seconds = Durations.Until();
        var cmd = new Command("cov-multiple", "Watch several properties of several objects in one subscription (SubscribeCOVPropertyMultiple) and print their changes as the device sends them together. Cancelled on exit; it changes nothing else.")
        {
            device, refs, maxDelay, timestamped, lifetime, confirmed, seconds,
        };
        foreach (var o in Connection.Global.Concat([Connection.Address, Connection.Dnet, Connection.Dadr]))
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            var specs = Parse(p.GetValue(refs)!, p.GetValue(timestamped));
            await using var client = await Connection.OpenAsync(p, ct);
            var instance = p.GetValue(device);
            var address = await Connection.ResolveAsync(client, p, instance, ct);
            await using var monitor = new CovMonitor(client);
            var count = 0;
            monitor.Updated += u =>
            {
                Interlocked.Increment(ref count);
                var v = u.Values[0];
                Console.WriteLine($"{u.ReceivedUtc.ToLocalTime():HH:mm:ss.fff}  {(u.Confirmed ? "confirmed  " : "unconfirmed")} {u.Watch.Describe()} = {string.Join(", ", v.Value.Select(x => BacnetText.FormatValue(u.Watch.Object, v.Property, x)))}"
                    + (u.TimeOfChange is { } t ? $"  (changed {t})" : ""));
            };
            monitor.RenewalFailed += w => Console.Error.WriteLine($"Renewal failed: {w.Error} (retrying)");
            IReadOnlyList<CovWatch> watches;
            try
            {
                watches = await monitor.SubscribeMultipleAsync(address, new ObjectIdentifier(ObjectType.Device, instance), specs, p.GetValue(maxDelay), p.GetValue(lifetime), p.GetValue(confirmed), ct);
            }
            catch (Engine.Application.BacnetServiceException ex) when (ex.Error is SubscribeCovPropertyMultipleError failed)
            {
                Console.Error.WriteLine($"Device refused: {failed.FailedObject} {BacnetNames.Of(failed.FailedProperty.Property)}{(failed.FailedProperty.ArrayIndex is { } i ? $"[{i}]" : "")}: "
                    + $"{BacnetNames.Of(failed.FailedError.Class)}/{BacnetNames.Of(failed.FailedError.Code)}. Nothing was subscribed.");
                return Commands.DeviceError;
            }

            var stop = p.GetValue(seconds) ?? 0;
            Console.Error.WriteLine($"Subscribed to {watches.Count} propert{(watches.Count == 1 ? "y" : "ies")} on device {instance} (SubscribeCOVPropertyMultiple, process {watches[0].ProcessId}, lifetime {p.GetValue(lifetime)} s"
                + $"{(p.GetValue(maxDelay) is { } d ? $", max delay {d} s" : "")}). " + (stop > 0 ? $"Watching for {stop} s…" : "Ctrl+C to stop…"));
            try
            {
                await Task.Delay(stop > 0 ? TimeSpan.FromSeconds(stop) : Timeout.InfiniteTimeSpan, ct);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                try
                {
                    // One cancellation per property; the device drops the subscription with its last one.
                    foreach (var w in watches)
                    {
                        await monitor.UnsubscribeAsync(w, cleanup.Token);
                    }

                    Console.Error.WriteLine("Subscription cancelled.");
                }
                catch (Exception ex) when (ex is Engine.Application.BacnetServiceException or TimeoutException or OperationCanceledException)
                {
                    Console.Error.WriteLine($"Could not cancel the subscription: {ex.Message} (it ends by itself after its lifetime).");
                }
            }

            Console.Error.WriteLine($"{count} value(s) received.");
            return Commands.Ok;
        }));
        return cmd;
    }

    /// <summary>"ai:1/present-value@0.5", "ao:1/priority-array[8]" → specifications grouped by object, in order.</summary>
    internal static List<CovSubscriptionSpecification> Parse(IEnumerable<string> items, bool timestamped)
    {
        var refs = new List<(ObjectIdentifier Object, CovReference Ref)>();
        foreach (var item in items.SelectMany(x => x.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)))
        {
            var slash = item.IndexOf('/', StringComparison.Ordinal);
            if (slash <= 0 || slash == item.Length - 1)
            {
                throw new FormatException($"'{item}' is not OBJECT/PROPERTY, e.g. ai:1/present-value.");
            }

            var obj = BacnetParse.ParseObject(item[..slash]);
            var rest = item[(slash + 1)..];
            float? increment = null;
            if (rest.IndexOf('@', StringComparison.Ordinal) is var at and > 0)
            {
                increment = float.Parse(rest[(at + 1)..], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture);
                rest = rest[..at];
            }

            uint? index = null;
            if (rest.EndsWith(']') && rest.IndexOf('[', StringComparison.Ordinal) is var open and > 0)
            {
                index = uint.Parse(rest[(open + 1)..^1], System.Globalization.CultureInfo.InvariantCulture);
                rest = rest[..open];
            }

            refs.Add((obj, new CovReference(new PropertyReference(BacnetParse.ParseProperty(rest), index), increment, timestamped)));
        }

        return [.. refs.GroupBy(r => r.Object).Select(g => new CovSubscriptionSpecification(g.Key, [.. g.Select(r => r.Ref)]))];
    }
}
