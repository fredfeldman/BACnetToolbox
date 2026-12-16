using System.CommandLine;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Engine.Simulator;
using BACnetToolbox.Protocol;
using BACnetToolbox.Transport;

namespace BACnetToolbox.Cli;

/// <summary><c>bactb sim</c>: run a simulated device on B/IP or MS/TP, with fault injection.</summary>
internal static class SimCommand
{
    public const string DefaultObjects = "ai:4,ao:2,av:2,bi:2,bo:2,bv:2,msi:1,mso:1,msv:1,tl:1";

    public static Command Build()
    {
        var instance = new Option<uint?>("--instance") { Description = "Device instance (default 1234, or the profile's)." };
        var name = new Option<string?>("--name") { Description = "Device object name." };
        var objects = new Option<string?>("--objects") { Description = $"Objects to create, as type:count (default {DefaultObjects}). Also sch (a schedule commanding binary-value n, weekdays 07:00–18:00), cal (a holiday calendar), file (configuration files for backup and restore) and nc (a Notification Class: analog and binary inputs and values then report alarms through notification-class 1) and ee (an Event Enrollment: algorithmic CHANGE_OF_STATE reporting on multi-state-value n, offnormal in state 3)." };
        var profile = new Option<string?>("--profile") { Description = "Load the device from a JSON profile (see --save)." };
        var save = new Option<string?>("--save") { Description = "Write the device as a JSON profile to this file and exit." };
        var fault = new Option<string[]>("--fault")
        {
            Description = "Fault rule (repeatable), e.g. \"service=read-property property=present-value error=property:unknown-property every=3\". "
                + "Actions: error=CLASS:CODE, reject=REASON, abort=REASON, drop, delay=MS, duplicate, wrong-invoke-id, oversize, drop-segment=N, swap-segments, window=N. "
                + "Filters: service=, object=, property=, every=, chance=, limit=.",
            AllowMultipleArgumentsPerToken = false,
        };
        var mstpFault = new Option<string[]>("--mstp-fault") { Description = "MS/TP fault (repeatable): drop-token, pass-token=MAC, hold-token=MS, postpone, bad-header-crc=N, bad-data-crc=N, truncate=N." };
        var ipFault = new Option<string[]>("--ip-fault") { Description = "B/IP fault (repeatable): bad-length=N, forwarded-bad-origin=N, nak." };
        var iamMaxApdu = new Option<uint?>("--iam-max-apdu") { Description = "Announce this Max_APDU in I-Am instead of the real one (fault)." };
        var iamSegmentation = new Option<string?>("--iam-segmentation") { Description = "Announce this segmentation in I-Am instead of the real one (fault): segmented-both, no-segmentation, …" };
        var maxApdu = new Option<int?>("--max-apdu") { Description = "Max APDU the device accepts (default 1476, 480 on MS/TP)." };
        var segmentation = new Option<string?>("--segmentation") { Description = "Segmentation support: segmented-both (default), segmented-transmit, segmented-receive, no-segmentation." };
        var password = new Option<string?>("--password") { Description = "Stand-in password for DeviceCommunicationControl and ReinitializeDevice (never a real device's)." };
        var iamToAsker = new Option<bool>("--iam-to-asker")
        {
            Description = "Answer Who-Is with an I-Am sent to the asker instead of a broadcast (as some devices do), so clients find it where broadcasts do not arrive: containers, CI on loopback.",
        };
        var unconfigured = new Option<bool>("--unconfigured")
        {
            Description = "Start with no device instance (135-2020): send Who-Am-I every 5 s and take the instance from a You-Are that matches vendor, model and --serial.",
        };
        var serial = new Option<string?>("--serial") { Description = "Serial_Number (default SIM-0001); what Who-Am-I and You-Are match on." };
        var allowDeleteAll = new Option<bool>("--allow-delete-all") { Description = "DeleteObject may delete any object but the Device object (default: only objects made by CreateObject)." };
        var duration = Durations.Until();
        var quiet = new Option<bool>("--quiet", "-q") { Description = "Do not log each fault, COV subscription and restart." };
        var project = new Option<string?>("--project", "--site") { Description = "Run a whole emulated site from its site.json (routers, networks, device profiles), headless." };

        var cmd = new Command("sim", "Run a simulated BACnet device (B/IP; MS/TP with --mstp, BACnet/IPv6 with --ipv6, BACnet/SC with --sc) with working priority arrays, COV, trend logs and fault injection. It answers on the network: do not run it on a live site without permission.")
        {
            instance, name, objects, profile, save, fault, mstpFault, ipFault, iamMaxApdu, iamSegmentation, iamToAsker, unconfigured, serial, allowDeleteAll, maxApdu, segmentation, password, duration, quiet, project, EmulationCommands.AllowScripts, Connection.Slave,
        };
        foreach (var o in Connection.Global)
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            if (p.GetValue(project) is { } site)
            {
                return await EmulationCommands.RunSiteAsync(p, site, p.GetValue(duration), p.GetValue(quiet), ct);
            }

            var onMstp = p.GetValue(Connection.Mstp) is not null;
            var spec = p.GetValue(profile) is { } file ? SimProfile.Load(file) : SimProfile.FromCounts(p.GetValue(objects) ?? DefaultObjects, new SimDeviceOptions());
            if (p.GetValue(profile) is not null && p.GetValue(objects) is { } extra)
            {
                spec = spec with { Objects = [.. spec.Objects, .. SimProfile.FromCounts(extra, spec.Device).Objects] };
            }

            var device = spec.Device;
            device = device with
            {
                Instance = p.GetValue(instance) ?? device.Instance,
                Name = p.GetValue(name) ?? device.Name,
                MaxApduAccepted = p.GetValue(maxApdu) ?? (onMstp ? Math.Min(device.MaxApduAccepted, 480) : device.MaxApduAccepted),
                Segmentation = p.GetValue(segmentation) is { } seg ? BacnetParse.ParseEnum<Segmentation>(seg) : device.Segmentation,
                Password = p.GetValue(password) ?? device.Password,
                IAmToAsker = p.GetValue(iamToAsker) || device.IAmToAsker,
                Unconfigured = p.GetValue(unconfigured) || device.Unconfigured,
                SerialNumber = p.GetValue(serial) ?? device.SerialNumber,
                AllowDeleteAll = p.GetValue(allowDeleteAll) || device.AllowDeleteAll,
            };
            spec = spec with
            {
                Device = device,
                Faults = [.. spec.Faults, .. p.GetValue(fault) ?? []],
                MstpFaults = Join(spec.MstpFaults, p.GetValue(mstpFault)),
                IpFaults = Join(spec.IpFaults, p.GetValue(ipFault)),
            };

            var (simObjects, rules) = spec.Build();
            var mstpFaults = MstpFaults.Parse(spec.MstpFaults is { } m ? [m] : []);
            var ipFaults = BipFaults.Parse(spec.IpFaults is { } i ? [i] : []);
            if (p.GetValue(save) is { } path)
            {
                spec.Save(path);
                Console.WriteLine($"Wrote {path}: device {device.Instance}, {simObjects.Count} objects, {rules.Count} fault rules.");
                return Commands.Ok;
            }

            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            if (p.GetValue(duration) is { } seconds)
            {
                stop.CancelAfter(TimeSpan.FromSeconds(seconds));
            }

            IDatalinkPort port;
            if (p.GetValue(Connection.Mstp) is { } line)
            {
                var mstp = await Connection.OpenMstpAsync(p, line, null, ct, p.GetValue(Connection.Slave));
                mstp.Faults = mstpFaults;
                port = mstp;
            }
            else if (p.GetValue(Connection.Sc) is not null || p.GetValue(Connection.Ipv6))
            {
                if (ipFaults.Any)
                {
                    throw new ArgumentException("--ip-fault works on B/IP only.");
                }

                port = await Connection.OpenPortAsync(p, ct, device.Instance);
            }
            else
            {
                var bip = await Connection.OpenBipAsync(p, ct, simulator: true);
                port = ipFaults.Any ? new FaultyBipPort(bip, ipFaults) : bip;
            }

            await using var sim = new SimulatedDevice(new NetworkLayer(port), device, simObjects)
            {
                DeviceFaults = new DeviceFaults
                {
                    IAmMaxApdu = p.GetValue(iamMaxApdu),
                    IAmSegmentation = p.GetValue(iamSegmentation) is { } s ? BacnetParse.ParseEnum<Segmentation>(s) : null,
                },
            };
            sim.Faults.AddRange(rules);
            if (!p.GetValue(quiet))
            {
                sim.Log += msg => Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss.fff} {msg}");
            }

            await sim.StartAsync(ct);
            Console.Error.WriteLine($"Device {device.Instance} \"{device.Name}\" on {port.Name}: {simObjects.Count} objects, Max_APDU {sim.Device.Get(PropertyIdentifier.MaxApduLengthAccepted)?[0]}, {BacnetNames.Of(device.Segmentation)}.");
            foreach (var r in rules)
            {
                Console.Error.WriteLine($"  fault: {r}");
            }

            if (onMstp && mstpFaults.Any)
            {
                Console.Error.WriteLine($"  MS/TP fault: {mstpFaults}");
            }

            if (!onMstp && ipFaults.Any)
            {
                Console.Error.WriteLine($"  B/IP fault: {ipFaults}");
            }

            if (sim.DeviceFaults is { IAmMaxApdu: not null } or { IAmSegmentation: not null })
            {
                Console.Error.WriteLine($"  I-Am fault: Max_APDU {sim.DeviceFaults.IAmMaxApdu?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "real"}, segmentation {(sim.DeviceFaults.IAmSegmentation is { } x ? BacnetNames.Of(x) : "real")}");
            }

            Console.Error.WriteLine("Press Ctrl+C to stop.");
            var last = -1L;
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    await Task.Delay(TimeSpan.FromSeconds(10), stop.Token);
                    if (sim.RequestsReceived != last)
                    {
                        last = sim.RequestsReceived;
                        Console.Error.WriteLine($"{DateTime.Now:HH:mm:ss} {sim.RequestsReceived} requests, {sim.FaultsInjected} faults injected, {sim.CovSubscriptionCount} COV subscriptions, {sim.CovNotificationsSent} notifications sent");
                    }
                }
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
            }

            Console.WriteLine($"Served {sim.RequestsReceived} requests, injected {sim.FaultsInjected} faults, sent {sim.CovNotificationsSent} COV notifications.");
            return Commands.Ok;
        }));
        return cmd;
    }

    private static string? Join(string? a, string[]? more)
    {
        var all = new[] { a }.Concat(more ?? []).Where(x => !string.IsNullOrWhiteSpace(x)).ToList();
        return all.Count == 0 ? null : string.Join(' ', all);
    }
}
