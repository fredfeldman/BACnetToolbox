using System.CommandLine;
using System.Globalization;
using System.Net.Sockets;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Application;
using BACnetToolbox.Protocol.Encoding;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;

namespace BACnetToolbox.Cli;

internal static class Commands
{
    public const int Ok = 0;
    public const int DeviceError = 1;
    public const int NoResponse = 2;
    public const int UsageError = 3;
    public const int InternalError = 4;
    public const int Cancelled = 130;

    private static readonly Argument<uint> DeviceArg = new("device") { Description = "Device instance number." };
    private static readonly Argument<string> ObjectArg = new("object") { Description = "Object, e.g. analog-value:1, av:1 or 2:1." };
    private static readonly Argument<string> PropertyArg = new("property") { Description = "Property, e.g. present-value, pv or 85." };
    private static readonly Option<uint?> IndexOpt = new("--index") { Description = "Array index (0 = array size)." };

    public static RootCommand Build()
    {
        var root = new RootCommand(
            "BACnet Tool Box command line: a BACnet client over B/IP, B/IPv6, MS/TP and BACnet/SC (discover, read, write, files, "
            + "backup, COV, alarms, time sync, who-has, create and delete objects, text messages, you-are, read-range), device simulators and emulation, compliance tests, test sequences and soak runs, inventories, "
            + "BBMD audits, and passive B/IP and MS/TP capture analysis, plus a frame decoder, calculators, a wiring guide and an "
            + "integration API for scripts and other software (serve) and AI assistants (mcp). "
            + "Nothing is written to a device without an explicit option. Exit codes: 0 ok, 1 device error or a failed check, "
            + "2 no response, 3 usage, file or network problem, 4 a bug in bactb, 130 cancelled (Ctrl+C).");
        foreach (var ip in new[] { Discover(), Read(), Write() })
        {
            foreach (var o in Connection.Global)
            {
                ip.Add(o);
            }

            root.Add(ip);
        }

        root.Add(SimCommand.Build());
        foreach (var c in EmulationCommands.Build())
        {
            root.Add(c);
        }
        root.Add(Decode());
        root.Add(MstpCommands.Build());
        root.Add(IpCommands.Build());
        root.Add(IpCommands.BbmdAudit());
        root.Add(ExtcapCommand.Build());
        root.Add(ScCommands.Build());
        foreach (var c in TestCommands.Build())
        {
            root.Add(c);
        }

        foreach (var c in ProjectCommands.Build())
        {
            root.Add(c);
        }

        root.Add(ServeCommand.Build());
        root.Add(McpCommand.Build());
        root.Add(CovCommand.Build());
        root.Add(CovCommand.BuildMultiple());
        root.Add(AlarmCommands.Build());
        root.Add(AuditCommands.Build());

        foreach (var c in FileCommands.Build())
        {
            root.Add(c);
        }

        foreach (var c in ManageCommands.Build())
        {
            root.Add(c);
        }

        foreach (var c in ToolCommands.Build())
        {
            root.Add(c);
        }

        return root;
    }

    // ---- discover ------------------------------------------------------------------------------

    private static Command Discover()
    {
        var low = new Option<uint?>("--low") { Description = "Lowest device instance." };
        var high = new Option<uint?>("--high") { Description = "Highest device instance." };
        var wait = new Option<double>("--wait", "-w") { Description = "Seconds to listen for I-Am.", DefaultValueFactory = _ => 3 };
        var network = new Option<ushort?>("--network") { Description = "Send Who-Is to this remote network only (default: global broadcast)." };
        var details = new Option<bool>("--details", "-d") { Description = "Also read name, vendor, model and firmware from each device." };
        var cmd = new Command("discover", "Send Who-Is and list the devices that answer.") { low, high, wait, network, details };
        cmd.SetAction((p, ct) => RunAsync(async () =>
        {
            if (p.GetValue(low) is null != p.GetValue(high) is null)
            {
                throw new FormatException("Give both --low and --high, or neither.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var destination = p.GetValue(network) is { } net ? BacnetAddress.RemoteBroadcast(net) : null;
            var found = await client.WhoIsAsync(p.GetValue(low), p.GetValue(high), TimeSpan.FromSeconds(p.GetValue(wait)), destination, ct);
            if (found.Count == 0)
            {
                Console.Error.WriteLine("No devices answered.");
                return NoResponse;
            }

            var rows = new List<IReadOnlyList<string>>();
            using var gate = new SemaphoreSlim(4);
            var detailTasks = found.Select(async d =>
            {
                if (!p.GetValue(details))
                {
                    return (IReadOnlyList<string>)[];
                }

                await gate.WaitAsync(ct);
                try
                {
                    return await ReadDetailsAsync(client, d, ct);
                }
                finally
                {
                    gate.Release();
                }
            }).ToList();

            for (var i = 0; i < found.Count; i++)
            {
                var d = found[i];
                var row = new List<string>
                {
                    d.Instance.ToString(CultureInfo.InvariantCulture),
                    d.Address.ToString(),
                    d.IAm.VendorId.ToString(CultureInfo.InvariantCulture),
                    d.IAm.MaxApduLengthAccepted.ToString(CultureInfo.InvariantCulture),
                    BacnetNames.Of(d.IAm.Segmentation),
                };
                row.AddRange(await detailTasks[i]);
                rows.Add(row);
            }

            string[] headers = p.GetValue(details)
                ? ["Instance", "Address", "Vendor", "MaxAPDU", "Segmentation", "Name", "Vendor name", "Model", "Firmware", "Rev"]
                : ["Instance", "Address", "Vendor", "MaxAPDU", "Segmentation"];
            Formatting.Table(Console.Out, headers, rows);
            Console.Error.WriteLine($"{found.Count} device(s).");
            return Ok;
        }));
        return cmd;
    }

    private static readonly PropertyIdentifier[] DetailProperties =
    [
        PropertyIdentifier.ObjectName, PropertyIdentifier.VendorName, PropertyIdentifier.ModelName,
        PropertyIdentifier.FirmwareRevision, PropertyIdentifier.ProtocolRevision,
    ];

    /// <summary>Name, vendor, model, firmware and revision: one ReadPropertyMultiple, or one ReadProperty each if RPM is not supported.</summary>
    private static async Task<IReadOnlyList<string>> ReadDetailsAsync(BacnetClient client, DiscoveredDevice d, CancellationToken ct)
    {
        var dev = d.IAm.Device;
        try
        {
            var ack = await client.ReadPropertyMultipleAsync(d.Address, [new ReadAccessSpecification(dev, [.. DetailProperties.Select(x => new PropertyReference(x))])], ct);
            var results = ack.Results.SelectMany(r => r.Results).ToList();
            return [.. DetailProperties.Select(prop => results.FirstOrDefault(r => r.Property == prop) is { Value: [var v, ..] } ? Plain(v) : "?")];
        }
        catch (Exception ex) when (ex is BacnetServiceException or TimeoutException or InvalidOperationException)
        {
            var list = new List<string>();
            foreach (var prop in DetailProperties)
            {
                try
                {
                    var v = await client.ReadPropertyAsync(d.Address, dev, prop, null, ct);
                    list.Add(v.Count > 0 ? Plain(v[0]) : "");
                }
                catch (Exception inner) when (inner is BacnetServiceException or TimeoutException)
                {
                    list.Add("?");
                }
            }

            return list;
        }
    }

    private static string Plain(BacnetValue v) => v is BacnetValue.CharacterStringValue s ? s.Value.Value : v.ToString();

    // ---- read / write --------------------------------------------------------------------------

    private static Command Read()
    {
        var cmd = new Command("read", "Read a property (ReadProperty; Object_List falls back to indexed reads).")
        {
            DeviceArg, ObjectArg, PropertyArg, IndexOpt, Connection.Address, Connection.Dnet, Connection.Dadr,
        };
        cmd.SetAction((p, ct) => RunAsync(async () =>
        {
            var obj = BacnetParse.ParseObject(p.GetValue(ObjectArg)!);
            var prop = BacnetParse.ParseProperty(p.GetValue(PropertyArg)!);
            var index = p.GetValue(IndexOpt);
            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(DeviceArg), ct);
            var values = prop == PropertyIdentifier.ObjectList && index is null
                ? await client.ReadArrayAsync(address, obj, prop, new Progress<(int Done, int Total)>(x => Console.Error.Write($"\rreading {x.Done}/{x.Total}")), ct)
                : await client.ReadPropertyAsync(address, obj, prop, index, ct);
            foreach (var line in BacnetText.FormatProperty(obj, prop, index, values))
            {
                Console.WriteLine(line);
            }

            return Ok;
        }));
        return cmd;
    }

    private static Command Write()
    {
        var value = new Argument<string>("value") { Description = "Value to write; 'null' relinquishes a commandable priority." };
        var priority = new Option<byte?>("--priority") { Description = "Command priority 1–16." };
        var type = new Option<string?>("--type", "-t") { Description = $"Value type: {string.Join(", ", BacnetParse.ValueTypes)}. Default follows the object type." };
        var cmd = new Command("write", "Write a property (WriteProperty).")
        {
            DeviceArg, ObjectArg, PropertyArg, value, priority, type, IndexOpt, Connection.Address, Connection.Dnet, Connection.Dadr,
        };
        cmd.SetAction((p, ct) => RunAsync(async () =>
        {
            var obj = BacnetParse.ParseObject(p.GetValue(ObjectArg)!);
            var prop = BacnetParse.ParseProperty(p.GetValue(PropertyArg)!);
            var v = BacnetParse.ParseValue(p.GetValue(value)!, p.GetValue(type), obj, prop);
            if (p.GetValue(priority) is { } pr and (< 1 or > 16))
            {
                throw new FormatException($"Priority {pr} is outside 1–16.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var address = await Connection.ResolveAsync(client, p, p.GetValue(DeviceArg), ct);
            await client.WritePropertyAsync(address, obj, prop, [v], p.GetValue(priority), p.GetValue(IndexOpt), ct);
            Console.WriteLine($"OK: {obj} {BacnetNames.Of(prop)} = {v}{(p.GetValue(priority) is { } x ? $" @ priority {x}" : "")}");
            return Ok;
        }));
        return cmd;
    }

    // ---- decode --------------------------------------------------------------------------------

    private static Command Decode()
    {
        var hex = new Argument<string[]>("hex") { Description = "Frame octets in hex (spaces allowed): MS/TP (55 FF …), BVLC (81 …), NPDU (01 …) or a bare APDU." };
        var cmd = new Command("decode", "Decode a captured MS/TP frame, B/IP frame, NPDU or APDU layer by layer.") { hex };
        cmd.SetAction(p =>
        {
            byte[] data;
            try
            {
                data = FrameDecoder.ParseHex(string.Join(" ", p.GetValue(hex)!));
            }
            catch (FormatException)
            {
                Console.Error.WriteLine("Not valid hex.");
                return UsageError;
            }

            return DecodeFrame(data, Console.Out) ? Ok : DeviceError;
        });
        return cmd;
    }

    /// <summary>Print every layer that decodes; returns false at the first layer that does not.</summary>
    public static bool DecodeFrame(byte[] data, TextWriter o)
    {
        var decode = FrameDecoder.Decode(data);
        o.Write(decode.ToText());
        return decode.Complete;
    }

    // ---- error handling ------------------------------------------------------------------------

    internal static async Task<int> RunAsync(Func<Task<int>> body)
    {
        try
        {
            return await body();
        }
        catch (Exception ex)
        {
            return Fail(ex);
        }
    }

    /// <summary>
    /// Print what went wrong as one message (no stack trace) and pick the exit code: 1 device error, 2 no response,
    /// 3 usage, file or network problem, 4 a bug in bactb, 130 cancelled with Ctrl+C. Set BACTB_DEBUG=1 for the
    /// stack trace.
    /// </summary>
    internal static int Fail(Exception ex)
    {
        if (Environment.GetEnvironmentVariable("BACTB_DEBUG") == "1")
        {
            Console.Error.WriteLine(ex);
        }

        switch (ex)
        {
            case BacnetServiceException:
                Console.Error.WriteLine($"Device answered: {ex.Message}");
                return DeviceError;
            case TimeoutException or BACnetToolbox.Transport.Sc.ScNoHubException:
                Console.Error.WriteLine(ex.Message);
                return NoResponse;
            case System.Security.Cryptography.CryptographicException:
                Console.Error.WriteLine($"Certificate: {ex.Message} (wrong file, or wrong password: --sc-cert-password / BACTB_SC_CERT_PASSWORD).");
                return UsageError;
            case SocketException { SocketErrorCode: SocketError.AddressAlreadyInUse }:
                Console.Error.WriteLine("The UDP port is in use by another program. Try --port 0, or close the other program.");
                return UsageError;
            case System.Text.Json.JsonException:
                Console.Error.WriteLine($"The file is not valid JSON: {ex.Message}");
                return UsageError;
            case FormatException or ArgumentException or InvalidOperationException or SocketException or IOException or InvalidDataException
                or UnauthorizedAccessException or System.Security.Authentication.AuthenticationException or NotSupportedException:
                Console.Error.WriteLine(ex.Message);
                return UsageError;
            case OperationCanceledException:
                Console.Error.WriteLine("Cancelled.");
                return Cancelled;
            default:
                Console.Error.WriteLine($"Unexpected error ({ex.GetType().Name}): {ex.Message}");
                Console.Error.WriteLine("This is a bug in bactb. Run again with BACTB_DEBUG=1 for the details to report.");
                return InternalError;
        }
    }
}
