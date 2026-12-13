using System.CommandLine;
using System.Globalization;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Project.Model;

namespace BACnetToolbox.Cli;

/// <summary>Device inventory, network map and project files [PLAN §3.11].</summary>
internal static class ProjectCommands
{
    private static readonly Option<string?> CsvOut = new("--csv") { Description = "Write the device inventory as CSV (UTF-8, opens in Excel)." };
    private static readonly Option<string?> XlsxOut = new("--xlsx") { Description = "Write the device inventory as an Excel workbook." };
    private static readonly Option<string?> SvgOut = new("--svg") { Description = "Draw the network map (networks, routers, devices) as SVG." };

    public static IEnumerable<Command> Build()
    {
        yield return Inventory();
        yield return ProjectCommand();
    }

    private static Command Inventory()
    {
        var low = new Option<uint?>("--low") { Description = "Lowest device instance." };
        var high = new Option<uint?>("--high") { Description = "Highest device instance." };
        var wait = new Option<double>("--wait", "-w") { Description = "Seconds to listen for I-Am and I-Am-Router-To-Network.", DefaultValueFactory = _ => 3 };
        var project = new Option<string?>("--project") { Description = $"Save what was found as the site of this project file ({ToolboxProject.Extension}); an existing project keeps its other settings." };
        var objects = new Option<bool>("--objects") { Description = "Also read each device's Object_List and object names into the project (slower)." };
        var cmd = new Command("inventory", "Find every device and router (Who-Is, Who-Is-Router-To-Network), read each device's name, vendor, model, firmware, versions, location and object count, and write an inventory and a network map. Read-only.")
        {
            low, high, wait, CsvOut, XlsxOut, SvgOut, project, objects,
        };
        foreach (var o in Connection.Global)
        {
            cmd.Add(o);
        }

        cmd.SetAction((p, ct) => Commands.RunAsync(async () =>
        {
            if (p.GetValue(low) is null != p.GetValue(high) is null)
            {
                throw new FormatException("Give both --low and --high, or neither.");
            }

            await using var client = await Connection.OpenAsync(p, ct);
            var listen = TimeSpan.FromSeconds(p.GetValue(wait));
            var routersTask = NetworkDiscovery.FindRoutersAsync(client.Network, listen, ct);
            var found = await client.WhoIsAsync(p.GetValue(low), p.GetValue(high), listen, null, ct);
            var routers = await routersTask;
            if (found.Count == 0 && routers.Count == 0)
            {
                Console.Error.WriteLine("No devices answered.");
                return Commands.NoResponse;
            }

            Console.Error.WriteLine($"{found.Count} device(s), {routers.Count} router(s). Reading device details…");
            var explorer = new DeviceExplorer(client);
            var devices = await DeviceInventory.ReadAllAsync(explorer, found, cancellationToken: ct);
            if (p.GetValue(objects))
            {
                foreach (var d in devices.Where(d => d.Problem.Length == 0))
                {
                    try
                    {
                        var list = await explorer.ReadObjectListAsync(d.ToAddress(), new Protocol.ObjectIdentifier(Protocol.ObjectType.Device, d.Instance), null, ct);
                        var names = await explorer.ReadObjectNamesAsync(d.ToAddress(), list, null, ct);
                        d.Objects = [.. names.Select(n => new SiteObject { Id = Engine.Emulation.ProfileValue.FormatObject(n.Id), Name = n.Name ?? "" })];
                        d.ObjectCount = list.Count;
                    }
                    catch (Exception ex) when (ex is TimeoutException or Engine.Application.BacnetServiceException)
                    {
                        d.Problem = $"objects: {ex.Message}";
                    }
                }
            }

            var site = new SiteSnapshot { Taken = DateTimeOffset.Now, Devices = devices, Routers = [.. routers.Select(KnownRouter.From)] };
            Formatting.Table(Console.Out, ["Instance", "Name", "Address", "Vendor", "Model", "Firmware", "Objects", "Problem"],
                [.. devices.Select(d => (IReadOnlyList<string>)[d.Instance.ToString(CultureInfo.InvariantCulture), d.Name, d.Address, d.VendorName.Length > 0 ? d.VendorName : d.VendorId.ToString(CultureInfo.InvariantCulture), d.Model, d.Firmware, d.ObjectCount?.ToString(CultureInfo.InvariantCulture) ?? "", d.Problem])]);
            foreach (var r in site.Routers)
            {
                Console.Out.WriteLine($"Router {r.Address} to networks {string.Join(", ", r.Networks)}");
            }

            Write(p, site, "BACnet site");
            if (p.GetValue(project) is { } path)
            {
                var proj = File.Exists(path) ? ToolboxProject.Load(path) : new ToolboxProject { Name = Path.GetFileNameWithoutExtension(path) };
                proj.Site = site;
                proj.Save(path);
                Console.Error.WriteLine($"Site saved in {path}.");
            }

            return Commands.Ok;
        }));
        return cmd;
    }

    private static void Write(ParseResult p, SiteSnapshot site, string title)
    {
        if (p.GetValue(CsvOut) is { } csv)
        {
            DeviceInventory.WriteCsv(csv, site.Devices);
            Console.Error.WriteLine($"Inventory written to {csv}.");
        }

        if (p.GetValue(XlsxOut) is { } xlsx)
        {
            DeviceInventory.WriteXlsx(xlsx, site.Devices);
            Console.Error.WriteLine($"Inventory written to {xlsx}.");
        }

        if (p.GetValue(SvgOut) is { } svg)
        {
            File.WriteAllText(svg, NetworkMap.ToSvg(NetworkMap.Layout(site, title)));
            Console.Error.WriteLine($"Network map written to {svg}.");
        }
    }

    private static Command ProjectCommand()
    {
        var file = new Argument<string>("file") { Description = $"A project file ({ToolboxProject.Extension})." };
        var show = new Command("show", "Summarize a project: connection, site, watch list, simulator and saved sequences.") { file };
        show.SetAction(p =>
        {
            var proj = ToolboxProject.Load(p.GetValue(file)!);
            var o = Console.Out;
            o.WriteLine($"Project {proj.Name}" + (proj.Saved is { } s ? $", saved {s:yyyy-MM-dd HH:mm}" : ""));
            if (proj.Notes.Length > 0)
            {
                o.WriteLine($"  Notes: {proj.Notes}");
            }

            var c = proj.Connection;
            o.WriteLine($"  Connection: {c.Datalink}" + (c.Datalink == "B/IP" ? $" on {(c.Interface.Length > 0 ? c.Interface : "all interfaces")}, port {c.Port}" + (c.Bbmd.Length > 0 ? $", BBMD {c.Bbmd}" : "") : $", hub {proj.Sc.PrimaryHub}"));
            o.WriteLine($"  Site: {proj.Site.Devices.Count} device(s), {proj.Site.Routers.Count} router(s)" + (proj.Site.Taken is { } t ? $", found {t:yyyy-MM-dd HH:mm}" : ""));
            foreach (var d in proj.Site.Devices)
            {
                o.WriteLine($"    {d.Instance,8}  {d.Name,-30} {d.Address}" + (d.Problem.Length > 0 ? $"  ({d.Problem})" : ""));
            }

            o.WriteLine($"  Watch list: {proj.Watch.Count} item(s)");
            foreach (var w in proj.Watch)
            {
                o.WriteLine($"    device {w.Device} {w.Object} {w.Name}");
            }

            o.WriteLine($"  Simulator: device {proj.Simulator.Instance} \"{proj.Simulator.DeviceName}\"" + (proj.Simulator.ProfilePath.Length > 0 ? $" from {proj.Simulator.ProfilePath}" : proj.Simulator.ObjectCounts.Length > 0 ? $" with {proj.Simulator.ObjectCounts}" : ""));
            o.WriteLine($"  Sequences: {proj.Testing.Sequences.Count}" + (proj.Testing.Sequences.Count > 0 ? ": " + string.Join(", ", proj.Testing.Sequences.Select(q => q.Name)) : ""));
            if (proj.Mstp.SerialPort.Length > 0 || proj.Mstp.AgentAddress.Length > 0)
            {
                o.WriteLine($"  MS/TP: " + string.Join(", ", new[] { proj.Mstp.SerialPort, proj.Mstp.AgentAddress.Length > 0 ? "agent " + proj.Mstp.AgentAddress : "" }.Where(x => x.Length > 0)) + $" at {proj.Mstp.BaudRate} baud");
            }

            return Commands.Ok;
        });

        var export = new Command("export", "Write the inventory and network map of a project's saved site, without touching the network.") { file, CsvOut, XlsxOut, SvgOut };
        export.SetAction(p =>
        {
            var proj = ToolboxProject.Load(p.GetValue(file)!);
            if (p.GetValue(CsvOut) is null && p.GetValue(XlsxOut) is null && p.GetValue(SvgOut) is null)
            {
                Console.Error.WriteLine("Give --csv, --xlsx and/or --svg.");
                return Commands.UsageError;
            }

            Write(p, proj.Site, proj.Name.Length > 0 ? proj.Name : "BACnet site");
            return Commands.Ok;
        });

        return new Command("project", $"Project files ({ToolboxProject.Extension}): the app saves connections, the discovered site, the watch list, the simulator setup and test sequences in them; never passwords or keys.") { show, export };
    }
}
