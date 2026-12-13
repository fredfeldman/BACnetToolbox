using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Xml.Linq;
using BACnetToolbox.Datalink.Bip;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Engine.Network;
using BACnetToolbox.Project.Capture;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Project.Model;
using BACnetToolbox.Protocol;
using BACnetToolbox.Protocol.Network;
using BACnetToolbox.Protocol.Services;
using BACnetToolbox.Transport.Bip;

namespace BACnetToolbox.Integration.Tests;

/// <summary>Project files, the device inventory, the network map and the rolling traffic log [PLAN §3.11].</summary>
public sealed class ProjectFileTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "bactb-proj-" + Guid.NewGuid().ToString("N"));

    public ProjectFileTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private ToolboxProject Sample()
    {
        var p = new ToolboxProject { Name = "Plant room", Notes = "AHU trunk → router 2" };
        p.Connection.Interface = "192.168.1.10";
        p.Connection.Bbmd = "10.0.0.1";
        p.Connection.Datalink = "MS/TP";
        p.Connection.MstpLine = "agent:pi-mstp.local";
        p.Connection.MstpMac = "5";
        p.Connection.MstpRole = "Master";
        p.Sc.CertificatePath = Path.Combine(_dir, "certs", "node.pfx");
        p.Sc.CaPath = @"C:\elsewhere\ca.pem";
        p.Mstp.SerialPort = "COM3";
        p.Mstp.AgentFingerprint = "AB:CD";
        p.Watch.Add(new WatchItem { Device = 1001, Object = "analog-value:1", Name = "Supply temp", Lifetime = 300 });
        p.Watch.Add(new WatchItem { Device = 1001, Object = "analog-output:1", Name = "Slot 8", Property = "priority-array", Index = 8, Increment = 0.5f });
        p.Simulator.ObjectCounts = "ai:2";
        p.Simulator.OnMstp = true;
        p.Simulator.MstpLine = "pipe:bus1";
        p.Simulator.MstpMac = "130";
        p.Simulator.MstpRole = "Slave";
        p.Testing.Sequences.Add(new SavedSequence { Name = "smoke", Path = Path.Combine(_dir, "seq", "smoke.yaml"), Text = "steps: []" });
        p.Site.Routers.Add(KnownRouter.From(new RouterInfo(BipAddress.Parse("192.168.1.2:47808").ToMac(), [2, 3])));
        p.Site.Devices.Add(SiteDevice.From(new DiscoveredDevice(BacnetAddress.Ip(BipAddress.Parse("192.168.1.20:47808")),
            new IAm(new ObjectIdentifier(ObjectType.Device, 1001), 1476, Segmentation.SegmentedBoth, 999)), "AHU-1"));
        p.Site.Devices.Add(SiteDevice.From(new DiscoveredDevice(new BacnetAddress(BipAddress.Parse("192.168.1.2:47808").ToMac(), new NetworkAddress(2, [7])),
            new IAm(new ObjectIdentifier(ObjectType.Device, 2007), 480, Segmentation.NoSegmentation, 5))));
        p.Site.Devices[1].Problem = "no answer";
        return p;
    }

    [Fact]
    public void Round_trips_with_paths_relative_to_the_project()
    {
        var path = Path.Combine(_dir, "site" + ToolboxProject.Extension);
        var original = Sample();
        original.Save(path);

        var json = File.ReadAllText(path);
        Assert.Contains("\"certificatePath\": \"certs\\\\node.pfx\"", json, StringComparison.Ordinal); // inside the folder: relative
        Assert.Contains(@"C:\\elsewhere\\ca.pem", json, StringComparison.Ordinal);                 // outside: kept as given
        Assert.Contains("AHU trunk → router 2", json, StringComparison.Ordinal);
        Assert.Equal(Path.Combine(_dir, "certs", "node.pfx"), original.Sc.CertificatePath);      // the caller's copy is untouched
        Assert.NotNull(original.Saved);

        var back = ToolboxProject.Load(path);
        Assert.Equal("Plant room", back.Name);
        Assert.Equal(Path.Combine(_dir, "certs", "node.pfx"), back.Sc.CertificatePath);
        Assert.Equal(Path.Combine(_dir, "seq", "smoke.yaml"), back.Testing.Sequences[0].Path);
        Assert.Equal(@"C:\elsewhere\ca.pem", back.Sc.CaPath);
        Assert.Equal("COM3", back.Mstp.SerialPort);
        Assert.Equal("Supply temp", back.Watch[0].Name);
        Assert.Equal(("", (uint?)null, (float?)null), (back.Watch[0].Property, back.Watch[0].Index, back.Watch[0].Increment));
        Assert.Equal(("priority-array", (uint?)8, (float?)0.5f), (back.Watch[1].Property, back.Watch[1].Index, back.Watch[1].Increment));
        Assert.True(back.Simulator.OnMstp);
        Assert.Equal(("MS/TP", "agent:pi-mstp.local", "5", "Master", "127"), (back.Connection.Datalink, back.Connection.MstpLine, back.Connection.MstpMac, back.Connection.MstpRole, back.Connection.MstpMaxMaster));
        Assert.Equal(("pipe:bus1", "130", "Slave", "38400"), (back.Simulator.MstpLine, back.Simulator.MstpMac, back.Simulator.MstpRole, back.Simulator.MstpBaud));

        // The site comes back as the same addresses and I-Am.
        var local = back.Site.Devices[0].ToDiscovered();
        Assert.Equal(BacnetAddress.Ip(BipAddress.Parse("192.168.1.20:47808")), local.Address);
        Assert.Equal(Segmentation.SegmentedBoth, local.IAm.Segmentation);
        var remote = back.Site.Devices[1].ToDiscovered();
        Assert.Equal(new BacnetAddress(BipAddress.Parse("192.168.1.2:47808").ToMac(), new NetworkAddress(2, [7])), remote.Address);
        Assert.Equal(480u, remote.IAm.MaxApduLengthAccepted);
        Assert.Equal([2, 3], back.Site.Routers[0].ToRouterInfo().Networks);

        // Moving the folder keeps the relative paths working.
        var moved = Path.Combine(_dir, "moved");
        Directory.CreateDirectory(moved);
        File.Copy(path, Path.Combine(moved, "site.bactbproj"));
        Assert.Equal(Path.Combine(moved, "certs", "node.pfx"), ToolboxProject.Load(Path.Combine(moved, "site.bactbproj")).Sc.CertificatePath);
    }

    [Fact]
    public void Never_holds_secrets()
    {
        // No property anywhere in the model can carry a password, token, API key or private key.
        var seen = new HashSet<Type>();
        void Walk(Type t)
        {
            if (!seen.Add(t) || t.Namespace != typeof(ToolboxProject).Namespace)
            {
                return;
            }

            foreach (var prop in t.GetProperties(BindingFlags.Public | BindingFlags.Instance))
            {
                Assert.DoesNotMatch("(?i)password|token|apikey|secret|privatekey|intercept", prop.Name);
                var pt = prop.PropertyType;
                Walk(pt.IsGenericType ? pt.GetGenericArguments()[0] : pt);
            }
        }

        Walk(typeof(ToolboxProject));

        var p = Sample();
        p.Notes = "-----BEGIN PRIVATE KEY-----\nMIIE...";
        var path = Path.Combine(_dir, "leak.bactbproj");
        Assert.Throws<InvalidOperationException>(() => p.Save(path));
        Assert.False(File.Exists(path));
        Assert.False(File.Exists(path + ".tmp"));
    }

    [Fact]
    public void Refuses_bad_files()
    {
        Assert.Throws<InvalidDataException>(() => ToolboxProject.Parse("not json"));
        Assert.Throws<InvalidDataException>(() => ToolboxProject.Parse("null"));
        Assert.Throws<InvalidDataException>(() => ToolboxProject.Parse("""{ "format": 99 }"""));
        Assert.Equal("x", ToolboxProject.Parse("""{ "name": "x", /* comment */ }""").Name);
    }

    [Fact]
    public void Inventory_csv_and_excel()
    {
        var devices = Sample().Site.Devices;
        devices[0].Description = "Supply, \"main\"";
        devices[0].Location = "=HYPERLINK(\"x\")";

        var csv = new StringWriter();
        DeviceInventory.WriteCsv(csv, devices);
        var lines = csv.ToString().Split(Environment.NewLine);
        Assert.StartsWith("Instance,Name,Address,Network", lines[0], StringComparison.Ordinal);
        Assert.Contains("\"Supply, \"\"main\"\"\"", lines[1], StringComparison.Ordinal);
        Assert.Contains("\"'=HYPERLINK(\"\"x\"\")\"", lines[1], StringComparison.Ordinal); // never a formula
        Assert.Contains("segmented-both", lines[1], StringComparison.Ordinal);
        Assert.Contains(",2,", lines[2], StringComparison.Ordinal);
        Assert.EndsWith("no answer", lines[2], StringComparison.Ordinal);

        var xlsx = Path.Combine(_dir, "inv.xlsx");
        DeviceInventory.WriteXlsx(xlsx, devices);
        using var zip = ZipFile.OpenRead(xlsx);
        Assert.NotNull(zip.GetEntry("[Content_Types].xml"));
        Assert.NotNull(zip.GetEntry("xl/workbook.xml"));
        XNamespace ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
        using var sheetStream = zip.GetEntry("xl/worksheets/sheet1.xml")!.Open();
        var sheet = XDocument.Load(sheetStream);
        var rows = sheet.Descendants(ns + "row").ToList();
        Assert.Equal(3, rows.Count);
        var a2 = rows[1].Elements(ns + "c").First();
        Assert.Equal("A2", (string?)a2.Attribute("r"));
        Assert.Null(a2.Attribute("t"));                       // a number, not text
        Assert.Equal("1001", a2.Element(ns + "v")!.Value);
        Assert.Contains(rows[1].Descendants(ns + "t"), t => t.Value == "Supply, \"main\"");
        Assert.Equal("A1:P3", (string?)sheet.Root!.Element(ns + "autoFilter")!.Attribute("ref"));
        foreach (var e in zip.Entries.Where(e => e.FullName.EndsWith(".xml", StringComparison.Ordinal) || e.FullName.EndsWith(".rels", StringComparison.Ordinal)))
        {
            using var s = e.Open();
            XDocument.Load(s); // every part is well-formed XML
        }

        Assert.Equal("A", DeviceInventory.Column(0));
        Assert.Equal("Z", DeviceInventory.Column(25));
        Assert.Equal("AA", DeviceInventory.Column(26));
        Assert.Equal("AZ", DeviceInventory.Column(51));
    }

    [Fact]
    public void A_new_capture_never_replaces_an_earlier_file()
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, "site.pcapng");
        Assert.Equal(path, PacketLog.FreePath(path));
        File.WriteAllText(path, "earlier");
        Assert.Equal(Path.Combine(_dir, "site (2).pcapng"), PacketLog.FreePath(path));
        File.WriteAllText(Path.Combine(_dir, "site (2).pcapng"), "earlier too");
        Assert.Equal(Path.Combine(_dir, "site (3).pcapng"), PacketLog.FreePath(path));
        Assert.Equal("earlier", File.ReadAllText(path));
    }

    [Fact]
    public void Network_map_layout_and_svg()
    {
        var site = Sample().Site;
        var map = NetworkMap.Layout(site, "Plant room <test>");
        Assert.Equal(3, map.Boxes.Count(b => b.Kind == MapBoxKind.Network));       // this network, 2 and 3
        Assert.Single(map.Boxes, b => b.Kind == MapBoxKind.Router);
        Assert.Single(map.Boxes, b => b.Kind == MapBoxKind.Device && b.Title == "AHU-1");
        Assert.Single(map.Boxes, b => b.Kind == MapBoxKind.DeviceProblem && b.Lines.Contains("no answer"));
        Assert.Equal(3, map.Lines.Count);                                          // router to its own network and to 2 and 3
        Assert.All(map.Boxes, b => Assert.True(b.X + b.Width <= map.Width && b.Y + b.Height <= map.Height));

        var svg = XDocument.Parse(NetworkMap.ToSvg(map));
        Assert.Contains(svg.Descendants(), e => e.Value.Contains("Plant room <test>", StringComparison.Ordinal));
        Assert.Equal(map.Boxes.Count, svg.Descendants(XName.Get("rect", "http://www.w3.org/2000/svg")).Count() - 1);

        var empty = NetworkMap.Layout(new SiteSnapshot(), "empty");
        Assert.Single(empty.Boxes);
    }

    [Fact]
    public void Rolling_log_keeps_the_newest_files()
    {
        var basePath = Path.Combine(_dir, "logs", "trunk.pcapng");
        var packet = new byte[200];
        var t0 = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        using (var log = new RollingPcapNgWriter(basePath, LinkTypes.BacnetMsTp, "COMx", maxBytes: 4096, keepFiles: 3))
        {
            for (var i = 0; i < 100; i++)
            {
                packet[0] = (byte)i;
                log.WritePacket(t0.AddMilliseconds(i), packet);
            }

            Assert.Equal(100, log.Packets);
            Assert.Equal(3, log.Files.Count);
        }

        var files = Directory.GetFiles(Path.Combine(_dir, "logs")).Order().ToList();
        Assert.Equal(3, files.Count);
        Assert.All(files, f => Assert.True(new FileInfo(f).Length <= 4096, f));
        var packets = files.SelectMany(CaptureReader.Read).ToList();
        Assert.Equal(99, packets[^1].Data[0]);                                // the newest packet is kept
        Assert.Equal(Enumerable.Range(100 - packets.Count, packets.Count), packets.Select(p => (int)p.Data[0])); // in order, none lost in between
        var last = int.Parse(Path.GetFileNameWithoutExtension(files[^1])[^4..], System.Globalization.CultureInfo.InvariantCulture);

        // A new run carries on numbering and still keeps three.
        using (var again = new RollingPcapNgWriter(basePath, LinkTypes.BacnetMsTp, "COMx", maxBytes: 4096, keepFiles: 3))
        {
            again.WritePacket(t0, packet);
            Assert.EndsWith($"trunk-{last + 1:0000}.pcapng", again.CurrentPath, StringComparison.Ordinal);
        }

        Assert.Equal(3, Directory.GetFiles(Path.Combine(_dir, "logs")).Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => new RollingPcapNgWriter(basePath, LinkTypes.BacnetMsTp, "x", 100, 3));
    }

    [Fact]
    public async Task Inventory_reads_a_device_and_marks_one_that_does_not_answer()
    {
        var clientPort = LoopbackDevice.FreePort();
        var devicePort = LoopbackDevice.FreePort();
        await using var device = await LoopbackDevice.StartAsync(devicePort, new IPEndPoint(IPAddress.Loopback, clientPort), objectCount: 5);
        var bip = await BipPort.OpenAsync(new BipPortOptions { LocalAddress = IPAddress.Loopback, Port = clientPort, BroadcastEndPoint = new IPEndPoint(IPAddress.Loopback, devicePort) });
        await using var client = new BacnetClient(new NetworkLayer(bip), new ClientOptions { ApduTimeout = TimeSpan.FromMilliseconds(400), Retries = 0 });
        var found = await client.ResolveAsync(1001, TimeSpan.FromSeconds(2));
        var silent = new DiscoveredDevice(BacnetAddress.Ip(BipAddress.From(new IPEndPoint(IPAddress.Loopback, LoopbackDevice.FreePort()))),
            new IAm(new ObjectIdentifier(ObjectType.Device, 1002), 1476, Segmentation.NoSegmentation, 999));

        var rows = await DeviceInventory.ReadAllAsync(new DeviceExplorer(client), [silent, found]);
        Assert.Equal([1001u, 1002u], rows.Select(r => r.Instance));
        Assert.Equal("Loopback device", rows[0].Name);
        Assert.Equal(1 + 5 + 2, rows[0].ObjectCount);
        Assert.Equal("", rows[0].Problem);
        Assert.Equal("no answer", rows[1].Problem);
    }

    [Fact]
    public async Task Cli_project_show_and_export()
    {
        var path = Path.Combine(_dir, "site.bactbproj");
        Sample().Save(path);
        var svg = Path.Combine(_dir, "map.svg");
        var xlsx = Path.Combine(_dir, "inv.xlsx");

        var (exit, output, err) = await RunAsync("project", "show", path);
        Assert.True(exit == 0, output + err);
        Assert.Contains("Project Plant room", output, StringComparison.Ordinal);
        Assert.Contains("Site: 2 device(s), 1 router(s)", output, StringComparison.Ordinal);
        Assert.Contains("device 1001 analog-value:1 Supply temp", output, StringComparison.Ordinal);

        (exit, output, err) = await RunAsync("project", "export", path, "--svg", svg, "--xlsx", xlsx);
        Assert.True(exit == 0, output + err);
        XDocument.Load(svg);
        Assert.True(new FileInfo(xlsx).Length > 0);

        (exit, _, _) = await RunAsync("project", "export", path);
        Assert.Equal(3, exit);
    }

    private static async Task<(int Exit, string Out, string Err)> RunAsync(params string[] args)
    {
        var psi = new ProcessStartInfo("dotnet") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        psi.StandardOutputEncoding = System.Text.Encoding.UTF8;
        psi.StandardErrorEncoding = System.Text.Encoding.UTF8;
        psi.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "bactb.dll"));
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        using var process = Process.Start(psi)!;
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(60));
        return (process.ExitCode, await stdout, await stderr);
    }
}
