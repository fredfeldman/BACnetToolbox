using System.Globalization;
using System.IO;
using BACnetToolbox.Engine.Application;
using BACnetToolbox.Engine.Emulation;
using BACnetToolbox.Engine.Explorer;
using BACnetToolbox.Project.Export;
using BACnetToolbox.Project.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>
/// Project files and exports [PLAN §3.11]: save and open the settings of every tab, the discovered site, the COV
/// watch list, the simulator setup and the test sequence; export the device inventory (CSV, Excel) and the
/// network map (SVG, PNG). Passwords, tokens, API keys and "accept intercepted TLS" are never saved.
/// </summary>
public sealed partial class MainViewModel
{
    private const string ProjectFilter = "BACnet Tool Box projects (*.bactbproj)|*.bactbproj|All files (*.*)|*.*";

    /// <summary>What was read about each device (inventory details), kept with the project.</summary>
    private readonly Dictionary<uint, SiteDevice> _siteDetails = [];
    private List<SavedSequence> _savedSequences = [];
    private DateTimeOffset? _siteTaken;

    /// <summary>The project as last opened, saved or started, to tell whether closing would lose changes.</summary>
    private string _savedState = "";

    /// <summary>File dialogs, set by the window: (title or file name, filter) → path or null.</summary>
    public Func<string, string, string?> PickOpenProjectFile { get; set; } = (_, _) => null;

    public Func<string, string, string?> PickSaveProjectFile { get; set; } = (_, _) => null;

    /// <summary>Draws the network map to a PNG file (WPF does the drawing, so the window supplies it).</summary>
    public Action<MapLayout, string> RenderMapPng { get; set; } = (_, _) => { };

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(WindowTitle))]
    private string _projectPath = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(WindowTitle))]
    private string _projectName = "";

    [ObservableProperty]
    private string _projectNotes = "";

    public string WindowTitle => ProjectName.Length > 0 ? $"{ProjectName} — BACnet Tool Box" : "BACnet Tool Box";

    public DeviceNode? FindDevice(uint instance) => _devices.GetValueOrDefault(instance);

    partial void OnIsConnectedChanged(bool value) => Cov.ConnectionChanged();

    // ---- capture and apply ---------------------------------------------------------------------

    /// <summary>Everything the project file holds, as the window shows it now.</summary>
    public ToolboxProject CaptureProject()
    {
        var p = new ToolboxProject
        {
            Name = ProjectName,
            Notes = ProjectNotes,
            Connection = new ConnectionSettings
            {
                Datalink = Datalink,
                Interface = SelectedInterface.Address.Equals(System.Net.IPAddress.Any) ? "" : SelectedInterface.Address.ToString(),
                Port = Port,
                Bbmd = Bbmd,
                MstpLine = MstpLine,
                MstpBaud = MstpBaud,
                MstpMac = MstpMac,
                MstpMaxMaster = MstpMaxMaster,
                MstpRole = MstpRole,
                WhoIsLow = WhoIsLow,
                WhoIsHigh = WhoIsHigh,
                DiscoverSeconds = DiscoverSeconds,
                ConfirmWrites = ConfirmWrites,
            },
            Sc = new ScSettings
            {
                PrimaryHub = Sc.PrimaryHub == "wss://" ? "" : Sc.PrimaryHub,
                FailoverHub = Sc.FailoverHub,
                CertificatePath = Sc.CertificatePath,
                CaPath = Sc.CaPath,
                Vmac = Sc.VmacText,
                Uuid = Sc.UuidText,
                DirectInitiate = Sc.DirectInitiate,
                DirectListen = Sc.DirectListen,
                DirectUris = Sc.DirectUris,
            },
            Mstp = new MstpSettings
            {
                SerialPort = Mstp.SerialPort ?? "",
                BaudRate = Mstp.BaudRate,
                AgentAddress = Mstp.AgentAddress,
                AgentFingerprint = Mstp.AgentFingerprint,
                SavePath = Mstp.SavePath,
                RotateMegabytes = Mstp.RotateMegabytes,
                KeepFiles = Mstp.KeepFiles,
            },
            IpCapture = new IpCaptureSettings
            {
                CaptureDevice = Analyzer.CaptureDevice?.Name ?? "",
                CaptureFilter = Analyzer.CaptureFilter,
                SnifferUrl = Analyzer.SnifferUrl,
                SavePath = Analyzer.SavePath,
                RotateMegabytes = Analyzer.RotateMegabytes,
                KeepFiles = Analyzer.KeepFiles,
            },
            Site = CaptureSite(),
            Watch = [.. Cov.Rows.Select(r => new WatchItem
            {
                Device = r.Watch.DeviceId.Instance,
                Object = ProfileValue.FormatObject(r.Watch.Object),
                Name = r.Object,
                Lifetime = r.Watch.LifetimeSeconds,
                Confirmed = r.Watch.Confirmed,
                Property = r.Watch.Property is { } p ? Protocol.BacnetNames.Of(p.Property) : "",
                Index = r.Watch.Property?.ArrayIndex,
                Increment = r.Watch.Increment,
            }).Concat(Cov.PendingWatch)],
            Simulator = new SimulatorSettings
            {
                Instance = Simulator.Instance,
                DeviceName = Simulator.DeviceName,
                ObjectCounts = Simulator.ObjectCounts,
                ProfilePath = Simulator.ProfilePath,
                Port = Simulator.Port,
                OnMstp = Simulator.OnMstp,
                MstpLine = Simulator.MstpLine.Trim(),
                MstpBaud = Simulator.MstpBaud,
                MstpMac = Simulator.MstpMac,
                MstpMaxMaster = Simulator.MstpMaxMaster,
                MstpRole = Simulator.MstpRole,
            },
            Testing = new TestSettings
            {
                TestObject = Testing.TestObject,
                MaxObjects = Testing.MaxObjects,
                WaitSeconds = Testing.WaitSeconds,
                PicsPath = Testing.PicsPath,
                EdePath = Testing.EdePath,
                Sequences = UpsertCurrentSequence(),
                Soak = new SoakSettings
                {
                    Duration = Testing.SoakDuration,
                    Interval = Testing.SoakInterval,
                    Points = Testing.SoakPoints,
                    Cov = Testing.SoakCov,
                    MinSuccess = Testing.SoakMinSuccess,
                },
            },
        };
        return p;
    }

    private List<SavedSequence> UpsertCurrentSequence()
    {
        var name = Testing.SequencePath.Length > 0 ? Path.GetFileNameWithoutExtension(Testing.SequencePath) : "Sequence";
        var list = _savedSequences.Where(s => s.Name != name).ToList();
        list.Insert(0, new SavedSequence { Name = name, Path = Testing.SequencePath, Text = Testing.SequenceText, Variables = Testing.SequenceVariables });
        return list;
    }

    /// <summary>The devices and routers in the network map, with any details read for the inventory.</summary>
    public SiteSnapshot CaptureSite()
    {
        var site = new SiteSnapshot { Taken = _siteTaken };
        foreach (var node in _devices.Values.OrderBy(d => d.Device.Instance))
        {
            var row = SiteDevice.From(node.Device, node.Name);
            if (_siteDetails.TryGetValue(node.Device.Instance, out var known))
            {
                row.VendorName = known.VendorName;
                row.Model = known.Model;
                row.Firmware = known.Firmware;
                row.ApplicationVersion = known.ApplicationVersion;
                row.ProtocolRevision = known.ProtocolRevision;
                row.Location = known.Location;
                row.Description = known.Description;
                row.ObjectCount = known.ObjectCount;
                row.Problem = known.Problem;
                row.Objects = known.Objects;
                row.Name = row.Name.Length > 0 ? row.Name : known.Name;
            }

            if (node.ObjectsLoaded)
            {
                row.Objects = [.. node.Children.SelectMany(c => c.Children.Append(c)).OfType<ObjectNode>()
                    .Select(o => new SiteObject { Id = ProfileValue.FormatObject(o.Id), Name = o.Name ?? "" })];
                row.ObjectCount ??= row.Objects.Count;
            }

            site.Devices.Add(row);
        }

        foreach (var r in Networks.OfType<NetworkNode>().SelectMany(n => n.Children).OfType<RouterNode>())
        {
            site.Routers.Add(KnownRouter.From(r.Router));
        }

        return site;
    }

    /// <summary>Put a project's settings into the window. Running captures and the simulator keep their own settings.</summary>
    public void ApplyProject(ToolboxProject p, string path)
    {
        ProjectPath = path;
        ProjectName = p.Name.Length > 0 ? p.Name : Path.GetFileNameWithoutExtension(path);
        ProjectNotes = p.Notes;

        var c = p.Connection;
        Datalink = Datalinks.Contains(c.Datalink) ? c.Datalink : BipLink;
        SelectedInterface = Interfaces.FirstOrDefault(i => c.Interface.Length > 0 && i.Address.ToString() == c.Interface) ?? Interfaces[0];
        if (c.Interface.Length > 0 && SelectedInterface.Address.ToString() != c.Interface)
        {
            Write($"Project: interface {c.Interface} is not on this PC; using all interfaces.");
        }

        Port = c.Port;
        Bbmd = c.Bbmd;
        if (!IsConnected)
        {
            // A saved serial port is kept only if this PC has it; pipes and agents are kept. Nothing is opened until Connect.
            RefreshMstpPorts();
            var line = c.MstpLine.Trim();
            MstpLine = line.Length == 0 || IsPipeLine(line) || IsAgentLine(line) || MstpSerialPorts.Contains(line, StringComparer.OrdinalIgnoreCase) ? line : "";
            if (MstpLine.Length == 0 && line.Length > 0)
            {
                Write($"Project: serial port {line} is not on this PC; pick the MS/TP line again.");
            }

            MstpBaud = c.MstpBaud;
            MstpMac = c.MstpMac;
            MstpMaxMaster = c.MstpMaxMaster;
            MstpRole = MstpClientRoles.Contains(c.MstpRole) ? c.MstpRole : MstpLowImpact;
        }

        WhoIsLow = c.WhoIsLow;
        WhoIsHigh = c.WhoIsHigh;
        DiscoverSeconds = c.DiscoverSeconds;
        ConfirmWrites = c.ConfirmWrites;

        Sc.PrimaryHub = p.Sc.PrimaryHub.Length > 0 ? p.Sc.PrimaryHub : "wss://";
        Sc.FailoverHub = p.Sc.FailoverHub;
        Sc.CertificatePath = p.Sc.CertificatePath;
        Sc.CaPath = p.Sc.CaPath;
        Sc.VmacText = p.Sc.Vmac;
        Sc.UuidText = p.Sc.Uuid;
        Sc.DirectInitiate = p.Sc.DirectInitiate;
        Sc.DirectListen = p.Sc.DirectListen;
        Sc.DirectUris = p.Sc.DirectUris;

        if (!Mstp.IsRunning)
        {
            // A saved serial port is shown only if this PC has it; it is never opened until Listen is pressed.
            Mstp.SerialPort = Mstp.SerialPorts.Contains(p.Mstp.SerialPort) ? p.Mstp.SerialPort : null;
            Mstp.BaudRate = p.Mstp.BaudRate;
            Mstp.AgentAddress = p.Mstp.AgentAddress;
            Mstp.AgentFingerprint = p.Mstp.AgentFingerprint;
            Mstp.SavePath = p.Mstp.SavePath;
            Mstp.RotateMegabytes = p.Mstp.RotateMegabytes;
            Mstp.KeepFiles = p.Mstp.KeepFiles;
        }

        if (!Analyzer.IsRunning)
        {
            Analyzer.CaptureFilter = p.IpCapture.CaptureFilter.Length > 0 ? p.IpCapture.CaptureFilter : Analyzer.CaptureFilter;
            Analyzer.SnifferUrl = p.IpCapture.SnifferUrl;
            Analyzer.SavePath = p.IpCapture.SavePath;
            Analyzer.RotateMegabytes = p.IpCapture.RotateMegabytes;
            Analyzer.KeepFiles = p.IpCapture.KeepFiles;
            if (Analyzer.CaptureDevices.FirstOrDefault(d => d.Name == p.IpCapture.CaptureDevice) is { } dev)
            {
                Analyzer.CaptureDevice = dev;
            }
        }

        if (!Simulator.IsRunning)
        {
            Simulator.Instance = p.Simulator.Instance;
            Simulator.DeviceName = p.Simulator.DeviceName;
            if (p.Simulator.ObjectCounts.Length > 0)
            {
                Simulator.ObjectCounts = p.Simulator.ObjectCounts;
            }

            Simulator.ProfilePath = p.Simulator.ProfilePath;
            Simulator.Port = p.Simulator.Port;
            var s = p.Simulator;
            Simulator.OnMstp = s.OnMstp;

            // A saved serial port is shown only if this PC has it (it is opened only on Start, after a confirmation).
            Simulator.RefreshPorts();
            Simulator.MstpLine = s.MstpLine.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) || Simulator.SerialPorts.Contains(s.MstpLine) ? s.MstpLine : "";
            Simulator.MstpBaud = s.MstpBaud;
            Simulator.MstpMac = s.MstpMac;
            Simulator.MstpMaxMaster = s.MstpMaxMaster;
            Simulator.MstpRole = SimulatorViewModel.MstpRoles.Contains(s.MstpRole) ? s.MstpRole : SimulatorViewModel.RoleMaster;
        }

        var t = p.Testing;
        Testing.TestObject = t.TestObject;
        Testing.MaxObjects = t.MaxObjects;
        Testing.WaitSeconds = t.WaitSeconds;
        Testing.PicsPath = t.PicsPath;
        Testing.EdePath = t.EdePath;
        Testing.SoakDuration = t.Soak.Duration;
        Testing.SoakInterval = t.Soak.Interval;
        Testing.SoakPoints = t.Soak.Points;
        Testing.SoakCov = t.Soak.Cov;
        Testing.SoakMinSuccess = t.Soak.MinSuccess;
        _savedSequences = [.. t.Sequences];
        if (t.Sequences.FirstOrDefault() is { } seq)
        {
            Testing.SequenceText = seq.Text;
            Testing.SequencePath = seq.Path;
            Testing.SequenceVariables = seq.Variables;
        }

        ApplySite(p.Site);
        Cov.PendingWatch = [.. p.Watch];
        Write($"Opened project {ProjectName}: {p.Site.Devices.Count} device(s), {p.Site.Routers.Count} router(s), {p.Watch.Count} watched object(s)"
            + (IsConnected ? "." : ". Connect to talk to the devices; the network map shows them as last found."));
    }

    private void ApplySite(SiteSnapshot site)
    {
        _siteDetails.Clear();
        _devices.Clear();
        Networks.Clear();
        _siteTaken = site.Taken;
        foreach (var r in site.Routers)
        {
            AddRouter(r.ToRouterInfo());
        }

        foreach (var d in site.Devices)
        {
            _siteDetails[d.Instance] = d;
            AddDevice(d.ToDiscovered());
            if (d.Name.Length > 0)
            {
                _devices[d.Instance].Update(d.ToDiscovered(), d.Name);
            }
        }
    }

    // ---- unsaved changes ----------------------------------------------------------------------

    private string ProjectState()
    {
        try
        {
            return CaptureProject().ToJson();
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException or NotSupportedException)
        {
            return "";
        }
    }

    /// <summary>Remember the project as it is now as saved.</summary>
    public void MarkProjectSaved() => _savedState = ProjectState();

    /// <summary>
    /// Whether closing would lose work: an opened or saved project that has changed since, or (with no project yet)
    /// a network map, watch list or test sequences that were never saved.
    /// </summary>
    public bool HasUnsavedProject() => ProjectPath.Length > 0
        ? ProjectState() != _savedState
        : _devices.Count > 0 || Cov.Rows.Count > 0 || Cov.PendingWatch.Count > 0 || _savedSequences.Count > 0;

    /// <summary>Save before closing: to the project file, or through Save As when there is none. False if not saved.</summary>
    public bool SaveProjectBeforeClosing() => ProjectPath.Length > 0 ? SaveTo(ProjectPath) : SaveAs();

    // ---- commands ------------------------------------------------------------------------------

    [RelayCommand]
    private void NewProject()
    {
        if (!Confirm("New project", "Start a new project? The network map, watch list and saved sequences are cleared; connection settings stay as they are.", warning: false))
        {
            return;
        }

        ProjectPath = "";
        ProjectName = "";
        ProjectNotes = "";
        _savedSequences = [];
        Cov.PendingWatch = [];
        ApplySite(new SiteSnapshot());
        MarkProjectSaved();
        Write("New project.");
    }

    [RelayCommand]
    private void OpenProject()
    {
        if (PickOpenProjectFile("Open project", ProjectFilter) is not { } path)
        {
            return;
        }

        try
        {
            ApplyProject(ToolboxProject.Load(path), path);
            MarkProjectSaved();
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            Status = $"Could not open {Path.GetFileName(path)}: {ErrorText.Of(ex)}";
            Write($"Could not open {path}: {ErrorText.Of(ex)}");
        }
    }

    [RelayCommand]
    private void SaveProject()
    {
        if (ProjectPath.Length == 0)
        {
            SaveProjectAs();
            return;
        }

        SaveTo(ProjectPath);
    }

    [RelayCommand]
    private void SaveProjectAs() => SaveAs();

    private bool SaveAs()
    {
        var name = ProjectPath.Length > 0 ? Path.GetFileName(ProjectPath) : $"{(ProjectName.Length > 0 ? ProjectName : "site")}{ToolboxProject.Extension}";
        if (PickSaveProjectFile(name, ProjectFilter) is { } path)
        {
            if (ProjectName.Length == 0 || ProjectPath.Length == 0)
            {
                ProjectName = Path.GetFileNameWithoutExtension(path);
            }

            return SaveTo(path);
        }

        return false;
    }

    private bool SaveTo(string path)
    {
        try
        {
            var p = CaptureProject();
            p.Save(path);
            ProjectPath = path;
            MarkProjectSaved();
            Write($"Saved project {path}: {p.Site.Devices.Count} device(s), {p.Watch.Count} watched object(s), {p.Testing.Sequences.Count} sequence(s). No passwords, tokens or keys are stored.");
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Write($"Could not save {path}: {ErrorText.Of(ex)}");
            Status = $"Could not save {Path.GetFileName(path)}: {ErrorText.Of(ex)}";
            return false;
        }
    }

    /// <summary>Read each device's details (read-only) if connected, then write the inventory as CSV or Excel.</summary>
    [RelayCommand]
    private Task ExportInventoryAsync() => RunAsync("Export inventory", async () =>
    {
        if (_devices.Count == 0)
        {
            throw new InvalidOperationException("The network map is empty: Discover first, or open a project.");
        }

        var name = $"{(ProjectName.Length > 0 ? ProjectName : "inventory")}-{DateTime.Now:yyyyMMdd}";
        if (PickSaveProjectFile(name + ".xlsx", "Excel workbook (*.xlsx)|*.xlsx|CSV (*.csv)|*.csv") is not { } path)
        {
            return;
        }

        if (Explorer is { } explorer)
        {
            var progress = new Progress<(int Done, int Total)>(x => Status = $"Reading device details: {x.Done} of {x.Total}…");
            var rows = await DeviceInventory.ReadAllAsync(explorer, _devices.Values.Select(d => d.Device), progress);
            foreach (var r in rows)
            {
                if (_siteDetails.TryGetValue(r.Instance, out var old))
                {
                    r.Objects = old.Objects;
                }

                _siteDetails[r.Instance] = r;
                if (r.Name.Length > 0 && _devices.TryGetValue(r.Instance, out var node))
                {
                    node.Update(node.Device, r.Name);
                }
            }

            _siteTaken = DateTimeOffset.Now;
        }

        var site = CaptureSite();
        if (path.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
        {
            DeviceInventory.WriteCsv(path, site.Devices);
        }
        else
        {
            DeviceInventory.WriteXlsx(path, site.Devices);
        }

        var missing = site.Devices.Count(d => d.Problem.Length > 0);
        Write($"Inventory of {site.Devices.Count} device(s) written to {path}" + (Explorer is null ? " (from the saved details; connect to read them again)." : missing > 0 ? $"; {missing} did not answer." : "."));
    });

    [RelayCommand]
    private void ExportMap()
    {
        if (_devices.Count == 0 && !Networks.OfType<NetworkNode>().SelectMany(n => n.Children).OfType<RouterNode>().Any())
        {
            Write("The network map is empty: Discover first, or open a project.");
            return;
        }

        var name = $"{(ProjectName.Length > 0 ? ProjectName : "network")}-map";
        if (PickSaveProjectFile(name + ".svg", "SVG drawing (*.svg)|*.svg|PNG image (*.png)|*.png") is not { } path)
        {
            return;
        }

        try
        {
            var title = (ProjectName.Length > 0 ? ProjectName : "BACnet site") + string.Create(CultureInfo.InvariantCulture, $" — {DateTime.Now:yyyy-MM-dd HH:mm}");
            var layout = NetworkMap.Layout(CaptureSite(), title);
            if (path.EndsWith(".png", StringComparison.OrdinalIgnoreCase))
            {
                RenderMapPng(layout, path);
            }
            else
            {
                File.WriteAllText(path, NetworkMap.ToSvg(layout));
            }

            Write($"Network map written to {path}.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Write($"Could not write {path}: {ErrorText.Of(ex)}");
        }
    }
}
