using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Threading;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Transport.Sc;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>One line of the certificate check: ok, warning or failure.</summary>
public sealed record ScCheckRow(string Mark, string Text, bool Ok, bool Warning)
{
    public static ScCheckRow From(ScCertFinding f) => new(f.Ok ? f.Warning ? "WARN" : "ok" : "FAIL", f.Text, f.Ok, f.Warning);
}

/// <summary>One BVLC-SC message in the traffic log.</summary>
public sealed record ScTrafficRow(DateTime Time, string Direction, string Peer, string Function, string Id, string Source, string Target, int Length, string Detail, bool IsError, byte[] Raw, byte[]? Npdu)
{
    public string TimeText => Time.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);

    public string Hex => Convert.ToHexString(Raw);

    public bool IsHeartbeat => Function is nameof(ScFunction.HeartbeatRequest) or nameof(ScFunction.HeartbeatAck);

    public static ScTrafficRow From(ScTraffic t)
    {
        var time = DateTime.Now - Stopwatch.GetElapsedTime(t.Timestamp);
        var dir = t.Direction == ScDirection.Sent ? "TX" : "RX";
        if (t.Message is not { } m)
        {
            return new ScTrafficRow(time, dir, t.Peer, "undecodable", "", "", "", t.Raw.Length, t.Error ?? "", true, t.Raw, null);
        }

        var detail = m.ToString();
        var cut = detail.IndexOf(' ', StringComparison.Ordinal);
        detail = m.Function switch
        {
            ScFunction.EncapsulatedNpdu => $"NPDU {m.Payload.Length} octets",
            _ => cut < 0 ? "" : detail[(cut + 1)..].Replace($"#{m.MessageId}", "", StringComparison.Ordinal).Trim(),
        };
        if (m.DestinationOptions.Count + m.DataOptions.Count > 0)
        {
            detail += $"  options: {string.Join(", ", m.DestinationOptions.Concat(m.DataOptions))}";
        }

        var isError = m.Result is { Nak: true };
        return new ScTrafficRow(time, dir, t.Peer, m.Function.ToString(), m.MessageId.ToString(CultureInfo.InvariantCulture),
            m.Originating?.ToString() ?? "", m.Destination?.ToString() ?? "", t.Raw.Length, detail, isError, t.Raw,
            m.Function == ScFunction.EncapsulatedNpdu ? m.Payload.ToArray() : null);
    }
}

/// <summary>A failed attempt to reach a hub: which step broke and why.</summary>
public sealed record ScAttemptRow(string Time, string Hub, string Step, string Code, string Message, string Certificate)
{
    public static ScAttemptRow From(ScFailedConnection f) => new(f.Time.ToString("HH:mm:ss", CultureInfo.InvariantCulture), f.Hub.ToString(), f.Step.ToString(),
        f.Code.ToString(), f.Message, f.Certificate is { } c ? $"{c.Kind}: {c.Message}" : "");
}

/// <summary>A direct node-to-node connection.</summary>
public sealed record ScDirectRow(string Vmac, string Way, string Peer, string Certificate, string Since, string Uuid)
{
    public static ScDirectRow From(ScDirectConnection d) => new(d.Vmac.ToString(), d.Initiated ? "we opened" : "peer opened",
        d.Initiated ? d.Uri?.ToString() ?? d.Remote.ToString() : d.Remote.ToString(), d.Certificate, d.Since.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture), d.DeviceUuid.ToString());
}

/// <summary>
/// The BACnet/SC tab: connection settings, the certificate check, the live hub and direct-connection status,
/// failed connection attempts, and a BVLC-SC traffic log. The password and certificates stay in memory only.
/// </summary>
public sealed partial class ScViewModel : ObservableObject
{
    private const int MaxTraffic = 5000;
    private readonly MainViewModel _main;
    private readonly List<ScTrafficRow> _allTraffic = [];
    private readonly DispatcherTimer _timer;
    private ScPort? _port;

    public ScViewModel(MainViewModel main)
    {
        _main = main;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) => RefreshStatus();
    }

    public ObservableCollection<ScCheckRow> CertificateCheck { get; } = [];

    public ObservableCollection<ScTrafficRow> Traffic { get; } = [];

    public ObservableCollection<ScAttemptRow> Attempts { get; } = [];

    public ObservableCollection<ScDirectRow> DirectConnections { get; } = [];

    public ObservableCollection<string> Steps { get; } = [];

    /// <summary>Reads the .pfx password from the window's PasswordBox (never bound, never stored).</summary>
    public Func<string> GetPassword { get; set; } = () => "";

    /// <summary>Asks the window for a file to open.</summary>
    public Func<string, string, string?> PickOpenFile { get; set; } = (_, _) => null;

    [ObservableProperty]
    private string _primaryHub = "wss://";

    [ObservableProperty]
    private string _failoverHub = "";

    [ObservableProperty]
    private string _certificatePath = "";

    [ObservableProperty]
    private string _caPath = "";

    [ObservableProperty]
    private string _vmacText = "";

    [ObservableProperty]
    private string _uuidText = "";

    [ObservableProperty]
    private bool _directInitiate;

    [ObservableProperty]
    private string _directListen = "";

    [ObservableProperty]
    private string _directUris = "";

    [ObservableProperty]
    private string _hubStatus = "Not connected";

    [ObservableProperty]
    private string _hubDetail = "";

    [ObservableProperty]
    private string _identity = "";

    [ObservableProperty]
    private string _directSummary = "";

    [ObservableProperty]
    private string _certificateSummary = "Choose our certificate and the site CA, then Check.";

    [ObservableProperty]
    private bool _hideHeartbeats = true;

    [ObservableProperty]
    private bool _pauseTraffic;

    [ObservableProperty]
    private ScTrafficRow? _selectedTraffic;

    [ObservableProperty]
    private string _trafficCount = "";

    public bool IsConnected => _port is not null;

    // ---- settings and the certificate check ----------------------------------------------------

    [RelayCommand]
    private void BrowseCertificate()
    {
        if (PickOpenFile("Our operational certificate", "Certificates (*.pfx;*.p12;*.pem)|*.pfx;*.p12;*.pem|All files (*.*)|*.*") is { } f)
        {
            CertificatePath = f;
        }
    }

    [RelayCommand]
    private void BrowseCa()
    {
        if (PickOpenFile("Site CA certificate(s)", "Certificates (*.pem;*.crt;*.cer;*.der;*.pfx)|*.pem;*.crt;*.cer;*.der;*.pfx|All files (*.*)|*.*") is { } f)
        {
            CaPath = f;
        }
    }

    /// <summary>Load our certificate and the CAs as the connection would.</summary>
    public ScTlsOptions LoadTls()
    {
        if (string.IsNullOrWhiteSpace(CertificatePath))
        {
            throw new ArgumentException("Choose our operational certificate (a .pfx, a .pem with its .key, or store:THUMBPRINT).");
        }

        if (string.IsNullOrWhiteSpace(CaPath))
        {
            throw new ArgumentException("Choose the site CA certificate(s) the hub must chain to.");
        }

        var password = GetPassword();
        X509Load(out var cert, out var cas, password);
        if (!cert.HasPrivateKey)
        {
            throw new ArgumentException($"{CertificatePath} has no private key; a node cannot authenticate with it.");
        }

        return new ScTlsOptions(cert, cas);
    }

    private void X509Load(out System.Security.Cryptography.X509Certificates.X509Certificate2 cert, out System.Security.Cryptography.X509Certificates.X509Certificate2Collection cas, string password)
    {
        try
        {
            cert = ScCertificates.LoadOperational(CertificatePath.Trim(), string.IsNullOrEmpty(password) ? null : password);
            cas = ScCertificates.LoadCas(CaPath.Trim());
        }
        catch (CryptographicException ex)
        {
            throw new ArgumentException($"Cannot load the certificate: {ex.Message} (wrong password, or not a certificate file?)", ex);
        }
    }

    [RelayCommand]
    private void CheckCertificate()
    {
        CertificateCheck.Clear();
        try
        {
            var tls = LoadTls();
            var findings = ScCertificates.Check(tls.Certificate, tls.TrustedCas);
            foreach (var f in findings)
            {
                CertificateCheck.Add(ScCheckRow.From(f));
            }

            var fails = findings.Count(f => !f.Ok);
            var warns = findings.Count(f => f.Ok && f.Warning);
            CertificateSummary = fails > 0 ? $"{fails} problem(s): a hub will refuse this certificate."
                : warns > 0 ? $"Usable, with {warns} warning(s)."
                : "The certificate is fit for BACnet/SC on this site.";
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or UnauthorizedAccessException or FormatException)
        {
            CertificateCheck.Add(new ScCheckRow("FAIL", ex.Message, false, false));
            CertificateSummary = "Cannot check: " + ex.Message;
        }
    }

    /// <summary>The port options from the settings, or an exception that says what is wrong.</summary>
    public ScPortOptions BuildOptions()
    {
        if (!Uri.TryCreate(PrimaryHub.Trim(), UriKind.Absolute, out var primary) || primary.Scheme != "wss")
        {
            throw new FormatException($"'{PrimaryHub}' is not a hub URI; give wss://host:port/.");
        }

        Uri? failover = null;
        if (!string.IsNullOrWhiteSpace(FailoverHub) && (!Uri.TryCreate(FailoverHub.Trim(), UriKind.Absolute, out failover) || failover.Scheme != "wss"))
        {
            throw new FormatException($"'{FailoverHub}' is not a hub URI; give wss://host:port/ or leave it empty.");
        }

        IPEndPoint? listen = null;
        if (!string.IsNullOrWhiteSpace(DirectListen) && (!IPEndPoint.TryParse(DirectListen.Trim(), out listen) || listen.Port == 0))
        {
            throw new FormatException($"'{DirectListen}' is not ip:port for accepting direct connections (e.g. 0.0.0.0:4443).");
        }

        var uris = DirectUris.Split([' ', ',', ';'], StringSplitOptions.RemoveEmptyEntries)
            .Select(u => Uri.TryCreate(u, UriKind.Absolute, out var x) && x.Scheme == "wss" ? x : throw new FormatException($"'{u}' is not a wss:// URI."))
            .ToList();
        if (uris.Count > 0 && listen is null)
        {
            throw new FormatException("Advertised direct-connection URIs need a listen address to accept on.");
        }

        return new ScPortOptions
        {
            PrimaryHub = primary,
            FailoverHub = failover,
            Tls = LoadTls(),
            Vmac = string.IsNullOrWhiteSpace(VmacText) ? Vmac.Random() : Vmac.Parse(VmacText.Trim()),
            DeviceUuid = string.IsNullOrWhiteSpace(UuidText) ? Guid.NewGuid() : Guid.Parse(UuidText.Trim()),
            DirectConnectInitiate = DirectInitiate,
            DirectConnectListen = listen,
            DirectConnectAcceptUris = uris,
        };
    }

    // ---- connection --------------------------------------------------------------------------

    /// <summary>Connect to the hub with the settings; the steps and any failures show in this tab.</summary>
    public async Task<ScPort> OpenAsync()
    {
        var options = BuildOptions();
        Steps.Clear();
        Attempts.Clear();
        CheckCertificate();
        HubStatus = "Connecting …";
        HubDetail = options.PrimaryHub + (options.FailoverHub is { } f ? $", failover {f}" : "");
        var progress = new Progress<string>(AddStep);
        ScPort port;
        try
        {
            port = await ScPort.OpenAsync(options, m => ((IProgress<string>)progress).Report(m));
        }
        catch (ScNoHubException ex)
        {
            foreach (var a in ex.Attempts)
            {
                Attempts.Add(ScAttemptRow.From(a));
            }

            HubStatus = "No hub accepted us";
            HubDetail = ex.Attempts.Count > 0 ? ex.Attempts[^1].Message : ex.Message;
            throw new IOException(ex.Message, ex);
        }

        Attach(port);
        return port;
    }

    private void AddStep(string m) => Steps.Add($"{DateTime.Now:HH:mm:ss.fff}  {m}");

    private void Attach(ScPort port)
    {
        _port = port;
        OnPropertyChanged(nameof(IsConnected));
        port.Log += m => Ui(() =>
        {
            AddStep(m);
            _main.Write("sc: " + m);
        });
        port.Traffic += t => Ui(() => AddTraffic(ScTrafficRow.From(t)));
        port.ConnectFailed += f => Ui(() => Attempts.Insert(0, ScAttemptRow.From(f)));
        port.StatusChanged += _ => Ui(RefreshStatus);
        port.DirectConnected += _ => Ui(RefreshStatus);
        port.DirectDisconnected += (_, _) => Ui(RefreshStatus);
        foreach (var a in port.FailedConnections)
        {
            Attempts.Add(ScAttemptRow.From(a));
        }

        RefreshStatus();
        _timer.Start();
    }

    public void Detach()
    {
        _timer.Stop();
        _port = null;
        OnPropertyChanged(nameof(IsConnected));
        HubStatus = "Not connected";
        HubDetail = "";
        DirectConnections.Clear();
        DirectSummary = "";
    }

    private static void Ui(Action action)
    {
        if (Application.Current?.Dispatcher is { } d && !d.CheckAccess())
        {
            d.BeginInvoke(action);
        }
        else
        {
            action();
        }
    }

    private void RefreshStatus()
    {
        if (_port is not { } port)
        {
            return;
        }

        HubStatus = port.HubStatus switch
        {
            ScHubConnectionStatus.ConnectedToPrimary => "Connected to the primary hub",
            ScHubConnectionStatus.ConnectedToFailover => "Connected to the FAILOVER hub",
            _ => "No hub connection (reconnecting)",
        };
        HubDetail = port.ConnectedHub is { } hub && port.HubAccept is { } a
            ? $"{hub}   hub VMAC {a.Vmac}, UUID {a.DeviceUuid}, Max-BVLC {a.MaxBvlcLength}, Max-NPDU {a.MaxNpduLength}"
            : port.FailedConnections.Count > 0 ? "Last failure: " + port.FailedConnections[^1].Message : "";
        Identity = $"Our VMAC {port.Vmac}   UUID {port.DeviceUuid}   NPDU up to {port.MaxNpduLength} octets";
        var links = port.DirectConnections;
        if (!links.Select(l => l.Vmac.ToString()).SequenceEqual(DirectConnections.Select(d => d.Vmac)))
        {
            DirectConnections.Clear();
            foreach (var l in links)
            {
                DirectConnections.Add(ScDirectRow.From(l));
            }
        }

        var accept = port.AcceptsDirectConnections ? "accepting at " + string.Join(' ', port.DirectConnectUris) : "not accepting";
        DirectSummary = $"{links.Count} direct connection(s); {accept}; {(DirectInitiate ? "opening links to peers that accept" : "not opening links")}.";
    }

    // ---- traffic log ---------------------------------------------------------------------------

    private void AddTraffic(ScTrafficRow row)
    {
        _allTraffic.Add(row);
        if (_allTraffic.Count > MaxTraffic)
        {
            _allTraffic.RemoveRange(0, _allTraffic.Count - MaxTraffic);
        }

        if (!PauseTraffic && Shows(row))
        {
            Traffic.Add(row);
            while (Traffic.Count > MaxTraffic)
            {
                Traffic.RemoveAt(0);
            }
        }

        UpdateCount();
    }

    private bool Shows(ScTrafficRow row) => !(HideHeartbeats && row.IsHeartbeat);

    private void UpdateCount() => TrafficCount = $"{Traffic.Count} shown of {_allTraffic.Count}";

    partial void OnHideHeartbeatsChanged(bool value) => Refilter();

    partial void OnPauseTrafficChanged(bool value)
    {
        if (!value)
        {
            Refilter();
        }
    }

    private void Refilter()
    {
        Traffic.Clear();
        foreach (var r in _allTraffic.Where(Shows))
        {
            Traffic.Add(r);
        }

        UpdateCount();
    }

    [RelayCommand]
    private void ClearTraffic()
    {
        _allTraffic.Clear();
        Traffic.Clear();
        UpdateCount();
    }

    /// <summary>Open the selected message's NPDU in the decoder tab.</summary>
    [RelayCommand]
    private void DecodeSelected()
    {
        if (SelectedTraffic is not { } row)
        {
            return;
        }

        var bytes = row.Npdu ?? row.Raw;
        _main.Decoder.Hex = string.Join(" ", bytes.Select(b => b.ToString("X2", CultureInfo.InvariantCulture)));
        _main.Decoder.DecodeCommand.Execute(null);
        _main.SelectedTab = 4;
        if (row.Npdu is null)
        {
            _main.Decoder.Result = $"{row.Function} is a BVLC-SC control message, not an NPDU: {row.Detail}";
        }
    }
}
