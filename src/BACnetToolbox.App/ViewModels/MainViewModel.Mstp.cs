using System.Collections.ObjectModel;
using System.Globalization;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Transport;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace BACnetToolbox.App.ViewModels;

/// <summary>
/// The window's client over MS/TP [135 §9]: a local RS-485 adapter (serial port), a named pipe to a virtual bus, or an
/// MS/TP agent in active mode. The node joins the token ring as a master, or as a low-impact master that holds the
/// token only while it has something to send.
/// </summary>
public sealed partial class MainViewModel
{
    public const string MstpLink = "MS/TP";

    public const string MstpMaster = "Master";

    public const string MstpLowImpact = "Low-impact master";

    public static IReadOnlyList<string> MstpClientRoles { get; } = [MstpMaster, MstpLowImpact];

    /// <summary>Serial ports of this PC for the MS/TP line (none is picked for you).</summary>
    public ObservableCollection<string> MstpSerialPorts { get; } = [];

    /// <summary>The connected MS/TP node, when the window talks over a local line or pipe (not an agent).</summary>
    public MstpPort? MstpNode { get; private set; }

    /// <summary>MS/TP settings apply.</summary>
    public bool IsMstp => Datalink == MstpLink;

    /// <summary>COM3, pipe:NAME for a named pipe, or agent:HOST[:PORT] for an MS/TP agent in active mode.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpClientImpact), nameof(MstpIsAgent))]
    private string _mstpLine = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpClientImpact))]
    private string _mstpBaud = "38400";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpClientImpact))]
    private string _mstpMac = "3";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpClientImpact))]
    private string _mstpMaxMaster = "127";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(MstpClientImpact))]
    private string _mstpRole = MstpLowImpact;

    /// <summary>The line is an agent: its node settings come from the agent's agent.json, not from these fields.</summary>
    public bool MstpIsAgent => IsAgentLine(MstpLine.Trim());

    /// <summary>What the node costs the bus, or why the settings are not valid.</summary>
    public string MstpClientImpact
    {
        get
        {
            if (MstpIsAgent)
            {
                return "The agent joins with its own MAC, Max_Master and low-impact setting from its agent.json; the token, fingerprint and "
                    + "'accept intercepted TLS' come from the MS/TP analyzer tab.";
            }

            try
            {
                return MstpClientOptions().DescribeImpact();
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            {
                return ex.Message;
            }
        }
    }

    partial void OnDatalinkChanged(string value)
    {
        OnPropertyChanged(nameof(IsMstp));
        if (value == MstpLink && MstpSerialPorts.Count == 0)
        {
            RefreshMstpPorts();
        }
    }

    /// <summary>List the PC's serial ports again.</summary>
    [RelayCommand]
    public void RefreshMstpPorts()
    {
        MstpSerialPorts.Clear();
        foreach (var p in SerialOctetSource.PortNames().Order(StringComparer.OrdinalIgnoreCase))
        {
            MstpSerialPorts.Add(p);
        }
    }

    /// <summary>The node settings from the fields (checked).</summary>
    public MstpNodeOptions MstpClientOptions()
    {
        static int Parse(string text, string what, int max) =>
            int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var v) && v <= max ? v : throw new FormatException($"'{text}' is not a valid {what}.");
        var options = new MstpNodeOptions
        {
            Mac = (byte)Parse(MstpMac, "MAC address (0–127)", 127),
            MaxMaster = (byte)Parse(MstpMaxMaster, "Max_Master (0–127)", 127),
            BaudRate = Parse(MstpBaud, "baud rate", 115200) is var b and >= 9600 ? b : throw new FormatException($"'{MstpBaud}' is not an MS/TP baud rate (9600–115200)."),
            LowImpact = MstpRole == MstpLowImpact,
        };
        options.Validate();
        return options;
    }

    internal static bool IsPipeLine(string line) => line.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) || line.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase);

    internal static bool IsAgentLine(string line) => line.StartsWith("agent:", StringComparison.OrdinalIgnoreCase);

    /// <summary>Open the MS/TP node for the client, or null if the user did not confirm.</summary>
    private async Task<IDatalinkPort?> OpenMstpAsync()
    {
        var line = MstpLine.Trim();
        if (line.Length == 0)
        {
            throw new FormatException("Pick the MS/TP line: a serial port, pipe:NAME, or agent:HOST[:PORT].");
        }

        if (IsAgentLine(line))
        {
            return await OpenMstpAgentAsync(line[6..].Trim());
        }

        var options = MstpClientOptions();
        if (!IsPipeLine(line) && !Confirm(TransmitTitle, $"Join the MS/TP bus on {line} at {options.BaudRate} baud as {MstpRole.ToLowerInvariant()} {options.Mac} (Max_Master {options.MaxMaster})?\n\n"
            + $"This transmits on the RS-485 bus. {options.DescribeImpact()}\n\nMAC {options.Mac} must not be used by another device. Do not join a live site's bus without permission."))
        {
            return null;
        }

        IOctetLine octets = IsPipeLine(line)
            ? await PipeOctetLine.ConnectAsync(line.StartsWith("pipe:", StringComparison.OrdinalIgnoreCase) ? line[5..] : line, options.BaudRate, TimeSpan.FromSeconds(3))
            : SerialOctetLine.Open(line, options.BaudRate);
        MstpPort port;
        try
        {
            port = MstpPort.Start(octets, options);
        }
        catch
        {
            await octets.DisposeAsync();
            throw;
        }

        port.Log += m => Write("MS/TP: " + m);
        port.LineClosed += why => ConnectionLost(port, why);
        MstpNode = port;
        if (options.LowImpact)
        {
            Write($"On {octets.Name}: {options.DescribeImpact()}");
            return port;
        }

        Write($"Joining {octets.Name} as MS/TP master {options.Mac} (Max_Master {options.MaxMaster}). This node transmits.");
        var until = DateTime.UtcNow.AddSeconds(5);
        // Wait for a token and for our successor to be found, so the first request can go out at once.
        while (!port.SoleMaster && (port.TokensReceived == 0 || port.NextStation == options.Mac) && DateTime.UtcNow < until)
        {
            await Task.Delay(50);
        }

        Write(port.SoleMaster ? "MS/TP: no other master answered; we are the sole master on this bus."
            : port.TokensReceived > 0 ? $"MS/TP: in the token ring; next station {port.NextStation}."
            : $"MS/TP: no token after 5 s. Is the bus running, the baud right, and MAC {options.Mac} within the other masters' Max_Master?");
        return port;
    }

    /// <summary>Connect to an MS/TP agent in active mode; its node joins the bus with the settings in its agent.json.</summary>
    private async Task<IDatalinkPort?> OpenMstpAgentAsync(string address)
    {
        if (address.Length == 0)
        {
            throw new FormatException("Give the agent's address after agent:, e.g. agent:pi-mstp.local or agent:192.168.1.60:47900.");
        }

        var token = Mstp.GetAgentToken();
        if (token.Length == 0)
        {
            throw new ArgumentException("Give the agent's token on the MS/TP analyzer tab (from 'bactb-agent init' on the agent).");
        }

        if (!Confirm(TransmitTitle, $"Connect to MS/TP agent {address} in active mode?\n\nThe agent's node joins its RS-485 bus and transmits, with the MAC and "
            + "low-impact setting in its agent.json. Do not join a live site's bus without permission."))
        {
            return null;
        }

        var agent = await AgentConnection.ConnectAsync(address, new AgentClientOptions
        {
            Token = token,
            Mode = AgentMode.Active,
            Fingerprint = Mstp.AgentFingerprint.Trim() is { Length: > 0 } fp ? fp : null,
            KnownAgentsPath = MstpAnalyzerViewModel.KnownAgentsPath,
            AcceptIntercepted = Mstp.AcceptIntercepted,
        });
        var w = agent.Welcome;
        agent.Log += m => Write("Agent: " + m);
        agent.Closed += e =>
        {
            if (e is not null)
            {
                Write("Agent connection closed: " + e.Message);
            }

            ConnectionLost(agent.Port, e is null ? $"the agent at {agent.Endpoint} closed the connection" : $"the agent at {agent.Endpoint}: {e.Message}");
        };
        Write($"Agent \"{w.Agent}\" at {agent.Endpoint}: {w.Line}, {w.BaudRate} baud, active as MAC {w.Mac}. Certificate {agent.Fingerprint}"
            + (agent.FirstUse && Mstp.AgentFingerprint.Trim().Length == 0 ? " (first use: pinned now; check it against 'bactb-agent fingerprint')" : "")
            + (agent.InterceptedBy is { } by ? $". WARNING: TLS is intercepted by \"{by}\", which can read the token and the traffic." : "."));
        return agent.Port;
    }

    /// <summary>The node's state for the status line, or null when not on a local MS/TP node.</summary>
    public string? MstpNodeState() => MstpNode is not { } n ? null
        : n.Options.LowImpact
            ? $"MS/TP {(n.InRing ? "in the ring" : "out of the ring")}: {n.TokensReceived} tokens received, {n.TokensDeclined} declined."
            : $"MS/TP {n.State}, next station {n.NextStation}{(n.SoleMaster ? " (sole master)" : "")}: {n.TokensReceived} tokens received.";
}
