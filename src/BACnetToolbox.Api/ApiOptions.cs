using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace BACnetToolbox.Api;

/// <summary>What API clients may do. Chosen by whoever starts the server; a client cannot raise it.</summary>
public enum ApiLevel
{
    /// <summary>Discover, read, analyzers, decoder, results. Nothing on a device changes.</summary>
    Read,

    /// <summary>Also WriteProperty, relinquish, schedules, COV subscriptions.</summary>
    Write,

    /// <summary>Also DCC, Reinitialize, restore, alarm enrolment, active MS/TP, transmitting simulators.</summary>
    DeviceControl,
}

/// <summary>How the integration API listens and what it allows.</summary>
public sealed record ApiOptions
{
    /// <summary>The default TCP port (outside the BACnet UDP range 47808–47823).</summary>
    public const int DefaultPort = 47880;

    /// <summary>Address to listen on: loopback unless the user names another, and then only with TLS.</summary>
    public IPAddress Listen { get; init; } = IPAddress.Loopback;

    /// <summary>TCP port; 0 picks a free one.</summary>
    public int Port { get; init; } = DefaultPort;

    /// <summary>The bearer token clients must send. Kept in memory only, never logged.</summary>
    public required string Token { get; init; }

    public ApiLevel Level { get; init; } = ApiLevel.Read;

    /// <summary>The TLS certificate (with its private key) for a non-loopback address. Without one, a self-signed one is made in memory.</summary>
    public X509Certificate2? Certificate { get; init; }

    /// <summary>Opens and closes connections for clients (the window); null: the server attaches the session itself.</summary>
    public IConnectionHost? Host { get; init; }

    /// <summary>
    /// Asks the person at the app before each change (write or device control); null: the level alone decides
    /// (bactb serve, where whoever started it chose the level).
    /// </summary>
    public ApiApprover? Approve { get; init; }

    /// <summary>Where changes are recorded (JSON lines). Required above the read level.</summary>
    public AuditFile? Audit { get; init; }

    /// <summary>The MS/TP agents this PC trusts (known-agents.json), read only: the API never adds one. Null: clients give the fingerprint.</summary>
    public string? KnownAgentsPath { get; init; }

    /// <summary>Token for agents in <see cref="KnownAgentsPath"/> when a client gives none. Never sent to any other agent.</summary>
    public string? AgentToken { get; init; }

    /// <summary>Listen on <see cref="Listen"/>:<see cref="Port"/>. Off for <c>bactb mcp</c>, whose only client is the assistant on stdio.</summary>
    public bool Listening { get; init; } = true;

    /// <summary>Disconnect the session when its line dies. The window does this itself, on its UI thread.</summary>
    public bool DisconnectWhenLost { get; init; } = true;

    /// <summary>A random token: 32 bytes, base64url.</summary>
    public static string NewToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Loopback is the only address served over plain HTTP; anything else carries the token across a network.</summary>
    public static bool NeedsTls(IPAddress address) => !IPAddress.IsLoopback(address);

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Token) || Token.Length < 16)
        {
            throw new ArgumentException("The API token is too short: use at least 16 characters (or leave BACTB_API_TOKEN unset for a random one).");
        }

        if (Port is < 0 or > 65535)
        {
            throw new ArgumentException($"{Port} is not a TCP port.");
        }

        if (Level > ApiLevel.Read && Audit is null)
        {
            throw new ArgumentException("An API that allows changes needs an audit file.");
        }

        if (Certificate is { HasPrivateKey: false })
        {
            throw new ArgumentException("The API certificate has no private key; the server cannot use it for TLS.");
        }
    }
}
