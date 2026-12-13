using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using BACnetToolbox.Datalink.Mstp;
using BACnetToolbox.Transport.Agent;
using BACnetToolbox.Transport.Mstp;

namespace BACnetToolbox.Agent;

/// <summary>The agent's own MS/TP master node, for clients that ask for active mode.</summary>
public sealed record AgentActiveConfig
{
    /// <summary>Active mode is refused unless this is set here, on the agent.</summary>
    public bool Allowed { get; init; }

    public byte Mac { get; init; } = 127;

    public byte MaxMaster { get; init; } = 127;

    public byte MaxInfoFrames { get; init; } = 1;

    /// <summary>
    /// Stay out of the token ring while no client sends anything, join to send, and leave again after
    /// <see cref="LeaveAfterSeconds"/> idle (see <see cref="MstpNodeOptions.LowImpact"/>).
    /// </summary>
    public bool LowImpact { get; init; }

    public double LeaveAfterSeconds { get; init; } = 5;

    /// <summary>The node the agent runs for active clients, at the line's baud rate.</summary>
    public MstpNodeOptions ToNodeOptions(int baud) => new()
    {
        Mac = Mac,
        MaxMaster = MaxMaster,
        MaxInfoFrames = MaxInfoFrames,
        BaudRate = baud,
        LowImpact = LowImpact,
        LeaveAfter = TimeSpan.FromSeconds(LeaveAfterSeconds),
    };
}

/// <summary><c>agent.json</c>. Paths are relative to the file.</summary>
public sealed record AgentConfig
{
    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>Shown to clients, e.g. "plant-room-2 trunk 1".</summary>
    public string Name { get; init; } = Environment.MachineName;

    public string Listen { get; init; } = "0.0.0.0";

    public int Port { get; init; } = AgentProtocol.DefaultPort;

    /// <summary>The UART device (<c>/dev/ttyAMA0</c>), or <c>sim</c> for a simulated trunk (demonstrations, no hardware).</summary>
    public string Line { get; init; } = "/dev/ttyAMA0";

    public int Baud { get; init; } = 38400;

    public Rs485Options Rs485 { get; init; } = new();

    /// <summary>Microseconds from the last stop bit to the read returning, measured with a scope; subtracted from timestamps.</summary>
    public double RxLatencyUs { get; init; }

    /// <summary>The pre-shared token clients must send.</summary>
    public string Token { get; init; } = "";

    /// <summary>PKCS#12 file with the TLS certificate and key (created by <c>init</c>).</summary>
    public string Certificate { get; init; } = "agent.pfx";

    public int MaxClients { get; init; } = 8;

    public AgentActiveConfig Active { get; init; } = new();

    [JsonIgnore]
    public string BaseDirectory { get; init; } = ".";

    [JsonIgnore]
    public string CertificatePath => Path.GetFullPath(Path.Combine(BaseDirectory, Certificate));

    public static AgentConfig Load(string path)
    {
        var config = JsonSerializer.Deserialize<AgentConfig>(File.ReadAllText(path), Json) ?? throw new InvalidDataException($"{path} is empty.");
        config = config with { BaseDirectory = Path.GetDirectoryName(Path.GetFullPath(path))! };
        if (config.Token.Length < 16)
        {
            throw new InvalidDataException($"{path}: the token must be at least 16 characters (run 'bactb-agent init' to make one).");
        }

        if (config.Baud <= 0)
        {
            throw new InvalidDataException($"{path}: baud must be positive.");
        }

        if (config.Active.Allowed)
        {
            if (config.Active.LeaveAfterSeconds is <= 0 or > 3600)
            {
                throw new InvalidDataException($"{path}: active.leaveAfterSeconds must be more than 0 and at most 3600.");
            }

            try
            {
                config.Active.ToNodeOptions(config.Baud).Validate();
            }
            catch (ArgumentException ex)
            {
                throw new InvalidDataException($"{path}: active: {ex.Message}");
            }
        }

        return config;
    }

    public void Save(string path) => File.WriteAllText(path, JsonSerializer.Serialize(this, Json));

    public static string NewToken() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)).Replace('+', '-').Replace('/', '_');

    /// <summary>A self-signed ECDSA P-256 certificate for the agent, valid 20 years, as PKCS#12 bytes (no password: protect the file with permissions).</summary>
    public static byte[] NewCertificate(string name)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={name}, O=BACnet Tool Box agent", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(20));
        return cert.Export(X509ContentType.Pkcs12);
    }

    public X509Certificate2 LoadCertificate() => X509CertificateLoader.LoadPkcs12FromFile(CertificatePath, null);
}
