using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Transport.Sc;

/// <summary>What kind of certificate problem, so callers (and tests) can tell them apart.</summary>
public enum ScCertProblemKind
{
    Missing,
    NoPrivateKey,
    Expired,
    NotYetValid,
    WrongCa,
    BadKeyUsage,
    WeakKey,
    Revoked,

    /// <summary>Something between us and the peer (antivirus web shield, TLS-inspecting proxy) re-signed its certificate.</summary>
    Intercepted,
    Other,
}

/// <summary>One certificate problem with a plain-language explanation and the BACnet error code that goes with it.</summary>
public sealed record ScCertProblem(ScCertProblemKind Kind, string Message, ErrorCode Code)
{
    public override string ToString() => Message;
}

/// <summary>One line of a certificate check: status and text.</summary>
public sealed record ScCertFinding(bool Ok, bool Warning, string Text)
{
    public override string ToString() => $"{(Ok ? Warning ? "WARN" : "ok  " : "FAIL")}  {Text}";
}

/// <summary>
/// Certificates for BACnet/SC [135 Annex AB.7]: load operational certificates and site CAs, check them, and
/// diagnose a peer certificate during the TLS handshake. Also makes a test CA and device certificates for the
/// bench. Private keys are only written where the user asks (a password-protected PFX), never into project files.
/// </summary>
public static class ScCertificates
{
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

    /// <summary>Clock difference we still call "skew" rather than a wrongly dated certificate.</summary>
    public static TimeSpan SkewHint { get; set; } = TimeSpan.FromDays(2);

    /// <summary>
    /// Load an operational certificate with its private key: a PFX/P12 file, a PEM pair ("cert.pem" with
    /// "cert.key" next to it, or the key in the same file), or <c>store:THUMBPRINT</c> from CurrentUser\My.
    /// </summary>
    public static X509Certificate2 LoadOperational(string spec, string? password = null)
    {
        if (spec.StartsWith("store:", StringComparison.OrdinalIgnoreCase))
        {
            var thumb = spec[6..].Replace(" ", "", StringComparison.Ordinal);
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumb, validOnly: false);
            return found.Count > 0 ? found[0] : throw new FileNotFoundException($"No certificate {thumb} in CurrentUser\\My.");
        }

        var ext = Path.GetExtension(spec).ToLowerInvariant();
        if (ext is ".pfx" or ".p12")
        {
            return X509CertificateLoader.LoadPkcs12FromFile(spec, password, X509KeyStorageFlags.Exportable);
        }

        var keyPath = Path.ChangeExtension(spec, ".key");
        var pem = File.Exists(keyPath)
            ? X509Certificate2.CreateFromPemFile(spec, keyPath)
            : X509Certificate2.CreateFromPemFile(spec);
        return Reload(pem);
    }

    /// <summary>Load one or more CA certificates (PEM bundle, DER or PFX).</summary>
    public static X509Certificate2Collection LoadCas(string path)
    {
        var all = new X509Certificate2Collection();
        var ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext is ".pfx" or ".p12")
        {
            all.AddRange(X509CertificateLoader.LoadPkcs12CollectionFromFile(path, null));
        }
        else if (File.ReadAllText(path).Contains("-----BEGIN", StringComparison.Ordinal))
        {
            all.ImportFromPemFile(path);
        }
        else
        {
            all.Add(X509CertificateLoader.LoadCertificateFromFile(path));
        }

        return all;
    }

    /// <summary>
    /// Round-trip through PKCS#12 so the private key lives in a key container Windows' TLS (SChannel) can use;
    /// certificates made in memory have ephemeral keys it refuses.
    /// </summary>
    public static X509Certificate2 Reload(X509Certificate2 cert)
    {
        if (!cert.HasPrivateKey)
        {
            return cert;
        }

        var pfx = cert.Export(X509ContentType.Pkcs12, (string?)null);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>A test CA for the bench: ECDSA P-256, keyCertSign, valid <paramref name="years"/> years.</summary>
    public static X509Certificate2 CreateCa(string name = "BACnet Tool Box test CA", int years = 10)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(new X500DistinguishedName($"CN={name}"), key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 1, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var now = DateTimeOffset.UtcNow;
        return Reload(req.CreateSelfSigned(now.AddDays(-1), now.AddYears(years)));
    }

    /// <summary>
    /// An operational certificate signed by <paramref name="ca"/>: ECDSA P-256, digitalSignature, both
    /// clientAuth and serverAuth (an SC node is a TLS client towards hubs and a server for direct connections).
    /// <paramref name="notBefore"/>/<paramref name="notAfter"/> make expired or not-yet-valid certificates for tests.
    /// </summary>
    public static X509Certificate2 CreateDevice(X509Certificate2 ca, string name, IEnumerable<string>? dnsNames = null, Guid? uuid = null,
        DateTimeOffset? notBefore = null, DateTimeOffset? notAfter = null, bool clientAuth = true, bool serverAuth = true)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest(new X500DistinguishedName($"CN={name}"), key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement, true));
        var eku = new OidCollection();
        if (clientAuth)
        {
            eku.Add(new Oid(ClientAuthOid));
        }

        if (serverAuth)
        {
            eku.Add(new Oid(ServerAuthOid));
        }

        if (eku.Count > 0)
        {
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
        }

        var san = new SubjectAlternativeNameBuilder();
        foreach (var dns in dnsNames ?? ["localhost", "127.0.0.1", "::1"])
        {
            if (System.Net.IPAddress.TryParse(dns, out var ip))
            {
                san.AddIpAddress(ip);
            }
            else
            {
                san.AddDnsName(dns);
            }
        }

        if (uuid is { } u)
        {
            san.AddUri(new Uri($"urn:uuid:{u}"));
        }

        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        var now = DateTimeOffset.UtcNow;
        var from = notBefore ?? now.AddMinutes(-5);
        var to = notAfter ?? now.AddYears(2);
        var serial = RandomNumberGenerator.GetBytes(12);
        serial[0] &= 0x7F;
        using var signed = req.Create(ca, from, to, serial);
        return Reload(signed.CopyWithPrivateKey(key));
    }

    /// <summary>The device UUID a certificate carries in a <c>urn:uuid:</c> subject alternative name, if any.</summary>
    public static Guid? UuidOf(X509Certificate2 cert)
    {
        foreach (var ext in cert.Extensions)
        {
            if (ext is X509SubjectAlternativeNameExtension san)
            {
                foreach (var name in san.EnumerateDnsNames().Concat(EnumerateUris(san)))
                {
                    if (name.StartsWith("urn:uuid:", StringComparison.OrdinalIgnoreCase) && Guid.TryParse(name[9..], out var g))
                    {
                        return g;
                    }
                }
            }
        }

        return null;
    }

    private static List<string> EnumerateUris(X509SubjectAlternativeNameExtension san)
    {
        // .NET has no URI enumerator: read GeneralName [6] IA5String from the raw DER.
        var reader = new System.Formats.Asn1.AsnReader(san.RawData, System.Formats.Asn1.AsnEncodingRules.DER);
        var seq = reader.ReadSequence();
        var list = new List<string>();
        while (seq.HasData)
        {
            var tag = seq.PeekTag();
            if (tag.TagClass == System.Formats.Asn1.TagClass.ContextSpecific && tag.TagValue == 6)
            {
                list.Add(seq.ReadCharacterString(System.Formats.Asn1.UniversalTagNumber.IA5String, tag));
            }
            else
            {
                seq.ReadEncodedValue();
            }
        }

        return list;
    }

    /// <summary>
    /// Diagnose a peer's certificate as the TLS validation callback sees it: missing, not trusted by the site CA,
    /// expired, not yet valid (clock skew), wrong usage. Null when it is fine.
    /// </summary>
    /// <param name="peerIsServer">True when we are the client checking a hub (affects the error codes and the EKU we need).</param>
    public static ScCertProblem? Diagnose(X509Certificate? peer, X509Chain? presented, X509Certificate2Collection trustedCas, bool peerIsServer, DateTime? now = null)
    {
        var role = peerIsServer ? "hub" : "node";
        if (peer is null)
        {
            return new ScCertProblem(ScCertProblemKind.Missing, peerIsServer
                ? "The hub sent no certificate."
                : "The node sent no client certificate. TLS mutual authentication is mandatory in BACnet/SC: the node has no operational certificate configured, or an antivirus web shield / TLS-inspecting proxy on the way dropped it.",
                peerIsServer ? ErrorCode.TlsServerCertificateError : ErrorCode.TlsClientCertificateError);
        }

        using var cert = X509CertificateLoader.LoadCertificate(peer.GetRawCertData());
        var at = now ?? DateTime.Now;
        if (TimeProblem(cert, at, role, peerIsServer) is { } time)
        {
            return time;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.AddRange(trustedCas);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = at;
        if (presented is not null)
        {
            foreach (var e in presented.ChainElements)
            {
                if (!e.Certificate.RawData.AsSpan().SequenceEqual(cert.RawData))
                {
                    chain.ChainPolicy.ExtraStore.Add(e.Certificate);
                }
            }
        }

        var errorCode = peerIsServer ? ErrorCode.TlsServerCertificateError : ErrorCode.TlsClientCertificateError;
        if (!chain.Build(cert))
        {
            var flags = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, (a, s) => a | s.Status);
            if ((flags & (X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain | X509ChainStatusFlags.NotSignatureValid)) != 0)
            {
                if (peerIsServer && LooksIntercepted(cert, at) is { } by)
                {
                    return new ScCertProblem(ScCertProblemKind.Intercepted,
                        $"TLS to the hub is intercepted: its certificate was re-signed by \"{by}\", a CA this PC trusts but not the site CA. An antivirus web shield or a TLS-inspecting proxy does this, and it also drops our client certificate, so BACnet/SC mutual authentication cannot work through it. Exclude bactb (or the hub's address and port) from TLS/HTTPS scanning.",
                        ErrorCode.TlsServerCertificateError);
                }

                var cas = string.Join(", ", trustedCas.Select(c => c.GetNameInfo(X509NameType.SimpleName, false)));
                return new ScCertProblem(ScCertProblemKind.WrongCa,
                    $"The {role}'s certificate \"{cert.GetNameInfo(X509NameType.SimpleName, false)}\" is issued by \"{cert.GetNameInfo(X509NameType.SimpleName, true)}\", which is not the site CA we trust ({(cas.Length > 0 ? cas : "none loaded")}). Wrong CA, or a certificate from another site.",
                    errorCode);
            }

            if ((flags & X509ChainStatusFlags.Revoked) != 0)
            {
                return new ScCertProblem(ScCertProblemKind.Revoked, $"The {role}'s certificate is revoked.", peerIsServer ? ErrorCode.TlsServerCertificateRevoked : ErrorCode.TlsClientCertificateRevoked);
            }

            if ((flags & X509ChainStatusFlags.NotTimeValid) != 0)
            {
                return new ScCertProblem(ScCertProblemKind.Expired, $"A CA certificate in the {role}'s chain is outside its validity period.", peerIsServer ? ErrorCode.TlsServerCertificateExpired : ErrorCode.TlsClientCertificateExpired);
            }

            if ((flags & X509ChainStatusFlags.NotValidForUsage) != 0)
            {
                return new ScCertProblem(ScCertProblemKind.BadKeyUsage, $"The {role}'s certificate chain is not valid for this usage.", errorCode);
            }

            var why = string.Join("; ", chain.ChainStatus.Select(s => s.StatusInformation.Trim()).Where(s => s.Length > 0).Distinct());
            return new ScCertProblem(ScCertProblemKind.Other, $"The {role}'s certificate chain does not validate: {why}", errorCode);
        }

        // The chain must end in one of the site CAs, not in some other root the platform happened to find.
        var root = chain.ChainElements[^1].Certificate;
        if (!trustedCas.Any(c => c.RawData.AsSpan().SequenceEqual(root.RawData)))
        {
            return new ScCertProblem(ScCertProblemKind.WrongCa, $"The {role}'s certificate chains to \"{root.Subject}\", not to the site CA.", errorCode);
        }

        if (UsageProblem(cert, peerIsServer) is { } usage)
        {
            return new ScCertProblem(ScCertProblemKind.BadKeyUsage, $"The {role}'s certificate {usage}.", errorCode);
        }

        return null;
    }

    /// <summary>The issuer, when <paramref name="cert"/> chains to a root in the PC's own trust store (what interceptors install).</summary>
    private static string? LooksIntercepted(X509Certificate2 cert, DateTime at)
    {
        using var system = new X509Chain();
        system.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        system.ChainPolicy.VerificationTime = at;
        system.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreWrongUsage;
        var issuer = cert.GetNameInfo(X509NameType.SimpleName, true);
        var known = new[] { "Shield", "Proxy", "Inspection", "Avast", "AVG", "Kaspersky", "ESET", "Bitdefender", "Norton", "Zscaler", "Fortinet", "FortiGate", "Sophos", "Netskope", "Untrusted Root" };
        return system.Build(cert) || known.Any(k => issuer.Contains(k, StringComparison.OrdinalIgnoreCase)) ? issuer : null;
    }

    private static ScCertProblem? TimeProblem(X509Certificate2 cert, DateTime at, string role, bool peerIsServer)
    {
        if (at < cert.NotBefore)
        {
            var ahead = cert.NotBefore - at;
            var skew = ahead <= SkewHint
                ? $" It starts only {Human(ahead)} from now by our clock: most likely clock skew. Our clock (or the {role}'s, or the CA's when it issued the certificate) is off by at least {Human(ahead)}; check NTP on both."
                : " Check the certificate dates and both clocks.";
            return new ScCertProblem(ScCertProblemKind.NotYetValid,
                $"The {role}'s certificate is not valid yet: valid from {cert.NotBefore:yyyy-MM-dd HH:mm:ss} (local), our clock says {at:yyyy-MM-dd HH:mm:ss}.{skew}",
                peerIsServer ? ErrorCode.TlsServerCertificateError : ErrorCode.TlsClientCertificateError);
        }

        if (at > cert.NotAfter)
        {
            var behind = at - cert.NotAfter;
            var skew = behind <= SkewHint ? $" It ran out only {Human(behind)} ago: renew it, or check whether our clock is ahead." : " Renew it.";
            return new ScCertProblem(ScCertProblemKind.Expired,
                $"The {role}'s certificate \"{cert.GetNameInfo(X509NameType.SimpleName, false)}\" expired on {cert.NotAfter:yyyy-MM-dd HH:mm:ss} (local).{skew}",
                peerIsServer ? ErrorCode.TlsServerCertificateExpired : ErrorCode.TlsClientCertificateExpired);
        }

        return null;
    }

    private static string? UsageProblem(X509Certificate2 cert, bool asServer)
    {
        var ku = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        if (ku is not null && (ku.KeyUsages & (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement | X509KeyUsageFlags.KeyEncipherment)) == 0)
        {
            return $"key usage ({ku.KeyUsages}) does not allow TLS";
        }

        var eku = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        if (eku is not null)
        {
            var need = asServer ? ServerAuthOid : ClientAuthOid;
            if (!eku.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == need))
            {
                return $"extended key usage lacks {(asServer ? "serverAuth" : "clientAuth")}";
            }
        }

        return null;
    }

    /// <summary>
    /// Check our own operational certificate before connecting [135 Annex AB.7.4]: private key, chain to the site
    /// CA, dates (with a warning 30 days ahead), key usage for both roles, key strength and signature hash.
    /// </summary>
    public static IReadOnlyList<ScCertFinding> Check(X509Certificate2 cert, X509Certificate2Collection trustedCas, DateTime? now = null)
    {
        var at = now ?? DateTime.Now;
        var list = new List<ScCertFinding>
        {
            new(true, false, $"Subject {cert.Subject}, issuer {cert.Issuer}, serial {cert.SerialNumber}"),
            new(true, false, $"Valid {cert.NotBefore:yyyy-MM-dd HH:mm} to {cert.NotAfter:yyyy-MM-dd HH:mm} (local); SHA-256 fingerprint {cert.GetCertHashString(HashAlgorithmName.SHA256)}"),
            cert.HasPrivateKey ? new(true, false, "Private key present") : new(false, false, "No private key: a node cannot authenticate with this certificate"),
        };
        if (UuidOf(cert) is { } uuid)
        {
            list.Add(new(true, false, $"Device UUID in the certificate: {uuid}"));
        }

        if (Diagnose(cert, null, trustedCas, peerIsServer: false, at) is { } asClient)
        {
            list.Add(new(false, false, asClient.Message.Replace("The node's", "This", StringComparison.Ordinal)));
        }
        else
        {
            list.Add(new(true, false, "Chains to the site CA, and dates and client usage are fine"));
            if (cert.NotAfter - at < TimeSpan.FromDays(30))
            {
                list.Add(new(true, true, $"Expires in {Human(cert.NotAfter - at)}"));
            }
        }

        if (UsageProblem(cert, asServer: true) is { } server)
        {
            list.Add(new(true, true, $"Cannot accept direct connections or run a hub: {server}"));
        }

        var key = cert.GetECDsaPublicKey() is { } ec ? $"ECDSA {ec.KeySize}" : cert.GetRSAPublicKey() is { } rsa ? $"RSA {rsa.KeySize}" : cert.PublicKey.Oid.FriendlyName ?? "unknown";
        var weak = (cert.GetRSAPublicKey()?.KeySize ?? 4096) < 2048 || (cert.GetECDsaPublicKey()?.KeySize ?? 256) < 256;
        list.Add(new(!weak, false, $"Key {key}{(weak ? ": too weak for BACnet/SC" : "")}"));
        var sig = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "?";
        var sha1 = sig.Contains("sha1", StringComparison.OrdinalIgnoreCase) || sig.Contains("md5", StringComparison.OrdinalIgnoreCase);
        list.Add(new(!sha1, false, $"Signature {sig}{(sha1 ? ": TLS 1.3 peers refuse it" : "")}"));
        return list;
    }

    /// <summary>A validation callback for SslStream that records the diagnosis instead of a bare "false".</summary>
    public static RemoteCertificateValidationCallback Validator(X509Certificate2Collection trustedCas, bool peerIsServer, Action<ScCertProblem> onProblem, Func<DateTime>? clock = null) =>
        (_, cert, chain, errors) =>
        {
            // Host-name mismatch is not a BACnet/SC check (hubs are often reached by IP); everything else is ours.
            var problem = Diagnose(cert, chain, trustedCas, peerIsServer, clock?.Invoke());
            if (problem is not null)
            {
                onProblem(problem);
                return false;
            }

            return true;
        };

    public static string Human(TimeSpan t) =>
        t.TotalDays >= 2 ? $"{t.TotalDays:0} days" : t.TotalHours >= 2 ? $"{t.TotalHours:0} hours" : t.TotalMinutes >= 2 ? $"{t.TotalMinutes:0} minutes" : $"{Math.Max(1, t.TotalSeconds):0} seconds";

    /// <summary>Write a certificate (no private key) as PEM.</summary>
    public static void WritePem(X509Certificate2 cert, string path) => File.WriteAllText(path, cert.ExportCertificatePem() + "\n");

    /// <summary>Write a certificate with its private key as a password-protected PFX.</summary>
    public static void WritePfx(X509Certificate2 cert, string path, string? password) =>
        File.WriteAllBytes(path, cert.Export(X509ContentType.Pkcs12, password));
}
