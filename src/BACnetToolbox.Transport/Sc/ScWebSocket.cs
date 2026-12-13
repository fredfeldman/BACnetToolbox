using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Transport.Sc;

/// <summary>The step a BACnet/SC connection attempt failed at, in the order they happen.</summary>
public enum ScConnectStep
{
    Dns,
    Tcp,
    Tls,
    WebSocketUpgrade,
    ConnectRequest,
    Connected,
}

/// <summary>A failed connection attempt: which step, a plain explanation, the BACnet error code, and the certificate problem if there was one.</summary>
public sealed class ScConnectException(ScConnectStep step, string message, ErrorCode code, ScCertProblem? certificate = null, Exception? inner = null)
    : Exception(message, inner)
{
    public ScConnectStep Step { get; } = step;

    public ErrorCode Code { get; } = code;

    public ScCertProblem? Certificate { get; } = certificate;

    public override string ToString() => $"{Step}: {Message}";
}

/// <summary>Opens the byte stream under TLS instead of TCP (tests, or tunnels). Throw <see cref="IOException"/> for "refused".</summary>
public delegate Task<(Stream Stream, IPEndPoint Remote)> ScStreamConnector(Uri uri, CancellationToken cancellationToken);

/// <summary>TLS settings for a node or hub: our operational certificate and the site CA(s) we trust.</summary>
public sealed record ScTlsOptions(X509Certificate2 Certificate, X509Certificate2Collection TrustedCas)
{
    /// <summary>For tests: the "now" used to check peer certificate dates (clock skew without changing the PC's clock).</summary>
    public Func<DateTime>? Clock { get; init; }
}

/// <summary>
/// Opens the WebSocket under BACnet/SC by hand, one step at a time (DNS, TCP, TLS 1.3 with mutual
/// authentication, HTTP Upgrade with the BACnet sub-protocol), so each failure can be explained precisely.
/// </summary>
public static class ScWebSocket
{
    public const string HubProtocol = "hub.bsc.bacnet.org";
    public const string DirectProtocol = "dc.bsc.bacnet.org";
    private const string Rfc6455Guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    /// <summary>Called with progress lines ("TCP connected to …", "TLS 1.3, TLS_AES_256_GCM_SHA384, hub certificate …").</summary>
    public static async Task<(WebSocket Socket, X509Certificate2? PeerCertificate, IPEndPoint Remote)> ConnectAsync(Uri uri, string subProtocol, ScTlsOptions tls,
        TimeSpan timeout, Action<string>? progress = null, ScStreamConnector? connector = null, CancellationToken cancellationToken = default)
    {
        if (uri.Scheme != "wss")
        {
            throw new ScConnectException(ScConnectStep.Dns, $"\"{uri}\" is not a wss:// URI; BACnet/SC always uses TLS (ws:// is not allowed).", ErrorCode.WebsocketSchemeNotSupported);
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);
        var ct = cts.Token;
        var port = uri.IsDefaultPort ? 443 : uri.Port;
        if (connector is not null)
        {
            Stream raw;
            IPEndPoint via;
            try
            {
                (raw, via) = await connector(uri, ct).ConfigureAwait(false);
            }
            catch (IOException ex)
            {
                throw new ScConnectException(ScConnectStep.Tcp, $"{uri.Host}:{port} refused the connection ({ex.Message}).", ErrorCode.TcpConnectionRefused, null, ex);
            }

            return await UpgradeAsync(uri, subProtocol, tls, raw, via, progress, ct, cancellationToken).ConfigureAwait(false);
        }

        IPAddress[] addresses;
        try
        {
            addresses = IPAddress.TryParse(uri.IdnHost, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(uri.IdnHost, ct).ConfigureAwait(false);
        }
        catch (SocketException ex)
        {
            throw new ScConnectException(ScConnectStep.Dns, $"Cannot resolve \"{uri.Host}\": {ex.SocketErrorCode}. Check the hub URI and the DNS server.", ErrorCode.DnsNameResolutionFailed, null, ex);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new ScConnectException(ScConnectStep.Dns, $"DNS lookup of \"{uri.Host}\" timed out.", ErrorCode.DnsUnavailable);
        }

        var tcp = new TcpClient(addresses.All(a => a.AddressFamily == AddressFamily.InterNetwork) ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6) { NoDelay = true };
        if (tcp.Client.AddressFamily == AddressFamily.InterNetworkV6)
        {
            tcp.Client.DualMode = true;
        }

        Stream? stream = null;
        try
        {
            var watch = Stopwatch.StartNew();
            try
            {
                await tcp.ConnectAsync(addresses, port, ct).ConfigureAwait(false);
            }
            catch (SocketException ex)
            {
                throw new ScConnectException(ScConnectStep.Tcp, ex.SocketErrorCode switch
                {
                    SocketError.ConnectionRefused => $"{uri.Host}:{port} refused the TCP connection: nothing listens there (hub function off, wrong port, or a firewall answering with RST).",
                    SocketError.HostUnreachable or SocketError.NetworkUnreachable => $"No route to {uri.Host}:{port}.",
                    _ => $"TCP to {uri.Host}:{port} failed: {ex.SocketErrorCode}.",
                }, ex.SocketErrorCode == SocketError.TimedOut ? ErrorCode.TcpConnectTimeout : ErrorCode.TcpConnectionRefused, null, ex);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new ScConnectException(ScConnectStep.Tcp, $"TCP to {uri.Host}:{port} timed out after {timeout.TotalSeconds:0.#} s: a firewall dropping packets, or the host is down.", ErrorCode.TcpConnectTimeout);
            }

            var remote = (IPEndPoint)tcp.Client.RemoteEndPoint!;
            progress?.Invoke($"TCP connected to {remote} in {watch.ElapsedMilliseconds} ms");
            stream = tcp.GetStream();
            return await UpgradeAsync(uri, subProtocol, tls, stream, remote, progress, ct, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            tcp.Dispose();
            throw;
        }
    }

    /// <summary>TLS 1.3 with our certificate, then the HTTP Upgrade, on an already open stream. Disposes the stream on failure.</summary>
    private static async Task<(WebSocket Socket, X509Certificate2? PeerCertificate, IPEndPoint Remote)> UpgradeAsync(Uri uri, string subProtocol, ScTlsOptions tls,
        Stream raw, IPEndPoint remote, Action<string>? progress, CancellationToken ct, CancellationToken cancellationToken)
    {
        Stream stream = raw;
        try
        {
            ScCertProblem? problem = null;
            var ssl = new SslStream(raw, leaveInnerStreamOpen: false,
                ScCertificates.Validator(tls.TrustedCas, peerIsServer: true, p => problem = p, tls.Clock));
            stream = ssl;
            try
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = uri.IdnHost,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    ClientCertificates = [tls.Certificate],
                    LocalCertificateSelectionCallback = (_, _, _, _, _) => tls.Certificate,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                }, ct).ConfigureAwait(false);
            }
            catch (AuthenticationException ex)
            {
                if (problem is not null)
                {
                    throw new ScConnectException(ScConnectStep.Tls, problem.Message, problem.Code, problem, ex);
                }

                throw new ScConnectException(ScConnectStep.Tls, DescribeTlsFailure(ex), ErrorCode.TlsError, null, ex);
            }
            catch (IOException ex)
            {
                throw new ScConnectException(ScConnectStep.Tls, $"The hub closed the connection during the TLS handshake ({Inner(ex)}). It may not speak TLS 1.3, or refused our certificate.", ErrorCode.TlsError, null, ex);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new ScConnectException(ScConnectStep.Tls, "TLS handshake timed out.", ErrorCode.TlsError);
            }

            var peer = ssl.RemoteCertificate is { } rc ? X509CertificateLoader.LoadCertificate(rc.GetRawCertData()) : null;
            progress?.Invoke($"TLS {Describe(ssl.SslProtocol)} {ssl.NegotiatedCipherSuite}; hub certificate \"{peer?.GetNameInfo(X509NameType.SimpleName, false)}\" from \"{peer?.GetNameInfo(X509NameType.SimpleName, true)}\", valid to {peer?.NotAfter:yyyy-MM-dd}");

            // HTTP/1.1 Upgrade [RFC 6455 §4.1].
            var key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16));
            var path = string.IsNullOrEmpty(uri.PathAndQuery) ? "/" : uri.PathAndQuery;
            var request = $"GET {path} HTTP/1.1\r\nHost: {uri.Authority}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {subProtocol}\r\n\r\n";
            Dictionary<string, string> headers;
            string status;
            try
            {
                await ssl.WriteAsync(Encoding.ASCII.GetBytes(request), ct).ConfigureAwait(false);
                (status, headers) = await ReadHttpHeadAsync(ssl, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or EndOfStreamException)
            {
                throw new ScConnectException(ScConnectStep.WebSocketUpgrade,
                    $"The hub closed the connection right after TLS ({Inner(ex)}). With TLS 1.3 a hub that rejects our certificate does it here: check our certificate (expired, wrong CA, not yet valid) and the hub's log.",
                    ErrorCode.TlsClientAuthenticationFailed, null, ex);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new ScConnectException(ScConnectStep.WebSocketUpgrade, "No HTTP answer to the WebSocket upgrade.", ErrorCode.HttpResponseTimeout);
            }

            var parts = status.Split(' ', 3);
            if (parts.Length < 2 || !parts[0].StartsWith("HTTP/", StringComparison.Ordinal))
            {
                throw new ScConnectException(ScConnectStep.WebSocketUpgrade, $"Not an HTTP answer: \"{status}\".", ErrorCode.HttpResponseSyntaxError);
            }

            if (parts[1] != "101")
            {
                throw new ScConnectException(ScConnectStep.WebSocketUpgrade, $"The hub answered \"{status}\" instead of 101 Switching Protocols{(parts[1] is "400" or "426" ? $": it may not accept the \"{subProtocol}\" sub-protocol at {path}" : "")}.", ErrorCode.HttpUnexpectedResponseCode);
            }

            var expected = AcceptKey(key);
            if (!headers.TryGetValue("sec-websocket-accept", out var accept) || accept != expected)
            {
                throw new ScConnectException(ScConnectStep.WebSocketUpgrade, "Sec-WebSocket-Accept is missing or wrong.", ErrorCode.HttpWebsocketHeaderError);
            }

            if (!headers.TryGetValue("sec-websocket-protocol", out var proto) || proto != subProtocol)
            {
                throw new ScConnectException(ScConnectStep.WebSocketUpgrade, $"The hub did not agree to the \"{subProtocol}\" sub-protocol (it answered \"{proto ?? "none"}\"): it is not a BACnet/SC {(subProtocol == HubProtocol ? "hub" : "node accepting direct connections")}.", ErrorCode.NotABacnetScHub);
            }

            progress?.Invoke($"WebSocket open, sub-protocol {proto}");
            var ws = WebSocket.CreateFromStream(ssl, new WebSocketCreationOptions { IsServer = false, SubProtocol = proto, KeepAliveInterval = TimeSpan.Zero });
            return (ws, peer, remote);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Server side of the upgrade: read the request, check it, answer 101 (or an error) and wrap the stream.</summary>
    public static async Task<(WebSocket? Socket, string? Refusal)> AcceptAsync(Stream stream, string subProtocol, CancellationToken ct)
    {
        var (requestLine, headers) = await ReadHttpHeadAsync(stream, ct).ConfigureAwait(false);
        async Task<(WebSocket?, string?)> Refuse(string code, string why, string? extra = null)
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 {code}\r\nContent-Length: 0\r\nConnection: close\r\n{extra}\r\n"), ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
            return (null, why);
        }

        if (!requestLine.StartsWith("GET ", StringComparison.Ordinal))
        {
            return await Refuse("400 Bad Request", $"not a GET: \"{requestLine}\"").ConfigureAwait(false);
        }

        if (!headers.TryGetValue("upgrade", out var up) || !up.Equals("websocket", StringComparison.OrdinalIgnoreCase) || !headers.TryGetValue("sec-websocket-key", out var key))
        {
            return await Refuse("426 Upgrade Required", "no WebSocket upgrade in the request", "Upgrade: websocket\r\n").ConfigureAwait(false);
        }

        var offered = headers.TryGetValue("sec-websocket-protocol", out var p) ? p.Split(',', StringSplitOptions.TrimEntries) : [];
        if (!offered.Contains(subProtocol))
        {
            return await Refuse("400 Bad Request", $"sub-protocol \"{string.Join(", ", offered)}\" offered, we only accept \"{subProtocol}\"").ConfigureAwait(false);
        }

        var accept = AcceptKey(key);
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {subProtocol}\r\n\r\n"), ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        return (WebSocket.CreateFromStream(stream, new WebSocketCreationOptions { IsServer = true, SubProtocol = subProtocol, KeepAliveInterval = TimeSpan.Zero }), null);
    }

    private static async Task<(string First, Dictionary<string, string> Headers)> ReadHttpHeadAsync(Stream s, CancellationToken ct)
    {
        var buffer = new List<byte>(512);
        var one = new byte[1];
        while (buffer.Count < 16384)
        {
            var n = await s.ReadAsync(one, ct).ConfigureAwait(false);
            if (n == 0)
            {
                throw new EndOfStreamException("connection closed");
            }

            buffer.Add(one[0]);
            if (buffer.Count >= 4 && buffer[^1] == '\n' && buffer[^2] == '\r' && buffer[^3] == '\n' && buffer[^4] == '\r')
            {
                break;
            }
        }

        var lines = Encoding.ASCII.GetString([.. buffer]).Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines.Skip(1))
        {
            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon > 0)
            {
                headers[line[..colon].Trim().ToLowerInvariant()] = line[(colon + 1)..].Trim();
            }
        }

        return (lines.Length > 0 ? lines[0] : "", headers);
    }

    /// <summary>Sec-WebSocket-Accept [RFC 6455 §4.2.2]. SHA-1 is what the RFC prescribes; it is a handshake check, not security.</summary>
#pragma warning disable CA5350
    private static string AcceptKey(string key) => Convert.ToBase64String(SHA1.HashData(Encoding.ASCII.GetBytes(key + Rfc6455Guid)));
#pragma warning restore CA5350

    private static string Describe(SslProtocols p) => p switch
    {
        SslProtocols.Tls13 => "1.3",
        SslProtocols.Tls12 => "1.2",
        _ => p.ToString(),
    };

    private static string Inner(Exception ex) => ex.InnerException?.Message ?? ex.Message;

    private static string DescribeTlsFailure(AuthenticationException ex)
    {
        var text = (ex.InnerException?.Message ?? ex.Message).ToLowerInvariant();
        if (text.Contains("protocol", StringComparison.Ordinal) || text.Contains("version", StringComparison.Ordinal) || text.Contains("algorithm", StringComparison.Ordinal) || text.Contains("cipher", StringComparison.Ordinal))
        {
            return $"TLS negotiation failed ({ex.InnerException?.Message ?? ex.Message}). BACnet/SC needs TLS 1.3; the hub may only offer TLS 1.2 or a cipher suite this PC does not support.";
        }

        return $"TLS handshake failed: {ex.InnerException?.Message ?? ex.Message}";
    }
}
