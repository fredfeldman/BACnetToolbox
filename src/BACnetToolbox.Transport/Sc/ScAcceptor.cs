using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using BACnetToolbox.Datalink.Sc;
using BACnetToolbox.Protocol;

namespace BACnetToolbox.Transport.Sc;

/// <summary>A connection that passed TLS, the WebSocket upgrade and sent a well-formed Connect-Request (not yet answered).</summary>
public sealed record ScAccepted(ScConnection Connection, ScMessage Request, string CertificateName);

/// <summary>
/// Server side of a BACnet/SC connection, shared by the hub function and by nodes accepting direct connections:
/// TLS 1.3 with a mandatory client certificate checked against the site CA, the HTTP Upgrade for one
/// sub-protocol, and the first message, which must be a Connect-Request from a unicast VMAC.
/// </summary>
public static class ScAcceptor
{
    /// <param name="refuse">Called with the step, a plain reason, the certificate problem and the error code when the connection is refused.</param>
    /// <returns>The accepted connection, or null when it was refused (everything is disposed then).</returns>
    public static async Task<ScAccepted?> AcceptAsync(Stream transport, IPEndPoint remote, TcpClient? client, ScTlsOptions tls, string subProtocol, ushort maxBvlcLength,
        TimeSpan timeout, Action<ScTraffic>? traffic, Action<ScConnectStep, string, ScCertProblem?, ErrorCode?> refuse, CancellationToken ct)
    {
        ScCertProblem? problem = null;
        var ssl = new SslStream(transport, false, ScCertificates.Validator(tls.TrustedCas, peerIsServer: false, p => problem = p, tls.Clock));
        ScConnection? conn = null;
        try
        {
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
            wait.CancelAfter(timeout);
            try
            {
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = tls.Certificate,
                    ClientCertificateRequired = true,
                    EnabledSslProtocols = SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                }, wait.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is AuthenticationException or IOException or OperationCanceledException)
            {
                refuse(ScConnectStep.Tls, problem?.Message ?? $"TLS handshake failed: {ex.InnerException?.Message ?? ex.Message}", problem, problem?.Code ?? ErrorCode.TlsError);
                await ssl.DisposeAsync().ConfigureAwait(false);
                client?.Dispose();
                return null;
            }

            var cert = ssl.RemoteCertificate is { } rc ? X509CertificateLoader.LoadCertificate(rc.GetRawCertData()) : null;
            var certName = cert?.GetNameInfo(X509NameType.SimpleName, false) ?? "?";
            var (ws, refusal) = await ScWebSocket.AcceptAsync(ssl, subProtocol, wait.Token).ConfigureAwait(false);
            if (ws is null)
            {
                refuse(ScConnectStep.WebSocketUpgrade, refusal!, null, ErrorCode.HttpWebsocketHeaderError);
                await ssl.DisposeAsync().ConfigureAwait(false);
                client?.Dispose();
                return null;
            }

            conn = new ScConnection(ws, remote, $"peer {remote}", maxBvlcLength);
            if (traffic is not null)
            {
                conn.Traffic += traffic;
            }

            ScMessage request;
            try
            {
                request = await conn.ReceiveOneAsync(wait.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or InvalidDataException or System.Net.WebSockets.WebSocketException)
            {
                refuse(ScConnectStep.ConnectRequest, $"no valid Connect-Request ({ex.Message})", null, null);
                await conn.DisposeAsync().ConfigureAwait(false);
                return null;
            }

            if (request.Function != ScFunction.ConnectRequest || request.Connect is null)
            {
                await conn.SendAsync(ScMessage.Nak(request.Function, request.MessageId, ErrorCode.UnexpectedData, "expected Connect-Request"), ct).ConfigureAwait(false);
                refuse(ScConnectStep.ConnectRequest, $"first message was {request.Function}, not Connect-Request", null, ErrorCode.UnexpectedData);
                await conn.DisposeAsync().ConfigureAwait(false);
                return null;
            }

            if (request.Connect.Vmac.IsBroadcast)
            {
                await conn.SendAsync(ScMessage.Nak(ScFunction.ConnectRequest, request.MessageId, ErrorCode.ParameterOutOfRange, "the broadcast VMAC cannot be a node's VMAC"), ct).ConfigureAwait(false);
                refuse(ScConnectStep.ConnectRequest, "peer used the broadcast VMAC", null, ErrorCode.ParameterOutOfRange);
                await conn.DisposeAsync().ConfigureAwait(false);
                return null;
            }

            return new ScAccepted(conn, request, certName);
        }
        catch (Exception ex) when (ex is IOException or System.Net.WebSockets.WebSocketException or OperationCanceledException or ObjectDisposedException)
        {
            refuse(ScConnectStep.WebSocketUpgrade, $"connection failed: {ex.Message}", null, null);
            if (conn is not null)
            {
                await conn.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                await ssl.DisposeAsync().ConfigureAwait(false);
                client?.Dispose();
            }

            return null;
        }
    }
}
