using System.Net;
using Microsoft.Extensions.Primitives;

namespace BACnetToolbox.Api;

/// <summary>
/// Sends HTTP requests to an <see cref="ApiServer"/> through its pipeline in this process, with no socket: the
/// token, routes, levels and errors behave as over the network. For tests (a security product on the development PC
/// rewrites loopback HTTP whose path ends in /mcp).
/// </summary>
internal sealed class InProcessHandler(ApiServer server) : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri!;
        var headers = request.Headers.Select(h => KeyValuePair.Create(h.Key, new StringValues([.. h.Value]))).ToList();
        byte[]? content = null;
        if (request.Content is not null)
        {
            content = await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            headers.AddRange(request.Content.Headers.Where(h => h.Key != "Content-Length").Select(h => KeyValuePair.Create(h.Key, new StringValues([.. h.Value]))));
        }

        headers.Add(KeyValuePair.Create("Host", new StringValues(uri.Authority)));
        var (status, responseHeaders, body) = await server.RunAsync(request.Method.Method, uri.AbsolutePath, uri.Query, headers, content, IPAddress.Loopback, null, cancellationToken).ConfigureAwait(false);
        var response = new HttpResponseMessage((HttpStatusCode)status) { RequestMessage = request, Content = new ByteArrayContent(body) };
        foreach (var (name, value) in responseHeaders)
        {
            if (!response.Headers.TryAddWithoutValidation(name, (IEnumerable<string>)value!))
            {
                response.Content.Headers.TryAddWithoutValidation(name, (IEnumerable<string>)value!);
            }
        }

        return response;
    }
}
