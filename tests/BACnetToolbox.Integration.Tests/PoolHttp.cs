using System.Net.Http.Headers;

namespace BACnetToolbox.Integration.Tests;

/// <summary>
/// Sends each request from the thread pool. xUnit runs a test's continuations on short-lived worker threads, and
/// Windows cancels socket I/O started on a thread when it exits (SocketException 995, "thread exit"): a response
/// that takes longer than the thread lives (a device read or write through the API) would lose its connection.
/// </summary>
internal sealed class PoolHandler : DelegatingHandler
{
    public PoolHandler()
        : base(new SocketsHttpHandler())
    {
    }

    /// <summary>A client for the API at <paramref name="url"/> with the token and a client name.</summary>
    public static HttpClient Client(Uri url, string token, string name)
    {
        var http = new HttpClient(new PoolHandler()) { BaseAddress = url, Timeout = TimeSpan.FromSeconds(20) };
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        http.DefaultRequestHeaders.Add("X-Client-Name", name);
        return http;
    }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.Run(() => base.SendAsync(request, cancellationToken), cancellationToken);
}
