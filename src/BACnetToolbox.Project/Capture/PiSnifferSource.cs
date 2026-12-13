using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;

namespace BACnetToolbox.Project.Capture;

/// <summary>
/// Remote capture source: the BACnetIpPacketSniffer on a Raspberry Pi (FastAPI, REST + WebSocket). Stored packets
/// come from its pcap export; live packets from its WebSocket feed, one JSON object per packet. The JSON layout is
/// read loosely: the raw octets come from the first of <see cref="RawFields"/> present (hex or base64), as a whole
/// Ethernet frame, an IPv4 packet, or the UDP payload alone (IP and UDP headers are then rebuilt from the
/// address fields). Frames come out as Ethernet or raw IPv4 (link type 228) for the same analyzer as local captures.
/// </summary>
public sealed class PiSnifferSource : IDisposable
{
    /// <summary>Paths tried for the pcap export (the use cases name the first, the original plan the second).</summary>
    public static readonly string[] ExportPaths = ["api/export/pcap", "capture/export", "api/capture/export"];

    public static readonly string[] SocketPaths = ["ws", "ws/packets", "api/ws"];

    public static readonly string[] RawFields = ["raw", "raw_hex", "hex", "data", "frame", "packet", "bytes", "payload_hex", "raw_b64", "payload"];

    public const ushort LinkIpv4 = 228;

    private readonly Uri _base;
    private readonly string? _apiKey;
    private readonly HttpClient _http;
    private readonly HashSet<string> _reportedLayouts = [];

    public PiSnifferSource(Uri baseUri, string? apiKey = null, HttpMessageHandler? handler = null)
    {
        _base = baseUri.AbsoluteUri.EndsWith('/') ? baseUri : new Uri(baseUri.AbsoluteUri + "/");
        _apiKey = apiKey;
        _http = handler is null ? new HttpClient() : new HttpClient(handler);
        _http.Timeout = TimeSpan.FromSeconds(30);
        if (apiKey is not null)
        {
            _http.DefaultRequestHeaders.Add("X-API-Key", apiKey);
        }
    }

    /// <summary>Messages about the feed: connects, reconnects, JSON layouts without raw octets.</summary>
    public event Action<string>? Log;

    public long Received { get; private set; }

    public long Undecodable { get; private set; }

    /// <summary>The sniffer's stored packets, via its pcap export.</summary>
    public async Task<IReadOnlyList<CapturedPacket>> ReadStoredAsync(CancellationToken ct = default)
    {
        var problems = new List<string>();
        foreach (var path in ExportPaths)
        {
            using var response = await _http.GetAsync(new Uri(_base, path), HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
            {
                problems.Add($"{path}: {(int)response.StatusCode} {response.ReasonPhrase}");
                continue;
            }

            var bytes = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            using var stream = new MemoryStream(bytes);
            return [.. CaptureReader.Read(stream)];
        }

        throw new InvalidOperationException($"The sniffer at {_base} has no pcap export ({string.Join("; ", problems)}).");
    }

    /// <summary>Live packets until cancelled; reconnects with back-off (1 s doubling to 30 s) when the feed drops.</summary>
    public async IAsyncEnumerable<CapturedPacket> LiveAsync([EnumeratorCancellation] CancellationToken ct = default)
    {
        var delay = TimeSpan.FromSeconds(1);
        var pathIndex = 0;
        while (!ct.IsCancellationRequested)
        {
            using var socket = new ClientWebSocket();
            if (_apiKey is not null)
            {
                socket.Options.SetRequestHeader("X-API-Key", _apiKey);
            }

            var uri = SocketUri(SocketPaths[pathIndex]);
            try
            {
                await socket.ConnectAsync(uri, ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is WebSocketException or HttpRequestException)
            {
                // Try the next known path before backing off.
                pathIndex = (pathIndex + 1) % SocketPaths.Length;
                if (pathIndex != 0)
                {
                    continue;
                }

                Log?.Invoke($"No live feed at {_base} ({ex.Message}); retrying in {delay.TotalSeconds:0} s.");
                await Task.Delay(delay, ct).ConfigureAwait(false);
                delay = TimeSpan.FromSeconds(Math.Min(30, delay.TotalSeconds * 2));
                continue;
            }

            Log?.Invoke($"Live feed connected: {uri}");
            delay = TimeSpan.FromSeconds(1);
            var buffer = new byte[64 * 1024];
            var message = new MemoryStream();
            while (socket.State == WebSocketState.Open && !ct.IsCancellationRequested)
            {
                WebSocketReceiveResult r;
                try
                {
                    r = await socket.ReceiveAsync(buffer, ct).ConfigureAwait(false);
                }
                catch (WebSocketException ex)
                {
                    Log?.Invoke("Live feed dropped: " + ex.Message);
                    break;
                }

                if (r.MessageType == WebSocketMessageType.Close)
                {
                    Log?.Invoke("Live feed closed by the sniffer.");
                    break;
                }

                message.Write(buffer, 0, r.Count);
                if (!r.EndOfMessage)
                {
                    continue;
                }

                var text = Encoding.UTF8.GetString(message.GetBuffer(), 0, (int)message.Length);
                message.SetLength(0);
                foreach (var packet in Parse(text))
                {
                    yield return packet;
                }
            }
        }
    }

    private Uri SocketUri(string path)
    {
        var b = new UriBuilder(new Uri(_base, path)) { Scheme = _base.Scheme == "https" ? "wss" : "ws" };
        return b.Uri;
    }

    /// <summary>Packets in one WebSocket message: an object, an array of objects, or {"packets": [...]}.</summary>
    public IEnumerable<CapturedPacket> Parse(string json)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            Undecodable++;
            yield break;
        }

        using (doc)
        {
            var items = doc.RootElement.ValueKind switch
            {
                JsonValueKind.Array => doc.RootElement.EnumerateArray().ToList(),
                JsonValueKind.Object when doc.RootElement.TryGetProperty("packets", out var list) && list.ValueKind == JsonValueKind.Array => list.EnumerateArray().ToList(),
                JsonValueKind.Object when doc.RootElement.TryGetProperty("packet", out var one) && one.ValueKind == JsonValueKind.Object => [one],
                JsonValueKind.Object => [doc.RootElement],
                _ => [],
            };
            foreach (var item in items)
            {
                Received++;
                if (FromJson(item) is { } p)
                {
                    yield return p;
                }
                else
                {
                    Undecodable++;
                    var layout = string.Join(",", item.ValueKind == JsonValueKind.Object ? item.EnumerateObject().Select(x => x.Name) : []);
                    if (_reportedLayouts.Add(layout))
                    {
                        Log?.Invoke($"Live packets without raw octets (fields: {layout}); they are counted but not decoded.");
                    }
                }
            }
        }
    }

    private static CapturedPacket? FromJson(JsonElement e)
    {
        if (e.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var time = Timestamp(e);
        foreach (var field in RawFields)
        {
            if (!e.TryGetProperty(field, out var v) || v.ValueKind != JsonValueKind.String || Octets(v.GetString()!) is not { Length: > 0 } raw)
            {
                continue;
            }

            // A whole Ethernet frame (IPv4 or 802.1Q ethertype), an IPv4 packet, or the UDP payload (BVLL).
            if (raw.Length >= 34 && BinaryPrimitives.ReadUInt16BigEndian(raw.AsSpan(12)) is 0x0800 or 0x8100)
            {
                return new CapturedPacket(time, raw, LinkTypes.Ethernet);
            }

            if (raw[0] >> 4 == 4 && raw.Length >= 28)
            {
                return new CapturedPacket(time, raw, LinkIpv4);
            }

            if (raw[0] is 0x81 or 0x82 && Endpoint(e, "src") is { } src && Endpoint(e, "dst") is { } dst)
            {
                return new CapturedPacket(time, Ipv4Udp(src, dst, raw), LinkIpv4);
            }
        }

        return null;
    }

    private static byte[]? Octets(string text)
    {
        var t = text.Replace(" ", "", StringComparison.Ordinal).Replace(":", "", StringComparison.Ordinal);
        if (t.Length % 2 == 0 && t.All(Uri.IsHexDigit))
        {
            return Convert.FromHexString(t);
        }

        try
        {
            return Convert.FromBase64String(text);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static DateTime Timestamp(JsonElement e)
    {
        foreach (var name in new[] { "timestamp", "time", "ts" })
        {
            if (!e.TryGetProperty(name, out var t))
            {
                continue;
            }

            if (t.ValueKind == JsonValueKind.Number && t.TryGetDouble(out var epoch))
            {
                return DateTime.UnixEpoch.AddTicks((long)(epoch * TimeSpan.TicksPerSecond));
            }

            if (t.ValueKind == JsonValueKind.String && DateTime.TryParse(t.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var dt))
            {
                return dt;
            }
        }

        return DateTime.UtcNow;
    }

    private static IPEndPoint? Endpoint(JsonElement e, string side)
    {
        var ip = e.TryGetProperty($"{side}_ip", out var i) ? i.GetString() : e.TryGetProperty(side, out var s) ? s.GetString() : null;
        int port = e.TryGetProperty($"{side}_port", out var p) && p.TryGetInt32(out var n) ? n : 47808;
        return ip is not null && IPAddress.TryParse(ip, out var addr) ? new IPEndPoint(addr, port) : null;
    }

    /// <summary>An IPv4 + UDP packet around <paramref name="payload"/> (checksums zero, which receivers accept for UDP).</summary>
    public static byte[] Ipv4Udp(IPEndPoint src, IPEndPoint dst, ReadOnlySpan<byte> payload)
    {
        var p = new byte[28 + payload.Length];
        p[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(2), (ushort)p.Length);
        p[8] = 64;
        p[9] = 17;
        src.Address.MapToIPv4().GetAddressBytes().CopyTo(p, 12);
        dst.Address.MapToIPv4().GetAddressBytes().CopyTo(p, 16);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(20), (ushort)src.Port);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(22), (ushort)dst.Port);
        BinaryPrimitives.WriteUInt16BigEndian(p.AsSpan(24), (ushort)(8 + payload.Length));
        payload.CopyTo(p.AsSpan(28));
        return p;
    }

    public void Dispose() => _http.Dispose();
}
