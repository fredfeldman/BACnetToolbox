using System.Globalization;
using System.Security;
using System.Text;
using BACnetToolbox.Project.Model;

namespace BACnetToolbox.Project.Export;

public enum MapBoxKind
{
    Network,
    Router,
    Device,
    DeviceProblem,
}

/// <summary>A box on the map: a network's title bar, a router or a device.</summary>
public sealed record MapBox(MapBoxKind Kind, double X, double Y, double Width, double Height, string Title, IReadOnlyList<string> Lines);

/// <summary>A line between boxes, as a polyline.</summary>
public sealed record MapLine(IReadOnlyList<(double X, double Y)> Points);

/// <summary>A drawn network map: where every box and line goes. SVG here; the app draws the same layout to PNG.</summary>
public sealed record MapLayout(double Width, double Height, string Title, IReadOnlyList<MapBox> Boxes, IReadOnlyList<MapLine> Lines);

/// <summary>
/// The network map [PLAN §3.11]: every network as a band with its devices in a grid under its title bar,
/// the routers in a column on the left, wired from the network they sit on to the networks they reach.
/// Devices that did not answer are drawn in the warning colour.
/// </summary>
public static class NetworkMap
{
    private const double Margin = 16;
    private const double RouterColumn = 190;
    private const double BoxWidth = 230;
    private const double BoxHeight = 58;
    private const double Gap = 10;
    private const double BarHeight = 28;
    private const int Columns = 4;

    public static MapLayout Layout(SiteSnapshot site, string title)
    {
        var boxes = new List<MapBox>();
        var lines = new List<MapLine>();
        var networks = site.Devices.Select(d => d.Network).Append(null)
            .Concat(site.Routers.SelectMany(r => r.Networks.Select(n => (ushort?)n)))
            .Distinct().OrderBy(n => n.HasValue).ThenBy(n => n).ToList();

        var left = Margin + (site.Routers.Count > 0 ? RouterColumn : 0);
        var bandWidth = (Columns * BoxWidth) + ((Columns - 1) * Gap);
        var y = Margin + 30; // room for the title
        var bars = new Dictionary<int, double>(); // network number, -1 for this network
        foreach (var net in networks)
        {
            var devices = site.Devices.Where(d => d.Network == net).OrderBy(d => d.Instance).ToList();
            var routerNote = net is null ? "" : site.Routers.FirstOrDefault(r => r.Networks.Contains(net.Value)) is { } via ? $" · via router {via.Address}" : "";
            var barTitle = net is null ? "This network" : string.Create(CultureInfo.InvariantCulture, $"Network {net}");
            boxes.Add(new MapBox(MapBoxKind.Network, left, y, bandWidth, BarHeight, barTitle,
                [string.Create(CultureInfo.InvariantCulture, $"{devices.Count} device{(devices.Count == 1 ? "" : "s")}{routerNote}")]));
            bars[net ?? -1] = y + (BarHeight / 2);
            y += BarHeight + Gap;
            for (var i = 0; i < devices.Count; i++)
            {
                var d = devices[i];
                var col = i % Columns;
                var row = i / Columns;
                var name = string.IsNullOrWhiteSpace(d.Name) ? $"Device {d.Instance}" : d.Name;
                var detail = new List<string>
                {
                    string.Create(CultureInfo.InvariantCulture, $"{d.Instance} · {(d.Network is null ? d.Address : "mac " + MacText(d.NetworkMac))}"),
                    string.IsNullOrEmpty(d.Problem)
                        ? Join(d.VendorName.Length > 0 ? d.VendorName : $"vendor {d.VendorId}", d.Model)
                        : d.Problem,
                };
                boxes.Add(new MapBox(string.IsNullOrEmpty(d.Problem) ? MapBoxKind.Device : MapBoxKind.DeviceProblem,
                    left + (col * (BoxWidth + Gap)), y + (row * (BoxHeight + Gap)), BoxWidth, BoxHeight, name, detail));
            }

            var rows = (devices.Count + Columns - 1) / Columns;
            y += (rows * (BoxHeight + Gap)) + (Gap * 2);
        }

        // Routers on the left, level with the local network, wired to each network they reach.
        var ry = Margin + 30;
        foreach (var r in site.Routers)
        {
            var box = new MapBox(MapBoxKind.Router, Margin, ry, RouterColumn - 30, BoxHeight, "Router",
                [r.Address, "to " + string.Join(", ", r.Networks)]);
            boxes.Add(box);
            var x0 = box.X + box.Width;
            var yc = box.Y + (box.Height / 2);
            var trunk = x0 + 12;
            lines.Add(new MapLine([(x0, yc), (trunk, yc), (trunk, bars[-1]), (left, bars[-1])]));
            foreach (var n in r.Networks)
            {
                if (bars.TryGetValue(n, out var by))
                {
                    lines.Add(new MapLine([(x0, yc), (trunk, yc), (trunk, by), (left, by)]));
                }
            }

            ry += BoxHeight + Gap;
        }

        var height = Math.Max(y, ry) + Margin;
        return new MapLayout(left + bandWidth + Margin, height, title, boxes, lines);
    }

    private static string Join(string a, string b) => b.Length == 0 ? a : $"{a} · {b}";

    private static string MacText(string hex) => hex.Length == 2 ? Convert.ToByte(hex, 16).ToString(CultureInfo.InvariantCulture) : hex;

    // ---- SVG -----------------------------------------------------------------------------------

    public static string ToSvg(MapLayout map)
    {
        var inv = CultureInfo.InvariantCulture;
        var sb = new StringBuilder();
        sb.Append(inv, $"""<svg xmlns="http://www.w3.org/2000/svg" width="{map.Width:0}" height="{map.Height:0}" viewBox="0 0 {map.Width:0} {map.Height:0}" font-family="Segoe UI, Arial, sans-serif">""").Append('\n');
        sb.Append(inv, $"""<rect width="100%" height="100%" fill="#FFFFFF"/>""").Append('\n');
        sb.Append(inv, $"""<text x="{Margin}" y="{Margin + 16}" font-size="18" font-weight="600" fill="#111827">{Esc(map.Title)}</text>""").Append('\n');
        foreach (var l in map.Lines)
        {
            sb.Append(inv, $"""<polyline points="{string.Join(" ", l.Points.Select(p => string.Create(inv, $"{p.X:0.#},{p.Y:0.#}")))}" fill="none" stroke="#6B7280" stroke-width="1.5"/>""").Append('\n');
        }

        foreach (var b in map.Boxes)
        {
            var (fill, stroke, text) = Colours(b.Kind);
            sb.Append(inv, $"""<g><rect x="{b.X:0.#}" y="{b.Y:0.#}" width="{b.Width:0.#}" height="{b.Height:0.#}" rx="4" fill="{fill}" stroke="{stroke}"/>""");
            if (b.Kind == MapBoxKind.Network)
            {
                sb.Append(inv, $"""<text x="{b.X + 8:0.#}" y="{b.Y + 19:0.#}" font-size="13" font-weight="600" fill="{text}">{Esc(b.Title)}<tspan font-weight="400" dx="10">{Esc(string.Join("  ", b.Lines))}</tspan></text>""");
            }
            else
            {
                sb.Append(inv, $"""<text x="{b.X + 8:0.#}" y="{b.Y + 18:0.#}" font-size="13" font-weight="600" fill="{text}">{Esc(Clip(b.Title, 30))}</text>""");
                for (var i = 0; i < b.Lines.Count; i++)
                {
                    sb.Append(inv, $"""<text x="{b.X + 8:0.#}" y="{b.Y + 34 + (i * 14):0.#}" font-size="11" fill="{text}">{Esc(Clip(b.Lines[i], 36))}</text>""");
                }
            }

            sb.Append("</g>\n");
        }

        sb.Append("</svg>\n");
        return sb.ToString();
    }

    public static (string Fill, string Stroke, string Text) Colours(MapBoxKind kind) => kind switch
    {
        MapBoxKind.Network => ("#1F6FB2", "#1F6FB2", "#FFFFFF"),
        MapBoxKind.Router => ("#EEF2FF", "#4F46E5", "#1E1B4B"),
        MapBoxKind.DeviceProblem => ("#FEF3F2", "#B42318", "#7A271A"),
        _ => ("#F4F6F8", "#9CA3AF", "#111827"),
    };

    public static string Clip(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private static string Esc(string s) => SecurityElement.Escape(s) ?? "";
}
