using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using BACnetToolbox.Project.Export;

namespace BACnetToolbox.App;

/// <summary>Draws a <see cref="MapLayout"/> to a PNG, with the same boxes, lines and colours as the SVG export.</summary>
public static class MapRenderer
{
    public static void SavePng(MapLayout map, string path, double scale = 1.5)
    {
        var visual = new DrawingVisual();
        var typeface = new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.Normal, FontStretches.Normal);
        var bold = new Typeface(new FontFamily("Segoe UI"), FontStyles.Normal, FontWeights.SemiBold, FontStretches.Normal);
        using (var dc = visual.RenderOpen())
        {
            dc.DrawRectangle(Brushes.White, null, new Rect(0, 0, map.Width, map.Height));
            Text(dc, map.Title, 16, 16, 18, bold, Brush("#111827"), map.Width);
            var pen = new Pen(Brush("#6B7280"), 1.5);
            foreach (var l in map.Lines)
            {
                for (var i = 1; i < l.Points.Count; i++)
                {
                    dc.DrawLine(pen, new Point(l.Points[i - 1].X, l.Points[i - 1].Y), new Point(l.Points[i].X, l.Points[i].Y));
                }
            }

            foreach (var b in map.Boxes)
            {
                var (fill, stroke, text) = NetworkMap.Colours(b.Kind);
                dc.DrawRoundedRectangle(Brush(fill), new Pen(Brush(stroke), 1), new Rect(b.X, b.Y, b.Width, b.Height), 4, 4);
                if (b.Kind == MapBoxKind.Network)
                {
                    var title = Text(dc, b.Title, b.X + 8, b.Y + 5, 13, bold, Brush(text), b.Width);
                    Text(dc, string.Join("  ", b.Lines), b.X + 18 + title, b.Y + 6, 12, typeface, Brush(text), b.Width);
                }
                else
                {
                    Text(dc, NetworkMap.Clip(b.Title, 30), b.X + 8, b.Y + 4, 13, bold, Brush(text), b.Width - 12);
                    for (var i = 0; i < b.Lines.Count; i++)
                    {
                        Text(dc, NetworkMap.Clip(b.Lines[i], 36), b.X + 8, b.Y + 23 + (i * 14), 11, typeface, Brush(text), b.Width - 12);
                    }
                }
            }
        }

        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(map.Width * scale), (int)Math.Ceiling(map.Height * scale), 96 * scale, 96 * scale, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        encoder.Save(file);
    }

    private static double Text(DrawingContext dc, string s, double x, double y, double size, Typeface face, Brush brush, double maxWidth)
    {
        var ft = new FormattedText(s, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, face, size, brush, 1.0)
        {
            MaxTextWidth = Math.Max(10, maxWidth),
            MaxLineCount = 1,
            Trimming = TextTrimming.CharacterEllipsis,
        };
        dc.DrawText(ft, new Point(x, y));
        return ft.Width;
    }

    private static SolidColorBrush Brush(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }
}
