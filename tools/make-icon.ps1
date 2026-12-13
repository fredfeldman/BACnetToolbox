<#
.SYNOPSIS
  Draw the BACnet Tool Box icon and write it as a multi-size .ico (16–256 px).

.DESCRIPTION
  A blue rounded square with a white BACnet trunk: a controller (orange) on top, a bus, and three devices hanging
  off it. Every size is drawn on its own canvas, with line widths snapped to whole pixels, so 16 px stays crisp.
  Sizes below 256 are stored as 32-bit DIBs (what every Windows icon reader understands); 256 px as PNG.
  Also writes icon-256.png next to the .ico for documentation.

.EXAMPLE
  .\tools\make-icon.ps1
#>
param([string]$Out = (Join-Path $PSScriptRoot "..\src\BACnetToolbox.App\Assets\BACnetToolBox.ico"))

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

function New-RoundedRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = 2 * $r
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

function Draw-Icon([int]$s) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    # Background: rounded square with a top-to-bottom blue gradient (the app's accent, #1F6FB2).
    $m = [Math]::Max(0.5, $s * 0.03)
    $bg = New-RoundedRect $m $m ($s - 2 * $m) ($s - 2 * $m) ([single]($s * 0.19))
    $rect = New-Object System.Drawing.RectangleF 0, 0, $s, $s
    $grad = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(255, 0x34, 0x8A, 0xD4)), ([System.Drawing.Color]::FromArgb(255, 0x17, 0x55, 0x8E)), 90
    $g.FillPath($grad, $bg)

    $white = [System.Drawing.Color]::White
    $orange = [System.Drawing.Color]::FromArgb(255, 0xF5, 0x9E, 0x0B)
    $line = [single][Math]::Max(1, [Math]::Round($s * 0.055))
    $pen = New-Object System.Drawing.Pen $white, $line
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round

    # Geometry in fractions of the size, snapped to pixel centres for small sizes.
    function P([double]$f) { if ($s -le 32) { [single]([Math]::Round($f * $s - 0.5) + 0.5) } else { [single]($f * $s) } }
    $cx = P 0.5
    $busY = P 0.52
    $left = P 0.22
    $right = P 0.78
    $devY = P 0.74

    # Controller on top, joined to the bus.
    $cr = [single]([Math]::Max(1.5, $s * 0.12))
    $topY = P 0.27
    $g.DrawLine($pen, $cx, $topY, $cx, $busY)
    # The bus and three drops.
    $g.DrawLine($pen, $left, $busY, $right, $busY)
    foreach ($x in $left, $cx, $right) { $g.DrawLine($pen, $x, $busY, $x, $devY) }

    $ring = [single][Math]::Max(1, [Math]::Round($s * 0.035))
    $g.FillEllipse((New-Object System.Drawing.SolidBrush $orange), $cx - $cr, $topY - $cr, 2 * $cr, 2 * $cr)
    if ($s -ge 32) {
        $g.DrawEllipse((New-Object System.Drawing.Pen $white, $ring), $cx - $cr, $topY - $cr, 2 * $cr, 2 * $cr)
    }

    # Three devices: white rounded squares.
    $dw = [single]([Math]::Max(3, [Math]::Round($s * 0.17)))
    foreach ($x in $left, $cx, $right) {
        $dev = New-RoundedRect ($x - $dw / 2) ($devY - $dw / 2) $dw $dw ([single]([Math]::Max(0.5, $dw * 0.22)))
        $g.FillPath((New-Object System.Drawing.SolidBrush $white), $dev)
    }

    $g.Dispose()
    return $bmp
}

function Get-Png([System.Drawing.Bitmap]$bmp) {
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    return $ms.ToArray()
}

function Get-Dib([System.Drawing.Bitmap]$bmp) {
    # BITMAPINFOHEADER, height doubled (XOR + AND masks), 32-bit BGRA bottom-up, then an all-zero AND mask.
    $s = $bmp.Width
    $ms = New-Object System.IO.MemoryStream
    $w = New-Object System.IO.BinaryWriter $ms
    $maskRow = [int]([Math]::Ceiling($s / 32.0) * 4)
    $w.Write([int]40); $w.Write([int]$s); $w.Write([int]($s * 2)); $w.Write([int16]1); $w.Write([int16]32)
    $w.Write([int]0); $w.Write([int]($s * $s * 4 + $maskRow * $s)); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0); $w.Write([int]0)
    for ($y = $s - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $s; $x++) {
            $c = $bmp.GetPixel($x, $y)
            $w.Write([byte]$c.B); $w.Write([byte]$c.G); $w.Write([byte]$c.R); $w.Write([byte]$c.A)
        }
    }
    $w.Write((New-Object byte[] ($maskRow * $s)))
    $w.Flush()
    return $ms.ToArray()
}

$Out = [System.IO.Path]::GetFullPath($Out)
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = foreach ($s in $sizes) {
    $bmp = Draw-Icon $s
    if ($s -eq 256) { $data = Get-Png $bmp; $bmp.Save((Join-Path (Split-Path $Out) "icon-256.png")) } else { $data = Get-Dib $bmp }
    $bmp.Dispose()
    [pscustomobject]@{ Size = $s; Data = [byte[]]$data }
}

$fs = [System.IO.File]::Create($Out)
$w = New-Object System.IO.BinaryWriter $fs
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($i in $images) {
    $d = if ($i.Size -ge 256) { 0 } else { $i.Size }
    $w.Write([byte]$d); $w.Write([byte]$d); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([int16]1); $w.Write([int16]32); $w.Write([int]$i.Data.Length); $w.Write([int]$offset)
    $offset += $i.Data.Length
}
foreach ($i in $images) { $w.Write($i.Data) }
$w.Dispose()
Write-Host "Wrote $Out ($($sizes -join ', ') px)."
