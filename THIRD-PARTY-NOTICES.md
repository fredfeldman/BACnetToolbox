# Third-party notices

## YABE — Yet Another BACnet Explorer (MIT)

Copyright (C) 2014 Morten Kvistgaard and contributors. MIT License (full text in `LICENSE` of the YABE project, reproduced below).

Used for: the numeric values of the BACnet enumerations in
`src/BACnetToolbox.Protocol/Enums/*.g.cs`. These were generated from YABE's `Yabe/BACnetBase.cs` by
`tools/gen-enums.py`, with names converted to .NET style. The values themselves are defined by
ANSI/ASHRAE 135. YABE's header notes that parts of its base file were ported from the
bacnet-stack project (bacnet.sourceforge.net). Only enumeration numbers and names are used here,
not code.

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
> associated documentation files (the "Software"), to deal in the Software without restriction,
> including without limitation the rights to use, copy, modify, merge, publish, distribute,
> sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions: The above copyright notice and this
> permission notice shall be included in all copies or substantial portions of the Software.
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

## NuGet packages

| Package | License | Used by |
|---------|---------|---------|
| xunit, xunit.runner.visualstudio | Apache-2.0 | tests only |
| Microsoft.NET.Test.Sdk, coverlet.collector | MIT | tests only |
| System.IO.Ports | MIT | Transport (MS/TP serial capture) |
| CommunityToolkit.Mvvm | MIT | App (view models) |
| ScottPlot, ScottPlot.WPF | MIT | App (trend log chart) |
| Microsoft.CodeAnalysis.CSharp.Scripting (with Microsoft.CodeAnalysis.Common, .CSharp, .Scripting.Common, .Analyzers) | MIT | Scripting (C# scripts in emulated devices) |
| SkiaSharp, SkiaSharp.Views.WPF (via ScottPlot) | MIT | App (chart rendering) |
| YamlDotNet | MIT | Engine (YAML test sequences) |
| System.CommandLine | MIT | Cli (`bactb` command-line parsing) |
| HarfBuzzSharp, SkiaSharp.HarfBuzz (via ScottPlot; native `libHarfBuzzSharp.dll` includes HarfBuzz, "Old MIT" licence) | MIT | App (text shaping in charts) |
| OpenTK (Core, Graphics, Mathematics, Windowing, Input, Compute, Audio.OpenAL; via ScottPlot.WPF) | MIT | App (shipped with the chart control; the OpenGL chart is not used) |
| OpenTK.GLWpfControl (via ScottPlot.WPF) | MIT | App (shipped with the chart control; not used) |
| GLFW (native `glfw3.dll`, via OpenTK) | zlib | App (shipped with OpenTK; not used) |

BACnet/SC and BACnet/IPv6 (M9) add no packages: WebSocket, TLS 1.3 and certificates come from .NET itself.
The integration API (`bactb serve`) adds no packages either: it uses ASP.NET Core (Kestrel, minimal APIs), the shared framework that ships with .NET (MIT), and its OpenAPI description is written by hand.

## Build tools (not linked)

| Tool | License | Used for |
|------|---------|----------|
| Inno Setup 6 | Inno Setup License (permissive, BSD-style) | `deploy/windows/installer.iss` builds the installer; its setup stub is part of `BACnetToolBox-…-setup.exe` |
| Windows SDK signtool | Microsoft SDK licence | optional signing in `deploy/windows/build.ps1`; not redistributed |

The .NET runtime, with ASP.NET Core for `bactb`, is bundled in the self-contained release (MIT, © .NET Foundation and contributors).
Npcap is not bundled; the installer only points to it.
