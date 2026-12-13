<#
.SYNOPSIS
  Build the Windows release of BACnet Tool Box: a portable zip and an installer (Inno Setup), optionally signed.

.DESCRIPTION
  Publishes the WPF app (BACnetToolBox.exe) and the CLI (bactb.exe) self-contained for win-x64 into one folder.
  The folder is not single-file: the Roslyn script engine needs the assemblies as files.
  Then it zips the folder (portable: unzip and run, nothing installed) and compiles installer.iss with ISCC.

  Signing is optional. With -SignThumbprint, every exe/dll we built and the installer are signed with that
  code-signing certificate from the Windows certificate store (the key never leaves the store), with an
  RFC 3161 timestamp. Without it the outputs are unsigned and the script says so.

.EXAMPLE
  .\deploy\windows\build.ps1
  .\deploy\windows\build.ps1 -SignThumbprint 0123ABCD... -TimestampUrl http://timestamp.digicert.com
#>
param(
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$SignThumbprint,
    [string]$TimestampUrl = "http://timestamp.digicert.com",
    [switch]$SkipInstaller
)

$ErrorActionPreference = "Stop"
$root = (Resolve-Path "$PSScriptRoot\..\..").Path
$out = Join-Path $root "out"
$stage = Join-Path $out "BACnetToolBox-$Runtime"

[xml]$props = Get-Content (Join-Path $root "Directory.Build.props")
$version = ($props.Project.PropertyGroup | Where-Object { $_.Version } | Select-Object -First 1).Version
Write-Host "BACnet Tool Box $version ($Runtime, $Configuration)"

if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force $stage | Out-Null

foreach ($project in "src\BACnetToolbox.App\BACnetToolbox.App.csproj", "src\BACnetToolbox.Cli\BACnetToolbox.Cli.csproj") {
    dotnet publish (Join-Path $root $project) -c $Configuration -r $Runtime --self-contained true -o $stage -p:DebugType=none -p:GenerateDocumentationFile=false
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish $project failed" }
}

Copy-Item (Join-Path $root "LICENSE") $stage
Copy-Item (Join-Path $root "THIRD-PARTY-NOTICES.md") $stage

function Find-SignTool {
    $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    Get-ChildItem $kits -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match "\\x64\\" } | Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}

function Invoke-Sign([string[]]$files) {
    if (-not $SignThumbprint) { return }
    $signtool = Find-SignTool
    if (-not $signtool) { throw "signtool.exe not found (install the Windows SDK)." }
    & $signtool sign /sha1 $SignThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 /d "BACnet Tool Box" $files
    if ($LASTEXITCODE -ne 0) { throw "signing failed" }
}

# Sign only our own binaries; the .NET runtime files are already signed by Microsoft.
$ours = Get-ChildItem $stage -Include "BACnetToolBox.exe", "bactb.exe", "BACnetToolBox*.dll", "bactb.dll" -Recurse | Select-Object -ExpandProperty FullName
Invoke-Sign $ours

$zip = Join-Path $out "BACnetToolBox-$version-$Runtime-portable.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path "$stage\*" -DestinationPath $zip
Write-Host "Portable: $zip"

if (-not $SkipInstaller) {
    $iscc = @("${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe", "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $iscc) { throw "Inno Setup 6 (ISCC.exe) not found; install it or use -SkipInstaller." }
    & $iscc "/DAppVersion=$version" "/DSourceDir=$stage" "/DOutputDir=$out" (Join-Path $PSScriptRoot "installer.iss")
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed" }
    $setup = Join-Path $out "BACnetToolBox-$version-setup.exe"
    Invoke-Sign @($setup)
    Write-Host "Installer: $setup"
}

if (-not $SignThumbprint) {
    Write-Warning "Outputs are NOT signed. Pass -SignThumbprint <code-signing certificate thumbprint> for a signed release."
}
