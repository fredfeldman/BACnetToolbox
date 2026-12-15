<#
.SYNOPSIS
  CI sample: start a simulated device and the integration API on loopback, run ci_check.py against them, stop both.

.DESCRIPTION
  Nothing leaves this computer: the simulator, the API and the check all use 127.0.0.1. The simulator answers Who-Is
  directly (--iam-to-asker), so it is found where loopback broadcasts do not arrive.
  Writes results.xml (JUnit) and api-audit.jsonl into -OutDir. Exit code 0 when every check passes.

.EXAMPLE
  ./examples/ci/run-check.ps1 -Bactb ./bactb.exe
.EXAMPLE
  ./examples/ci/run-check.ps1 -Bactb src/BACnetToolbox.Cli/bin/Release/net10.0/bactb.dll
#>
param(
    [string]$Bactb = "bactb",
    [string]$Python = "python",
    [string]$OutDir = ".",
    [uint32]$Device = 4401,
    [int]$SimPort = 47809,
    [int]$ClientPort = 47808,
    [int]$HttpPort = 47880
)

$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$check = Join-Path $here "..\python\ci_check.py"
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

function Start-Bactb([string[]]$Arguments, [string]$Name) {
    $file, $rest = if ($Bactb -like "*.dll") { "dotnet", (@($Bactb) + $Arguments) } else { $Bactb, $Arguments }
    # Windows PowerShell does not quote arguments with spaces for Start-Process.
    $quoted = $rest | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }
    Start-Process $file -ArgumentList $quoted -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $OutDir "$Name.out.log") -RedirectStandardError (Join-Path $OutDir "$Name.err.log")
}

# A token for this run only; never printed.
$bytes = [byte[]]::new(32); $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($bytes); $rng.Dispose()
$env:BACTB_API_TOKEN = [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')
$env:BACTB_API_URL = "http://127.0.0.1:$HttpPort/api/v1/"

$sim = Start-Bactb @("sim", "-i", "127.0.0.1", "--port", "$SimPort", "--instance", "$Device", "--objects", "ai:2,av:2,bo:1",
    "--iam-to-asker", "-q", "--duration", "10m") "sim"
$api = Start-Bactb @("serve", "--connect", "-i", "127.0.0.1", "--port", "$ClientPort", "--http-port", "$HttpPort",
    "--allow-writes", "--audit", (Join-Path $OutDir "api-audit.jsonl"), "--duration", "10m") "serve"
try {
    $headers = @{ Authorization = "Bearer $env:BACTB_API_TOKEN" }
    $until = (Get-Date).AddSeconds(30)
    while ($true) {
        try { Invoke-RestMethod "$($env:BACTB_API_URL)status" -Headers $headers -TimeoutSec 2 | Out-Null; break }
        catch { if ((Get-Date) -gt $until) { throw "The API did not start: see serve.err.log" }; Start-Sleep -Milliseconds 300 }
    }

    & $Python $check --device $Device --address "127.0.0.1:$SimPort" --junit (Join-Path $OutDir "results.xml")
    $code = $LASTEXITCODE
}
finally {
    foreach ($p in $api, $sim) { if (-not $p.HasExited) { Stop-Process -Id $p.Id } }
    Remove-Item Env:BACTB_API_TOKEN, Env:BACTB_API_URL
}
exit $code
