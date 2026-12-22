<#
.SYNOPSIS
  CI sample: start the integration API on loopback, have it start a simulated device, run ci_check.py and site_check.py
  against it, stop the API (the simulator stops with it).

.DESCRIPTION
  Nothing leaves this computer: the API, its simulator and the check all use 127.0.0.1. The simulator answers Who-Is
  directly, so it is found where loopback broadcasts do not arrive.
  Writes results.xml, the test reports (JUnit and HTML) and api-audit.jsonl into -OutDir. Exit code 0 when every check passes.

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
$scripts = Join-Path $here "..\python"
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

$api = Start-Bactb @("serve", "--connect", "-i", "127.0.0.1", "--port", "$ClientPort", "--http-port", "$HttpPort",
    "--allow-writes", "--audit", (Join-Path $OutDir "api-audit.jsonl"), "--duration", "10m") "serve"
try {
    $headers = @{ Authorization = "Bearer $env:BACTB_API_TOKEN" }
    $until = (Get-Date).AddSeconds(30)
    while ($true) {
        try { Invoke-RestMethod "$($env:BACTB_API_URL)status" -Headers $headers -TimeoutSec 2 | Out-Null; break }
        catch { if ((Get-Date) -gt $until) { throw "The API did not start: see serve.err.log" }; Start-Sleep -Milliseconds 300 }
    }

    # The API runs the simulated device: on 127.0.0.1 the read level is enough.
    & $Python (Join-Path $scripts "simulators.py") start --instance $Device --objects ai:2,av:2,bo:1 --port $SimPort
    if ($LASTEXITCODE -ne 0) { throw "The API did not start the simulated device." }

    # Both run, so one failure does not hide the other's results.
    & $Python (Join-Path $scripts "ci_check.py") --device $Device --address "127.0.0.1:$SimPort" --junit (Join-Path $OutDir "results.xml")
    $code = $LASTEXITCODE
    & $Python (Join-Path $scripts "site_check.py") --address "127.0.0.1:$SimPort" --out $OutDir --ede $Device `
        --sequence $Device (Join-Path $scripts "read_only_test.yaml") --compliance $Device --soak $Device --duration 10s
    if ($LASTEXITCODE -ne 0) { $code = 1 }
}
finally {
    if (-not $api.HasExited) { Stop-Process -Id $api.Id }
    Remove-Item Env:BACTB_API_TOKEN, Env:BACTB_API_URL
}
exit $code
