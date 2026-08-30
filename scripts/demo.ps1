# The full demo, for Windows, where `make` is usually not installed.
#
# Mirrors the `demo-full` target in the Makefile. Kept as a separate script
# rather than assuming make, because the one machine this has to work on is a
# laptop on a stage and installing a build tool is not part of the plan.
#
# Usage:  .\scripts\demo.ps1            (full run, ends by serving the dashboard)
#         .\scripts\demo.ps1 -NoServe   (stop after verifying the chain)

[CmdletBinding()]
param(
    [switch]$NoServe,
    [string]$Scenario = "synth/scenarios/demo.yaml",
    [string]$Pcap     = "data/demo_full.pcap",
    [string]$Alerts   = "alerts/demo.jsonl",
    [int]$Port        = 8080
)

$ErrorActionPreference = "Stop"

$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    Write-Error "No virtualenv at $py. Run: python -m venv .venv; .\.venv\Scripts\pip install -e `".[dev,ml,ledger,api,synth]`""
}

$root = Resolve-Path (Join-Path $PSScriptRoot "..")
Push-Location $root
try {
    function Step($number, $text) {
        Write-Host ""
        Write-Host "[$number/5] $text" -ForegroundColor Cyan
    }

    Step 1 "Generating labelled traffic"
    if (Test-Path $Pcap) {
        Write-Host "      $Pcap already exists, reusing it"
    } else {
        & $py -m threatx.cli synth --scenario $Scenario --out $Pcap
        if ($LASTEXITCODE -ne 0) { throw "synth failed" }
    }

    Step 2 "Generating signing keys and pinning the authority set"
    & $py -m threatx.cli keygen
    if ($LASTEXITCODE -ne 0) { throw "keygen failed" }

    Step 3 "Detecting, with every alert anchored to the ledger"
    & $py -m threatx.cli detect --pcap $Pcap --out $Alerts --ledger --show 6
    if ($LASTEXITCODE -ne 0) { throw "detect failed" }

    Step 4 "Verifying the alert chain and the ledger end to end"
    & $py -m threatx.cli verify --chain $Alerts --ledger ledger
    if ($LASTEXITCODE -ne 0) { throw "verify failed" }

    if ($NoServe) {
        Write-Host ""
        Write-Host "Done. Start the dashboard with:" -ForegroundColor Green
        Write-Host "  .\.venv\Scripts\python -m threatx.cli serve --alerts $Alerts --ledger-dir ledger"
        return
    }

    Step 5 "Serving the dashboard on http://127.0.0.1:$Port  (Ctrl+C to stop)"
    & $py -m threatx.cli serve --alerts $Alerts --ledger-dir ledger --port $Port
}
finally {
    Pop-Location
}
