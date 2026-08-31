# Capture this machine's own traffic for a fixed window, then convert it to the
# classic pcap the pipeline reads.
#
# Needs an elevated PowerShell: pktmon is a kernel-level capture and Windows
# will not start one from a normal prompt.
#
# The output lands in data/, which is gitignored -- a real capture of a real
# network is not something to commit.

param(
    [int]$Minutes = 10,
    [string]$Name = "benign_capture",
    # Enough for the deepest thing we parse -- a TLS ClientHello, budgeted at
    # 2,056 bytes -- and nothing beyond it. 0 means whole packets, which writes
    # roughly 150 MB a minute and fills the buffer before the window is up.
    [int]$SnapBytes = 2100,
    [int]$MaxFileMB = 4096
)

$ErrorActionPreference = "Stop"

$elevated = ([Security.Principal.WindowsPrincipal] `
    [Security.Principal.WindowsIdentity]::GetCurrent()
).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

if (-not $elevated) {
    Write-Host "This needs an elevated PowerShell. Right-click PowerShell -> Run as administrator." -ForegroundColor Red
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$dataDir = Join-Path $root "data"
New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

$etl = Join-Path $dataDir "$Name.etl"
$pcap = Join-Path $dataDir "$Name.pcap"

foreach ($f in @($etl, $pcap)) {
    if (Test-Path $f) { Remove-Item $f -Force }
}

# Anything already running would otherwise silently keep its own filters.
try { pktmon stop | Out-Null } catch { }
pktmon filter remove | Out-Null

Write-Host "Capturing for $Minutes minute(s) -> $pcap"
Write-Host "Browse normally. Avoid anything you would not want written to disk."

# The pktmon default truncates to 128 bytes, which decapitates every DNS
# question and TLS ClientHello and quietly reduces the plane-C features to
# nothing. Whole packets go the other way and fill the buffer mid-window --
# --file-size is circular, so it silently drops the beginning of the capture
# rather than stopping. 2,100 bytes keeps every header this pipeline reads.
pktmon start --capture --pkt-size $SnapBytes --file-name $etl --file-size $MaxFileMB | Out-Null

$deadline = (Get-Date).AddMinutes($Minutes)
while ((Get-Date) -lt $deadline) {
    $left = [int]($deadline - (Get-Date)).TotalSeconds
    Write-Host -NoNewline ("`r  {0,4}s remaining" -f $left)
    Start-Sleep -Seconds 5
}
Write-Host ""

pktmon stop | Out-Null
Write-Host "Converting to pcap..."
pktmon etl2pcap $etl --out $pcap | Out-Null

if (Test-Path $pcap) {
    $mb = [math]::Round((Get-Item $pcap).Length / 1MB, 1)
    Write-Host "Wrote $pcap ($mb MB)" -ForegroundColor Green
    Remove-Item $etl -Force
    Write-Host "Next: .\.venv\Scripts\python -m threatx.cli detect --pcap data\$Name.pcap --out alerts\$Name.jsonl"
} else {
    Write-Host "Conversion produced nothing. The .etl is still at $etl" -ForegroundColor Red
    exit 1
}
