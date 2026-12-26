# Starts the x64 and x86 "headless serve" processes on this VM's own IPv4
# address (serve refuses wildcard addresses). Retries until the network is up;
# exits when either serve stops. -PowerOffOnExit powers the VM off once a serve
# stops (a client's shutdown, or serve killed), so the container restarts from
# the golden disk (compose.reset.yaml). A serve that fails at start leaves the
# VM up.
param([switch]$PowerOffOnExit)
$ErrorActionPreference = "Stop"
$tools = "C:\Tools\x64dbg"
$secrets = "C:\ProgramData\x64dbg-headless"
$port64 = 7700
$port86 = 7701

# setup.ps1 opens 7700 and 7701 as two rules; older golden disks may only have
# 7700. Add the x86 rule at startup so an updated script also opens 7701.
try {
    if (-not (Get-NetFirewallRule -DisplayName "x64dbg headless serve x86" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "x64dbg headless serve x86" -Direction Inbound -Protocol TCP -LocalPort $port86 -Action Allow -Profile Any | Out-Null
    }
} catch {
    Write-Warning "x64dbg x86 firewall rule: $_"
}

$address = $null
for ($i = 0; $i -lt 120 -and -not $address; $i++) {
    $address = Get-NetIPAddress -AddressFamily IPv4 -AddressState Preferred |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" } |
        Select-Object -First 1 -ExpandProperty IPAddress
    if (-not $address) { Start-Sleep -Seconds 2 }
}
if (-not $address) { throw "no IPv4 address" }

$samplePasswordPath = Join-Path $secrets "sample-password.txt"
if (Test-Path $samplePasswordPath) {
    # headless run logs this account on and starts the sample as that user.
    $env:X64DBG_HEADLESS_SAMPLE_USER = "x64dbg-sample"
    $env:X64DBG_HEADLESS_SAMPLE_PASSWORD = (Get-Content $samplePasswordPath -Raw).Trim()
}

$exe64 = Join-Path $tools "x64\headless.exe"
$exe86 = Join-Path $tools "x32\headless.exe"
if (-not (Test-Path $exe64) -or -not (Test-Path $exe86)) {
    throw "x64dbg headless binaries missing under $tools"
}

$started = Get-Date
$p64 = Start-Process -FilePath $exe64 -PassThru -WindowStyle Hidden -ArgumentList @(
    "serve", "--name", "default",
    "--listen", "tcp:${address}:$port64",
    "--listen", "pipe:x64dbg-headless",
    "--allow-remote",
    "--token-file", "$secrets\token.txt",
    "--workdir", "C:\HeadlessWork",
    "--log", "$secrets\serve.log",
    "--no-plugins"
)
$p86 = Start-Process -FilePath $exe86 -PassThru -WindowStyle Hidden -ArgumentList @(
    "serve", "--name", "x86",
    "--listen", "tcp:${address}:$port86",
    "--listen", "pipe:x64dbg-headless-x86",
    "--allow-remote",
    "--token-file", "$secrets\token.txt",
    "--workdir", "C:\HeadlessWork",
    "--log", "$secrets\serve-x86.log",
    "--no-plugins"
)

while (-not $p64.HasExited -and -not $p86.HasExited) {
    Start-Sleep -Milliseconds 500
}
$first = if ($p64.HasExited) { $p64 } else { $p86 }
$other = if ($p64.HasExited) { $p86 } else { $p64 }
if (-not $other.HasExited) {
    Stop-Process -Id $other.Id -Force -ErrorAction SilentlyContinue
}
$code = $first.ExitCode
$elapsed = (Get-Date) - $started
if ($PowerOffOnExit -and ($code -eq 0 -or $elapsed.TotalSeconds -ge 30)) {
    Stop-Computer -Force
}
exit $code
