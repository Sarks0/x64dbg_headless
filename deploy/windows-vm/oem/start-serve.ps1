# Starts "headless serve" on this VM's own IPv4 address (serve refuses
# wildcard addresses). Retries until the network is up; exits with serve.
# -PowerOffOnExit: power the VM off once serve stops (a client's shutdown, or
# serve killed), so the container restarts from the golden disk
# (compose.reset.yaml). A serve that fails at start leaves the VM up.
param([switch]$PowerOffOnExit)
$ErrorActionPreference = "Stop"
$exe = "C:\Tools\x64dbg\x64\headless.exe"
$secrets = "C:\ProgramData\x64dbg-headless"
$port = 7700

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

$started = Get-Date
& $exe serve --name default --listen "tcp:${address}:$port" --listen pipe:x64dbg-headless --allow-remote `
    --token-file "$secrets\token.txt" --workdir C:\HeadlessWork --log "$secrets\serve.log" --no-plugins
$code = $LASTEXITCODE
if ($PowerOffOnExit -and ($code -eq 0 -or ((Get-Date) - $started).TotalSeconds -ge 30)) {
    Stop-Computer -Force
}
exit $code
