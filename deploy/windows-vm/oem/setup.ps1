# One-time setup inside the VM: install x64dbg from C:\OEM\x64dbg, keep the
# token where the sample account cannot read it, open the serve port to the
# analysis network, and start serve at every logon.
$ErrorActionPreference = "Stop"
$oem = $PSScriptRoot
$tools = "C:\Tools\x64dbg"
$work = "C:\HeadlessWork"
$secrets = "C:\ProgramData\x64dbg-headless"

New-Item -ItemType Directory -Force -Path $tools, $work, $secrets | Out-Null
# Lock the secrets directory before any file is copied into it. A file copied
# first inherits ProgramData's Users-read DACL, and icacls without /T does not
# rewrite children that already exist.
icacls $secrets /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null
robocopy (Join-Path $oem "x64dbg") $tools /E /NFL /NDL /NJH /NJS /NP | Out-Null
if ($LASTEXITCODE -ge 8) { throw "copying x64dbg failed ($LASTEXITCODE)" }

$tokenPath = Join-Path $secrets "token.txt"
Copy-Item (Join-Path $oem "token.txt") $tokenPath -Force
icacls $tokenPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
# The OEM copy sits on a directory the sample can browse. Lock it the same way.
icacls (Join-Path $oem "token.txt") /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
Copy-Item (Join-Path $oem "start-serve.ps1") (Join-Path $secrets "start-serve.ps1") -Force

# Samples run as this standard user, not as the elevated serve account, so an
# analysis sample cannot ReadFile the token or the password. Serve stays
# elevated and launches the sample with CreateProcessAsUser.
$sampleUser = "x64dbg-sample"
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
$raw = New-Object byte[] 24
$rng.GetBytes($raw)
$samplePassword = [Convert]::ToBase64String($raw)
$secure = ConvertTo-SecureString $samplePassword -AsPlainText -Force
if (Get-LocalUser -Name $sampleUser -ErrorAction SilentlyContinue) {
    Set-LocalUser -Name $sampleUser -Password $secure -PasswordNeverExpires $true
} else {
    New-LocalUser -Name $sampleUser -Password $secure -PasswordNeverExpires -UserMayNotChangePassword -AccountNeverExpires -Description "x64dbg headless sample account" | Out-Null
}
$inAdmins = Get-LocalGroupMember -Group Administrators -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq $sampleUser -or $_.Name -like "*\$sampleUser" }
if ($inAdmins) { Remove-LocalGroupMember -Group Administrators -Member $sampleUser }
$sid = (Get-LocalUser -Name $sampleUser).Sid.Value
$rightsCfg = Join-Path $env:TEMP "x64dbg-rights.cfg"
$rightsDb = Join-Path $env:TEMP "x64dbg-rights.sdb"
secedit /export /cfg $rightsCfg /areas USER_RIGHTS | Out-Null
if ($LASTEXITCODE -ne 0) { throw "secedit export failed ($LASTEXITCODE)" }
$rights = Get-Content $rightsCfg
$granted = $false
for ($i = 0; $i -lt $rights.Count; $i++) {
    if ($rights[$i] -like "SeBatchLogonRight*") {
        $granted = $true
        if ($rights[$i] -notlike "*$sid*") { $rights[$i] = $rights[$i].TrimEnd() + ",*$sid" }
    }
}
if (-not $granted) {
    $withRight = @()
    foreach ($line in $rights) {
        $withRight += $line
        if ($line.Trim() -eq "[Privilege Rights]") { $withRight += "SeBatchLogonRight = *$sid" }
    }
    $rights = $withRight
}
Set-Content -Path $rightsCfg -Value $rights -Encoding unicode
secedit /configure /db $rightsDb /cfg $rightsCfg /areas USER_RIGHTS | Out-Null
if ($LASTEXITCODE -ne 0) { throw "could not grant batch logon to $sampleUser ($LASTEXITCODE)" }
$passPath = Join-Path $secrets "sample-password.txt"
Set-Content -Path $passPath -Value $samplePassword -NoNewline -Encoding ascii
icacls $passPath /inheritance:r /grant:r "SYSTEM:F" "Administrators:F" | Out-Null
icacls $work /grant "${sampleUser}:(OI)(CI)M" | Out-Null

# Samples and dumps must survive: keep Defender out of the work directory
# (Tamper Protection can block this; then exclude it by hand or by policy).
try { Add-MpPreference -ExclusionPath $work, $tools } catch { Write-Warning "Defender exclusion: $_" }

New-NetFirewallRule -DisplayName "x64dbg headless serve" -Direction Inbound -Protocol TCP -LocalPort 7700 -Action Allow -Profile Any | Out-Null
New-NetFirewallRule -DisplayName "x64dbg headless serve x86" -Direction Inbound -Protocol TCP -LocalPort 7701 -Action Allow -Profile Any | Out-Null

# The unattended install logs this user on automatically. Serve runs in that
# interactive session, elevated, so it can debug. Samples themselves run as
# x64dbg-sample. A sample that requires administrator rights will not start.
# stage.sh --power-off-on-exit: reset mode (compose.reset.yaml).
$serveArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$secrets\start-serve.ps1`""
if (Test-Path (Join-Path $oem "power-off-on-exit")) { $serveArgs += " -PowerOffOnExit" }
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $serveArgs
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Administrators" -RunLevel Highest
Register-ScheduledTask -TaskName "x64dbg-headless" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Write-Host "x64dbg headless installed; serve starts at logon."
