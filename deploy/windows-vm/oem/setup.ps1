# One-time setup inside the VM: install x64dbg from C:\OEM\x64dbg, keep the
# token where only SYSTEM and Administrators read it, open the serve port to
# the analysis network, and start serve at every logon.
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
Copy-Item (Join-Path $oem "start-serve.ps1") (Join-Path $secrets "start-serve.ps1") -Force

# Samples and dumps must survive: keep Defender out of the work directory
# (Tamper Protection can block this; then exclude it by hand or by policy).
try { Add-MpPreference -ExclusionPath $work, $tools } catch { Write-Warning "Defender exclusion: $_" }

New-NetFirewallRule -DisplayName "x64dbg headless serve" -Direction Inbound -Protocol TCP -LocalPort 7700 -Action Allow -Profile Any | Out-Null

# The unattended install logs this user on automatically; serve runs in that
# interactive session, elevated, so GUI samples and elevated samples behave.
# stage.sh --power-off-on-exit: reset mode (compose.reset.yaml).
$serveArgs = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$secrets\start-serve.ps1`""
if (Test-Path (Join-Path $oem "power-off-on-exit")) { $serveArgs += " -PowerOffOnExit" }
$action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $serveArgs
$trigger = New-ScheduledTaskTrigger -AtLogOn
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
$principal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Administrators" -RunLevel Highest
Register-ScheduledTask -TaskName "x64dbg-headless" -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
Write-Host "x64dbg headless installed; serve starts at logon."
