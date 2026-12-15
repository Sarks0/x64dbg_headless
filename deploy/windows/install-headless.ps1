<#
.SYNOPSIS
Installs a built x64dbg (GUI and headless) on a Windows machine and, optionally,
starts "headless serve" at logon. For a bare analysis VM, such as one driven by
binary-mcp through the Obsidian plugin. See docs/developers/headless-serve.md.

.EXAMPLE
# From a build tree (bin\x64 and bin\x32 hold x64dbg.exe and headless.exe):
.\install-headless.ps1 -Source C:\src\x64dbg_headless\bin -Destination C:\Tools\x64dbg

.EXAMPLE
# Also start headless at logon, with plugins (Obsidian) loaded and a local pipe:
.\install-headless.ps1 -Source .\bin -Destination C:\Tools\x64dbg -AutoStart -Listen pipe:x64dbg-headless

.NOTES
Plugins go in <Destination>\x64\plugins (and x32\plugins). x64dbg.exe and
headless.exe share that folder, so binary-mcp's installer can target it as usual
(X64DBG_HOME = <Destination>\x64).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Source,
    [string] $Destination = "C:\Tools\x64dbg",
    [ValidateSet("x64", "x32")] [string[]] $Arch = @("x64", "x32"),
    # Start "headless serve" at logon of the current user (Task Scheduler).
    [switch] $AutoStart,
    # serve --listen values, e.g. "pipe:x64dbg-headless" or "tcp:127.0.0.1:7700".
    # None: headless only hosts plugins (Obsidian has its own HTTP listener).
    [string[]] $Listen = @(),
    [string] $WorkDir = "C:\HeadlessWork",
    [string] $TokenFile = "",
    [switch] $NoPlugins,
    # Run the task elevated (debugging elevated samples needs it).
    [switch] $Elevated,
    [string] $TaskName = "x64dbg-headless"
)

$ErrorActionPreference = "Stop"

function Find-ArchDir([string] $root, [string] $arch) {
    foreach ($candidate in @((Join-Path $root $arch), (Join-Path $root "release\$arch"), (Join-Path $root "bin\$arch"))) {
        if (Test-Path (Join-Path $candidate "headless.exe")) { return $candidate }
    }
    return $null
}

$installed = @()
foreach ($a in $Arch) {
    $from = Find-ArchDir (Resolve-Path $Source).Path $a
    if (-not $from) {
        if ($Arch.Count -gt 1) { Write-Warning "No $a build (headless.exe) under $Source; skipped."; continue }
        throw "No $a build (headless.exe) under $Source"
    }
    $to = Join-Path $Destination $a
    New-Item -ItemType Directory -Force -Path $to | Out-Null
    # Keep plugins and settings already installed (e.g. Obsidian, x64dbg.ini).
    robocopy $from $to /E /NFL /NDL /NJH /NJS /NP /XD tests plugins /XF *.ini *.dd32 *.dd64 | Out-Null
    if ($LASTEXITCODE -ge 8) { throw "Copying $from to $to failed (robocopy $LASTEXITCODE)" }
    New-Item -ItemType Directory -Force -Path (Join-Path $to "plugins") | Out-Null
    & (Join-Path $to "headless.exe") serve --help | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$to\headless.exe serve --help failed ($LASTEXITCODE)" }
    $installed += $a
    Write-Host "Installed $a to $to"
}
if (-not $installed) { throw "Nothing installed." }

if ($AutoStart) {
    $arch = if ($installed -contains "x64") { "x64" } else { $installed[0] }
    $exe = Join-Path (Join-Path $Destination $arch) "headless.exe"
    $arguments = @("serve", "--name", "default", "--log", "`"$(Join-Path $Destination "serve-$arch.log")`"", "--workdir", "`"$WorkDir`"")
    foreach ($l in $Listen) { $arguments += @("--listen", $l) }
    if ($TokenFile) { $arguments += @("--token-file", "`"$TokenFile`"") }
    if ($NoPlugins) { $arguments += "--no-plugins" }
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

    # A console program started by the task would show a window; conhost
    # --headless (Windows 10 1809 and later) hides it.
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\conhost.exe" `
        -Argument ("--headless `"$exe`" " + ($arguments -join " ")) -WorkingDirectory (Split-Path $exe)
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 `
        -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $level = if ($Elevated) { "Highest" } else { "Limited" }
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel $level
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force | Out-Null
    Write-Host "Task '$TaskName' starts: $exe $($arguments -join ' ')"
    Write-Host "Start now: Start-ScheduledTask $TaskName   Stop: & '$exe' serve --stop"
}

Write-Host ""
Write-Host "Plugins: copy obsidian.dp64 and obsidian_server.exe into $(Join-Path $Destination 'x64\plugins')"
Write-Host "(binary-mcp: set X64DBG_HOME=$(Join-Path $Destination 'x64') before running its installer)."
