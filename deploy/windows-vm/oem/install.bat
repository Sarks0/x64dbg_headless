@echo off
rem Runs once, in the final step of the unattended Windows install
rem (dockur/windows copies /oem to C:\OEM). Everything else is in setup.ps1.
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" > "%~dp0setup.log" 2>&1
