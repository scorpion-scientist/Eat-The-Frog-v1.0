# Purpose: install two independent Windows services and boot recovery. Run from
# an elevated PowerShell after reviewing the supported-network restrictions.
param([string]$Binary = "$PSScriptRoot\bin\focus-agent.exe")
$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run as Administrator' }
$state = Join-Path $env:ProgramData 'EatTheFrog'
$destination = Join-Path $env:ProgramFiles 'EatTheFrog'
if (Get-Service EatTheFrog -ErrorAction SilentlyContinue) { throw 'Uninstall the existing service before upgrading; preserve enrollment state' }
New-Item -ItemType Directory -Path $state,$destination -Force | Out-Null
# DPAPI machine scope relies on these ACLs to restrict which local users can
# decrypt tokens or replace scripts executed by the SYSTEM service.
& icacls.exe $state /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'Failed to secure state directory' }
Copy-Item -LiteralPath $Binary -Destination (Join-Path $destination 'focus-agent.exe')
$exe = Join-Path $destination 'focus-agent.exe'
$agentCommand = '"' + $exe + '" run --state-dir "' + $state + '"'
$recoveryCommand = '"' + $exe + '" watchdog --state-dir "' + $state + '"'
New-Service -Name EatTheFrogRecovery -BinaryPathName $recoveryCommand -DisplayName 'Eat the Frog DNS Recovery' -StartupType Automatic | Out-Null
New-Service -Name EatTheFrog -BinaryPathName $agentCommand -DisplayName 'Eat the Frog Focus Agent' -StartupType Automatic -DependsOn EatTheFrogRecovery | Out-Null
& sc.exe failure EatTheFrog reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
& sc.exe failure EatTheFrogRecovery reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
$action = New-ScheduledTaskAction -Execute $exe -Argument ('recover --state-dir "' + $state + '"')
Register-ScheduledTask -TaskName EatTheFrogBootRecovery -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Force | Out-Null
Start-Service EatTheFrogRecovery
Write-Output "Installed. Enroll from an elevated terminal, then run Start-Service EatTheFrog."
Write-Output "Enrollment command: & `"$exe`" enroll --api https://YOUR-API --name `"My Windows PC`""
