# Purpose: restore owned DNS settings before removing service binaries. Enrollment
# state is retained for deliberate reinstallation; revoke it from the controller.
$ErrorActionPreference = 'Stop'
$exe = Join-Path $env:ProgramFiles 'EatTheFrog\focus-agent.exe'
$state = Join-Path $env:ProgramData 'EatTheFrog'
foreach ($name in @('EatTheFrog','EatTheFrogRecovery')) { Stop-Service $name -ErrorAction SilentlyContinue }
& $exe recover --state-dir $state
if ($LASTEXITCODE -ne 0) { throw 'DNS restoration failed; retained services and journal. Follow manual recovery instructions.' }
foreach ($name in @('EatTheFrog','EatTheFrogRecovery')) { & sc.exe delete $name | Out-Null }
Unregister-ScheduledTask -TaskName EatTheFrogBootRecovery -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item -LiteralPath (Split-Path $exe) -Recurse -Force
Write-Output 'Uninstalled. State retained in ProgramData\EatTheFrog; revoke the old device before deleting it.'
