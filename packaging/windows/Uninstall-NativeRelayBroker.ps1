$ErrorActionPreference = "Stop"
$TaskName = "NativeRelay Privacy Broker"
Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Write-Host "NativeRelay broker scheduled task removed."
