$ErrorActionPreference = "Stop"

$Python = (Get-Command python.exe -ErrorAction Stop).Source
$InstallRoot = Join-Path $env:LOCALAPPDATA "Programs\NativeRelay"
$Scripts = Join-Path $InstallRoot "Scripts"
$TaskName = "NativeRelay Privacy Broker"

New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
& $Python -m pip install --user --upgrade nativerelay
if ($LASTEXITCODE -ne 0) { throw "NativeRelay installation failed." }

$Broker = Join-Path (Split-Path $Python -Parent) "Scripts\nativerelay-broker.exe"
if (-not (Test-Path -LiteralPath $Broker)) {
    $Broker = Join-Path $env:APPDATA "Python\Python311\Scripts\nativerelay-broker.exe"
}
if (-not (Test-Path -LiteralPath $Broker)) {
    throw "Could not locate nativerelay-broker.exe. Install the package into the current user's Python environment."
}

$Action = New-ScheduledTaskAction -Execute $Broker -WorkingDirectory (Split-Path $Broker -Parent)
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$Principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Seconds 30) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "NativeRelay per-user privacy broker; runs only in the interactive user's session." -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "NativeRelay broker installed and started for the current interactive user."
