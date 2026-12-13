$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\\..")).Path
$Python = (Get-Command python.exe -ErrorAction Stop).Source
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$InstallRoot = Join-Path $env:LOCALAPPDATA "Programs\\NativeRelay"
$VenvRoot = Join-Path $InstallRoot "venv"
$VenvPython = Join-Path $VenvRoot "Scripts\\python.exe"
$Broker = Join-Path $VenvRoot "Scripts\\nativerelay-broker.exe"
$TaskName = "NativeRelay Privacy Broker"

New-Item -ItemType Directory -Force -Path $InstallRoot | Out-Null
if (-not (Test-Path -LiteralPath $VenvPython)) {
    & $Python -m venv $VenvRoot
    if ($LASTEXITCODE -ne 0) { throw "Could not create NativeRelay's isolated Python environment." }
}
& $VenvPython -m pip install --upgrade $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "NativeRelay installation failed." }
if (-not (Test-Path -LiteralPath $Broker)) {
    throw "Broker executable not found at $Broker."
}

$Action = New-ScheduledTaskAction -Execute $Broker -WorkingDirectory (Split-Path $Broker -Parent)
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $CurrentUser
$Principal = New-ScheduledTaskPrincipal -UserId $CurrentUser -LogonType Interactive -RunLevel Limited
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Seconds 30) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "NativeRelay per-user privacy broker; runs only in the interactive user's session." -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "NativeRelay broker installed and started for $CurrentUser."
