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
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
try {
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "NativeRelay per-user privacy broker; runs only in the interactive user's session." -Force -ErrorAction Stop | Out-Null
    $RegisteredTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    if ($RegisteredTask.State -eq "Disabled") { throw "The NativeRelay broker task is disabled." }
    Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
    Write-Host "NativeRelay broker task installed and start requested for $CurrentUser."
} catch {
    throw "NativeRelay broker task installation/start failed: $($_.Exception.Message)"
}
