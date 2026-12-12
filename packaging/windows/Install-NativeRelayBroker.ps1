$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\\..")).Path
$Python = (Get-Command python.exe -ErrorAction Stop).Source
$CurrentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$TaskName = "NativeRelay Privacy Broker"

& $Python -m pip install --user --upgrade $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "NativeRelay installation failed." }

$ScriptsDir = & $Python -c "import sysconfig; print(sysconfig.get_path('scripts', scheme='nt_user'))"
if ($LASTEXITCODE -ne 0 -or -not $ScriptsDir) { throw "Could not resolve the current user's Python scripts directory." }
$Broker = Join-Path $ScriptsDir "nativerelay-broker.exe"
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
