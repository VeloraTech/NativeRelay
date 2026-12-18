$ErrorActionPreference = "Stop"

param(
    [switch]$Uninstall
)

function Get-PythonCommand {
    $launcher = Get-Command "py.exe" -ErrorAction SilentlyContinue
    if ($launcher) { return @{ Path = $launcher.Source; Prefix = @("-3") } }
    $python = Get-Command "python.exe" -ErrorAction SilentlyContinue
    if ($python) { return @{ Path = $python.Source; Prefix = @() } }
    throw "Python 3.11 or newer was not found. Install Python from https://www.python.org/downloads/windows/ and enable the Python launcher."
}

$pythonCommand = Get-PythonCommand
$pythonArgs = @($pythonCommand.Prefix)
$version = & $pythonCommand.Path @pythonArgs -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($LASTEXITCODE -ne 0) { throw "Could not query the selected Python interpreter." }
$versionParts = $version.Trim().Split(".")
if ([int]$versionParts[0] -lt 3 -or ([int]$versionParts[0] -eq 3 -and [int]$versionParts[1] -lt 11)) {
    throw "NativeRelay requires Python 3.11 or newer. Selected interpreter is Python $version."
}

if ($Uninstall) {
    & $pythonCommand.Path @pythonArgs -m pip uninstall -y nativerelay
    if ($LASTEXITCODE -ne 0) { throw "NativeRelay uninstall failed." }
    Write-Host "NativeRelay was uninstalled. The shared Python Scripts directory was left on PATH because other packages may use it."
    exit 0
}

& $pythonCommand.Path @pythonArgs -m pip install --user --upgrade nativerelay
if ($LASTEXITCODE -ne 0) {
    throw "NativeRelay installation failed. Check that pip is available and that this interpreter is not an active virtual environment."
}

$scriptsDirectory = & $pythonCommand.Path @pythonArgs -c "import sysconfig; print(sysconfig.get_path('scripts', 'nt_user'))"
if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($scriptsDirectory)) {
    throw "Could not determine the user-level Python Scripts directory."
}
$scriptsDirectory = $scriptsDirectory.Trim()
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$pathEntries = @()
if (-not [string]::IsNullOrWhiteSpace($userPath)) {
    $pathEntries = @($userPath -split ";" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
}
$alreadyPresent = $false
foreach ($entry in $pathEntries) {
    if ([string]::Equals($entry.TrimEnd("\"), $scriptsDirectory.TrimEnd("\"), [StringComparison]::OrdinalIgnoreCase)) {
        $alreadyPresent = $true
        break
    }
}
if (-not $alreadyPresent) {
    [Environment]::SetEnvironmentVariable("Path", ((@($pathEntries) + $scriptsDirectory) -join ";"), "User")
}
if (($env:Path -split ";" | Where-Object { $_.TrimEnd("\") -ieq $scriptsDirectory.TrimEnd("\") }).Count -eq 0) {
    $env:Path = "$env:Path;$scriptsDirectory"
}
$command = Join-Path $scriptsDirectory "nativerelay.exe"
if (-not (Test-Path -LiteralPath $command)) { throw "The package installed, but its command was not found at $command." }

Write-Host ""
Write-Host "NativeRelay installed for the current Windows user."
Write-Host "Command: $command"
& $command --version
Write-Host ""
Write-Host "The user PATH has been updated. Open a new terminal to use the command in other terminal windows."
Write-Host "To uninstall, run this script again with the Uninstall switch."
