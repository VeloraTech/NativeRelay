# NativeRelay is installed into the current user's Python environment.
# This removes the package but deliberately leaves the shared Scripts directory on PATH.
$launcher = Get-Command "py.exe" -ErrorAction SilentlyContinue
if (-not $launcher) { throw "The Python launcher (py.exe) was not found." }
& $launcher.Source -3 -m pip uninstall -y nativerelay
if ($LASTEXITCODE -ne 0) { throw "NativeRelay uninstall failed." }
