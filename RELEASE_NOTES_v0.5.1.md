# NativeRelay v0.5.1 — Installation and CLI Patch

NativeRelay v0.5.1 is a patch release following v0.5.0.

## Highlights

- Adds global nativerelay --version and nativerelay -V flags backed by the installed package version.
- Deduplicates repeated Windows display-adapter records by Plug-and-Play device identity while preserving distinct adapters.
- Adds a Windows per-user PowerShell installer that uses standard pip and adds the user Python Scripts directory to the current user's PATH.
- Documents standard pip, optional pipx, Windows setup, and uninstall paths.

## Compatibility and dependencies

- Python 3.11 or newer.
- No new runtime dependencies.
- Existing collector, hardware, and privacy API contracts remain unchanged.

## Installation

Windows PowerShell:

```powershell
$installer = Join-Path $env:TEMP "Install-NativeRelay.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/VeloraTech/NativeRelay/main/packaging/windows/Install-NativeRelay.ps1" -OutFile $installer
& $installer
```

Standard pip:

```sh
python -m pip install --upgrade nativerelay
```

See the installation guide at docs/installation.md for PATH behavior, pipx, and uninstall instructions.
