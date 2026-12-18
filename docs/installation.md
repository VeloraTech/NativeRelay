# Installation

NativeRelay requires Python 3.11 or newer and has no third-party runtime dependencies.

## Windows (recommended)

The per-user PowerShell installer installs NativeRelay with standard pip, adds the Python user Scripts directory to the current user's PATH, and verifies the command. It does not require administrator privileges and does not modify the system-wide PATH.

Download the installer, inspect it if desired, and run it:

```powershell
$installer = Join-Path $env:TEMP "Install-NativeRelay.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/VeloraTech/NativeRelay/main/packaging/windows/Install-NativeRelay.ps1" -OutFile $installer
& $installer
```

Open a new terminal after installation. Then:

```powershell
nativerelay --version
nativerelay hardware
nativerelay capabilities --scope "$env:TEMP"
```

To uninstall, run the downloaded script with the Uninstall switch:

```powershell
& "$env:TEMP/Install-NativeRelay.ps1" -Uninstall
```

The uninstaller removes the nativerelay Python package. It intentionally leaves the shared Python Scripts directory on PATH because other Python packages may install commands there.

### Standard pip (manual)

If you prefer to manage Python and PATH yourself:

```powershell
py -3 -m pip install --user --upgrade nativerelay
```

The executable is placed in the selected Python interpreter's user Scripts directory. Add that directory to your user PATH if the command is not recognized, then open a new terminal. The PowerShell installer automates this step.

For an intentional machine-wide installation, use an administrator terminal and the desired system Python interpreter:

```powershell
py -3 -m pip install --upgrade nativerelay
```

The system Python's Scripts directory must be on the machine or user PATH. A system-wide pip installation is optional; the per-user installer is safer for most Windows users.

## Linux

For a user-level pip installation where the distribution permits it:

```sh
python3 -m pip install --user --upgrade nativerelay
```

Ensure ~/.local/bin is on PATH. On distributions that mark the system Python as externally managed, use pipx or a virtual environment instead of forcing a system pip installation.

## pipx (Windows, Linux, and macOS Python environments)

pipx keeps NativeRelay in an isolated environment while exposing its commands:

```sh
python -m pip install --user pipx
python -m pipx ensurepath
```

Open a new terminal, then:

```sh
pipx install nativerelay
nativerelay --version
```

To upgrade or remove:

```sh
pipx upgrade nativerelay
pipx uninstall nativerelay
```

## Development / library use

Inside a project virtual environment, install from the checkout:

```sh
python -m pip install .
```

This is appropriate for development and embedding NativeRelay in another Python application. Activate the virtual environment before using its command.

## Installation notes

- pip install --user installs for the current OS user; it is not a machine-wide installation.
- A global or per-user Python installation still needs its corresponding Scripts/bin directory on PATH for shell command discovery.
- Do not add PATH changes to NativeRelay's import or runtime code. Installation tools own environment configuration.
- NativeRelay does not need a cloud account or a background service for ordinary telemetry collection. The optional privacy broker has its own platform-specific setup and lifecycle.
