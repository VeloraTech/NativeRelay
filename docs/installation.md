# Installation

NativeRelay requires Python 3.11 or newer. The package has no third-party runtime dependencies.

## Windows

The per-user PowerShell installer installs NativeRelay and adds the Python user Scripts directory to your user PATH.

\`\`\`powershell
$installer = Join-Path $env:TEMP "Install-NativeRelay.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/VeloraTech/NativeRelay/main/packaging/windows/Install-NativeRelay.ps1" -OutFile $installer
& $installer
\`\`\`

Open a new terminal and check the installation:

\`\`\`powershell
nativerelay --version
nativerelay capabilities --scope "$env:TEMP"
\`\`\`

To uninstall, run the downloaded script with \`-Uninstall\`.

You can also install manually:

\`\`\`powershell
py -3 -m pip install --user --upgrade nativerelay
\`\`\`

## Linux

Use a virtual environment or pipx if your distribution marks its system Python as externally managed.

\`\`\`sh
python3 -m pip install --user --upgrade nativerelay
\`\`\`

Make sure \`~/.local/bin\` is on your PATH.

## pipx

pipx keeps NativeRelay in its own Python environment:

\`\`\`sh
python -m pip install --user pipx
python -m pipx ensurepath
pipx install nativerelay
\`\`\`

## Install from a source checkout

From the repository root, inside your active virtual environment:

\`\`\`sh
python -m pip install .
\`\`\`

For the CLI walkthrough, see the [README](../README.md). Some collectors need additional operating-system permissions; the capability report shows what is available.
