# Development

Use Python 3.11 or newer. NativeRelay has no third-party runtime dependencies.

## Set up

Clone the repository, create and activate a virtual environment, then install the checkout:

\`\`\`sh
python -m venv .venv
python -m pip install .
\`\`\`

## Run tests

From the repository root:

\`\`\`sh
python -m unittest discover -s tests -v
\`\`\`

Run the Windows collector tests on Windows:

\`\`\`powershell
python -m unittest discover -s tests -p test_windows.py -v
\`\`\`

Run the Linux integration tests on a Linux host with the required kernel support and permissions:

\`\`\`sh
NATIVERELAY_LINUX_INTEGRATION=1 python -m unittest discover -s tests -p test_linux_integration.py -v
\`\`\`

Some Linux checks need elevated permissions. A skipped integration test means the current environment did not verify that behavior; do not count a skip as a pass.

## Make a change

Keep platform-specific collection in the relevant collector. Do not report an event that the operating system did not provide, and do not hide a platform limitation.

When a change affects an event, API, permission or platform limitation, update the matching page under \`docs/\`. The README should stay focused on what NativeRelay does and how to try it.

For contribution guidance, see [CONTRIBUTING.md](../CONTRIBUTING.md).
