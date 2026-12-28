# Contributing

Thanks for taking an interest in NativeRelay.

NativeRelay is being built as a local system-observation layer that other applications can use. Contributions can be code, testing, platform research, examples or documentation.

## Where help is useful

- **Linux:** verify process and filesystem events on native Linux systems; review permissions, event coverage and loss reporting.
- **Windows:** test across Windows versions; review process delivery and file-event attribution.
- **macOS:** research the native APIs, permissions and packaging needed for a future collector.
- **Core:** improve the event format, capability reporting, stream and consumer API.
- **Examples and docs:** make it easier for another developer to install and use NativeRelay.

## Before a large change

Open an issue or discussion before changing the event contract, adding a platform collector, changing privacy behavior or introducing a new dependency. Small fixes and documentation changes can go straight to a pull request.

## Pull requests

Please explain:

1. What changed and why.
2. Which platform or part of NativeRelay it affects.
3. How you tested it.
4. What remains untested or unsupported.

For platform-specific work, include the OS version and whether the test ran on a physical machine, VM or hosted CI.

## Project rules

- Report what the operating system actually observed.
- Do not present different platform capabilities as identical.
- Keep platform-specific code in its collector.
- Do not collect file contents or sensitive data unless a feature explicitly requires it.
- A skipped test is not a passing test.

Run the test suite with:

\`\`\`sh
python -m unittest discover -s tests -v
\`\`\`

For local setup, see [Development](docs/development.md). Contributions are released under the [MIT License](LICENSE).
