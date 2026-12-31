# macOS collection

NativeRelay's initial macOS event collector uses Apple's File System Events (FSEvents) API through the Python standard library and \`ctypes\`. It monitors a selected directory hierarchy and emits normalized NativeRelay file events.

## Current coverage

| Event | Status | Source and limits |
|---|---|---|
| \`file.created\` | Available when FSEvents starts | Path-based observation; actor PID is unknown. |
| \`file.modified\` | Available when FSEvents starts | Includes content and selected metadata-change flags; changed bytes are not read. |
| \`file.deleted\` | Available when FSEvents starts | Path-based observation; actor PID is unknown. |
| \`file.renamed\` | Available when FSEvents starts | Reports the observed path. FSEvents does not provide the previous path in this event callback. |
| \`file.opened\` | Unsupported | FSEvents is not an open-operation monitor. |
| \`process.started\` / \`process.exited\` | Unsupported | Requires a separately entitled Endpoint Security client. |

FSEvents reports changes to paths in a directory hierarchy. It is not a file-descriptor event stream and does not identify the process that caused a change. Notifications may be coalesced. The API reports dropped-event and rescan flags; NativeRelay records these in the event-stream loss ledger rather than pretending that no events were missed.

NativeRelay uses PID \`0\` for these file events to mean that the source did not provide an actor PID. It does not infer a process from timing or file ownership.

## Run it

On a Mac with Python 3.11 or newer:

\`\`\`sh
python -m pip install --upgrade nativerelay
mkdir -p ./demo-workspace
nativerelay capabilities --scope "$(pwd)/demo-workspace"
nativerelay run --format json --scope "$(pwd)/demo-workspace"
\`\`\`

In another terminal, create, modify, rename and delete files under \`demo-workspace\`. Stop the collector with Ctrl+C.

The capability report is authoritative for that run. A protected directory may require the user to grant the invoking application access through macOS privacy controls. Do not assume that running as root alone grants every TCC permission.

## Process monitoring and Endpoint Security

Process start/exit events and process-attributed file operations require Apple's Endpoint Security framework. A client must have the \`com.apple.developer.endpoint-security.client\` entitlement, which must be requested from Apple. The user must also approve the client through Transparency, Consent, and Control (TCC), including Full Disk Access where required. Apple describes Endpoint Security clients as system extensions packaged in an application.

The current NativeRelay Python package is not an entitled, signed Endpoint Security system extension. Therefore, the macOS collector reports process lifecycle events as \`unsupported\`. It does not poll the process table or use the developer-oriented \`eslogger\` command as a production API.

This is a packaging and entitlement boundary, not a missing Python permission flag. The future process collector should be a properly signed and entitled native component with a narrow local interface to the existing Python framework.

## Verification

The platform-neutral tests exercise event normalization, scope filtering, capability reporting, unknown actor attribution, loss reporting and permission failures:

\`\`\`sh
python -m unittest discover -s tests -p "test_macos_collector.py" -v
\`\`\`

Run the live integration test on a native Mac:

\`\`\`sh
NATIVERELAY_MACOS_INTEGRATION=1 NATIVERELAY_MACOS_INTEGRATION_REQUIRED=1 \
  python -m unittest discover -s tests -p "test_macos_integration.py" -v
\`\`\`

A successful unit test on another operating system does not verify the native FSEvents binding. The live test must pass on a physical or virtual macOS host before macOS file collection is described as device-verified.
