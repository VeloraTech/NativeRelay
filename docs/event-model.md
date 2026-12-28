# Event model

NativeRelay turns supported operating-system observations into a common event format. The current event JSON schema is version 1.

## Events

| Event | What it reports |
|---|---|
| \`process.started\` | A process start was reported. |
| \`process.exited\` | A process exit was reported. |
| \`file.opened\` | A file-open notification was reported. It does not prove that data was read. |
| \`file.created\` | A file creation was reported. |
| \`file.modified\` | A file modification notification was reported. |
| \`file.deleted\` | A file deletion was reported. |
| \`file.renamed\` | A file move or rename was reported. |

Not every operating system supports every event. See [platform support](platform-support.md).

## Event fields

An event includes:

- \`id\` and \`timestamp\`
- \`type\`, \`platform\`, and \`collector\`
- \`process\`: PID and any process details the source could provide
- \`resource\`: the affected file or resource, when relevant
- \`metadata\` and \`evidence\`
- \`sequence\`, when available
- \`schema_version\`

A PID of \`0\` means the source did not identify the process. PIDs can be reused and should not be treated as permanent process identities. Command-line details are not collected by default.

## Capabilities and missing events

Use \`nativerelay capabilities --scope PATH\` to see what the current machine can provide. A capability can be unavailable or limited by the operating system, permissions, or runtime environment.

A quiet stream does not prove that nothing happened. Check collector status and loss reports too. Events are not replayed after a source or stream drops them.

## CLI output

\`nativerelay run --format json\` writes JSON Lines to stdout. It includes event records and status/loss records so an application can follow collection state as well as events. Human-readable diagnostics go to stderr.

## Example

\`\`\`json
{
  "schema_version": 1,
  "type": "file.modified",
  "platform": "linux",
  "collector": "linux-kernel",
  "process": {"pid": 4218, "parent_pid": 4000},
  "resource": {"type": "file", "path": "/workspace/notes.txt"},
  "evidence": "observed"
}
\`\`\`

This is a shortened illustration; actual records include additional fields.
