# How NativeRelay works

NativeRelay sits between the operating system and the application using it.

\`\`\`text
Operating system
      ↓
NativeRelay collector
      ↓
Common event stream
      ↓
Your application
\`\`\`

The collector uses the facilities available on that operating system. NativeRelay then presents supported observations through a common event format.

## Main parts

- **Core:** event types, capability reports, and the in-process event stream.
- **Collectors:** platform-specific code for process and file activity. macOS currently uses FSEvents for path-based file changes; process collection requires a separately entitled Endpoint Security client.
- **Hardware API:** separate calls for hardware details and changing resource readings.
- **Privacy API:** optional network-identity access with separate approval for raw IP/MAC values.

## What this means for an application

An application can consume events directly through the Python API or read JSON Lines from the CLI. It should check the capability report and collector status rather than assume every event is available.

NativeRelay does not decide what an event means. A process ID is not an application identity, and a file-open notification does not prove that the file contents were read.

Collection is local. The event stream is held in memory and is not a permanent audit log.

For the event fields and JSON format, see the [event model](event-model.md). For actual platform coverage, see [platform support](platform-support.md).
