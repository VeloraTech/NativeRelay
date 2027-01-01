# Privacy

NativeRelay runs locally. Core collection does not send telemetry to a cloud service.

## What events may contain

Depending on the event and platform, records may include:

- File and executable paths
- Process IDs and parent process IDs
- Event times
- Process command-line details, when explicitly enabled

NativeRelay does not read file contents, environment-variable values, credentials or secrets as part of ordinary process and file collection. Command-line details can contain sensitive values and are excluded by default.

Applications that consume events are responsible for deciding what to store, display or share. Treat paths and process details as potentially sensitive.

## Network identity

Network identity is separate from ordinary event and hardware collection.

The preferred API returns pseudonymous tokens. Reading raw IP or MAC addresses requires a separate request and operating-system approval. A token grant does not authorize raw disclosure.

The broker binds requests to the calling process and checks the requested scope. Grants can be revoked, and the token key can be rotated. Tokens can still be linkable within their application scope, so treat them as sensitive data.

The Windows token and raw-disclosure flows have passed interactive testing on a native Windows session. Linux uses the active desktop Polkit agent. macOS now has a same-user Unix-domain broker, kernel-derived peer identity, login Keychain storage, and OS administrator authentication through Apple's Security Agent. The macOS flow still requires physical-Mac interactive validation.

See the [platform support](platform-support.md) page for current platform coverage. The detailed implementation is kept in the source code and tests rather than repeated here.
