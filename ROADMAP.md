# Roadmap

NativeRelay is moving from working platform collectors toward a stable, reusable interface that other applications can depend on.

## Current

- Shared event model, capability reporting and in-process event stream.
- Linux and Windows process/file collectors.
- CLI for checking capabilities and reading JSON Lines.
- Hardware profile and resource snapshot API.
- Optional network-identity API with token-first access and separate approval for raw values.

## Next

1. **Verify platform behavior:** close the remaining Linux filesystem-event validation gaps and test Windows behavior on more client versions.
2. **Stabilize the shared interface:** keep event names, capability reports, loss reporting and consumer behavior consistent without hiding OS differences.
3. **Add macOS event collection:** research permissions and native APIs before implementation.
4. **Expand carefully:** add event families and platform-specific features when there is a clear consumer need and a way to test them.

The project will remain local-first. A cloud service, hosted dashboard or AgentTrace-specific behavior is not part of the current direction.

For current support, see [platform support](docs/platform-support.md).
