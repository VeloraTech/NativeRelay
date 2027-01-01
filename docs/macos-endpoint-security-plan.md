# macOS Endpoint Security implementation plan

## Purpose

Add native macOS process and security-event collection to NativeRelay using Apple's Endpoint Security (ES) framework. This is the next stage beyond the existing FSEvents filesystem-change collector.

Endpoint Security is an optional macOS security integration. It is not required for the hardware API, FSEvents, or network-identity tokenization. It must not be represented as a prerequisite for ordinary NativeRelay operation.

## Why Endpoint Security

FSEvents reports filesystem changes but does not identify the process responsible for a change. Endpoint Security can provide process lifecycle events and actor-attributed file operations through a system extension.

The first implementation should subscribe to notification events only. NativeRelay should not make authorization decisions or block system operations in its initial ES release.

## Required Apple platform setup

1. Create or use an Apple Developer team capable of distributing a macOS system extension.
2. Request Apple's approval for the `com.apple.developer.endpoint-security.client` entitlement.
3. Build and sign a System Extension target with the approved entitlement and a valid Developer ID signing identity.
4. Package the extension inside a containing macOS application using the System Extensions framework.
5. Install the containing app in the expected location, request extension activation, and allow the user to approve it in macOS settings when prompted.
6. Request Full Disk Access only for collection scopes that actually require it. Do not treat Full Disk Access as a replacement for the ES entitlement.
7. Verify activation and signing state with Apple's supported system-extension management tools.

A normal Python process, root process, or unsigned executable cannot replace the entitled system extension. Do not attempt to bypass Apple's entitlement or user-approval requirements.

## Proposed architecture

### 1. Keep the existing Python API

- Preserve the normalized NativeRelay event model, EventStream, CLI, capability reporting, and existing Linux/Windows collectors.
- Keep FSEvents as the broad recursive filesystem-change source.
- Report each source independently in capability and health output.

### 2. Add a small signed system-extension host

- Add a minimal Swift/Objective-C macOS app target to manage the System Extension lifecycle and activation requests.
- Keep the ES client inside the signed system extension target.
- Request only the ES entitlement and other permissions required for the implemented event families.
- Do not place entitlement-dependent code in the ordinary Python process.

### 3. Start with notification-only subscriptions

Initial event families:

- Process execution, fork, and exit.
- File open, create, write, rename, and unlink notifications where supported.
- Actor process identity and responsible-process identity from ES audit tokens.
- Executable identity and code-signing metadata where the ES message provides them.

Do not subscribe to AUTH events in the first milestone. AUTH events can synchronously affect whether an operation is allowed and need a separate security-policy design, strict latency budgets, fail-open/fail-closed decisions, and much stronger safety review.

### 4. Bridge to NativeRelay

- Use a versioned, local-only IPC protocol between the system extension and the NativeRelay broker.
- Authenticate the peer using OS-provided process identity; do not trust a caller-supplied PID or executable path.
- Bound message sizes and queues, apply backpressure, and report dropped events.
- Normalize timestamps, event names, actor/target identities, and source metadata at the broker boundary.
- Preserve audit-token-derived identity internally until the broker has securely resolved the process instance.
- Never serialize raw audit tokens or signing material into ordinary application logs.

### 5. Privacy and consent boundaries

- ES entitlement and extension activation are Apple platform authorization requirements; they are not the same thing as NativeRelay's network-identity consent grants.
- Keep network identity token grants and raw IP/MAC disclosure grants separate and unchanged.
- Avoid collecting command-line arguments by default. If later added, make them opt-in because arguments can contain secrets.
- Scope filesystem subscriptions where practical and document when system-wide ES visibility exceeds the application's requested scope.
- Provide clear capability states for entitlement missing, extension inactive, user approval pending, Full Disk Access missing, and runtime failure.

## Delivery phases

### Phase A — entitlement and packaging feasibility

- Confirm an Apple Developer team and entitlement-request path.
- Create the signed app/system-extension skeleton.
- Validate activation and deactivation on a physical Mac.
- Prove the extension can create an ES client and receive one harmless notification event.
- Exit criterion: a signed, user-approved extension starts reliably and reports its exact capability state.

### Phase B — process lifecycle

- Add EXEC, FORK, and EXIT notification subscriptions.
- Normalize actor identity and process-instance lifecycle.
- Add unit tests for message decoding and normalization.
- Add integration tests that launch and exit a scoped test process.
- Exit criterion: no fabricated identity, correct process-instance correlation, and explicit loss/error reporting.

### Phase C — actor-attributed filesystem events

- Add OPEN, CREATE, WRITE, RENAME, and UNLINK notification subscriptions.
- Correlate ES actor/target metadata with the shared event model.
- Keep FSEvents available as a complementary source; deduplicate only where reliable correlation identifiers exist.
- Exit criterion: actor attribution is proven on physical hardware and event loss is surfaced.

### Phase D — stabilization and release readiness

- Test supported macOS versions and Intel/Apple Silicon devices.
- Test extension update, restart, disable, uninstall, permission revocation, and broker crash recovery.
- Document signing, entitlement, activation, privacy, and troubleshooting.
- Publish a capability matrix that distinguishes hosted CI, simulator/unit tests, and physical-device verification.

## Test strategy and constraints

- GitHub-hosted macOS runners can run pure unit tests and build checks, but cannot prove the production entitlement, signing, user approval, or physical event behavior.
- Keep entitlement-independent parser and normalization tests in ordinary CI.
- Add a separately gated physical-Mac integration suite after the extension signing and activation path exists.
- Do not claim Endpoint Security support until the entitled extension has been activated and exercised on a physical Mac.
- No physical Mac or Apple Developer entitlement is currently confirmed for this work; Phase A is therefore a hard external dependency.

## Current status

Planning only. The existing FSEvents collector remains the supported macOS event source. Process lifecycle and actor-attributed file events remain unavailable until the entitlement, signed system extension, and physical-device validation are complete.
