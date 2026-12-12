# Network Identity and Privacy

Status: initial privacy primitives implemented; OS-backed storage and consent
management are not yet implemented.

## Permission boundary

Raw network identifiers are sensitive data. Access to raw IP and MAC addresses
must use the separate permission:

`network.identity.read`

Ordinary hardware-profile and resource-snapshot access must not expose raw IP
or MAC addresses. The permission must be enforced by every access path,
including future CLI, IPC and MCP interfaces.

## Default representation

Where a consumer needs stable comparison without learning the identifier,
NativeRelay may provide an app-scoped pseudonym generated with HMAC-SHA-256.
The key is unique per consumer namespace. The same identifier is stable for
that consumer while its key remains available; different consumer namespaces
produce unrelated tokens.

A token is a pseudonym, not encryption. It cannot be reversed without the
secret key, but it remains linkable within its application namespace. Consumers
must still treat it as potentially sensitive data.

The initial implementation is in `nativerelay.privacy.network_identity`.
It requires a `SecretStore` implementation and intentionally has no plaintext
or in-memory production fallback.

## Identity and threat model

An `app_id` is currently a key namespace, not proof of the caller's identity.
A caller-supplied identifier must never be treated as authentication. Before
raw-identity grants are enabled, NativeRelay needs a trusted local consent
surface and a process/consumer identity binding. An embedded Python API alone
cannot provide a security boundary against arbitrary code running as the same
user.

## Grant requirements

The raw-identity grant system is a subsequent implementation step. It must
provide all of the following:

- explicit user approval, not a boolean supplied by the requesting app;
- a named consumer and the exact `network.identity.read` permission;
- least-privilege scope (specific interface and identifier kinds where possible);
- bounded expiry and one-time grants where requested;
- immediate revocation;
- no raw identifiers in logs, audit records, exceptions or persisted grant data;
- OS-protected storage for grant state and per-consumer HMAC keys;
- fail-closed behavior when secure storage or consent cannot be established.

MCP and other transports must call the same authorization layer; they must not
implement a parallel permission check or bypass it.

## Platform storage requirements

A production `SecretStore` must use the operating system's protected secret
facility (for example DPAPI on Windows, Keychain on macOS, and Secret Service
on Linux). If the facility is unavailable or locked, NativeRelay must report
that secure storage is unavailable and refuse to persist or expose protected
identity data. Plaintext files, environment variables and hard-coded keys are
not acceptable fallbacks.
