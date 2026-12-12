# Network Identity and Privacy

Status: privacy primitives, OS secret-store adapters, fail-closed grant policy, consent orchestration, and Linux/Windows peer-identity providers are implemented. Linux Unix-domain and Windows named-pipe IPC transports now provide strict length-prefixed request framing and derive peer identity from accepted server-side connections. The Windows pipe uses a protected DACL for the current user and LocalSystem, rejects remote clients, and reserves its first pipe instance. Both transports deliberately deny every grant because a NativeRelay-owned consent UI is not yet available. The grant manager now supports optional OS-protected state persistence, but it is not yet wired into either IPC listener. Live network-interface collection remains outstanding.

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

## Consent and grant policy

`nativerelay.privacy.grants.GrantManager` provides the central policy core, and
`nativerelay.privacy.consent.TrustedLocalConsentBroker` binds a UI decision to a
freshly observed peer identity and exact request:

- requires both a trusted consent broker and an OS-derived consumer identity provider; otherwise it denies;
- binds each approval to the exact consumer identity and exact request;
- scopes grants by permission, IP/MAC kind, and optionally interface;
- enforces a maximum 24-hour lifetime, supports one-time grants, and supports immediate revocation;
- records metadata-only audit events; raw network values are not accepted by the audit API.

A Linux-side identity provider is now available for a trusted broker: it reads
kernel-supplied Unix-socket peer credentials and requires Linux `SO_PEERPIDFD`
to pin the exact peer process while resolving its executable hash, UID, and
process-instance metadata. It fails closed when the kernel does not support
peer pidfds (Linux 6.5+). The broker must pass only the server-side accepted
socket; a requester-supplied PID is never accepted. Windows named-pipe peer
identity resolution is implemented as a building block, and the Windows named-pipe listener now owns its server-side pipe handle.

This is deliberately **not yet a complete security boundary**. The grant manager supports optional OS-protected persistence, but neither IPC listener is wired to that store yet. The state store is single-writer and requires a NativeRelay-owned broker host to serialize mutations. Both IPC transports
own their listening endpoints and accepted server-side connections, apply
bounded length-prefixed framing, reject caller-supplied identity fields, and
derive peer identity from the accepted connection. The Windows pipe DACL is
restricted to the current user and LocalSystem, and remote clients are rejected.
Both presenters are hard-disabled (`None`), so all requests are denied. There
is no NativeRelay-owned consent UI or production presenter. Until the trusted
host and UI exist, production raw-identity access must remain disabled. A
Python caller must never be allowed to supply its own identity provider,
broker, or approval decision.

The production broker must own the IPC listener, derive PID, executable
identity, user/session, and process-instance data from the OS (including
PID-reuse protection), then show consent in a NativeRelay-controlled surface.
The consent coordinator denies when no presenter exists or identity cannot be
revalidated. Linux has a peer-identity provider
for this broker; Windows has a named-pipe identity provider. Both providers are building blocks only; the trusted broker must own the accepted server-side IPC handle and prevent requesters from constructing or replacing the identity provider. It must be isolated from the
requesting process; an embedded Python API alone cannot enforce this boundary.

## Protected grant persistence

`nativerelay.privacy.protected_state.ProtectedGrantStateStore` stores the grant-state payload as a secret through the OS-backed `SecretStore` adapter. The payload is versioned, size-bounded, schema-checked, and verified after writes. `GrantManager` can restore and persist grant scope, process identity, expiry, one-time-use state, revocation, and a bounded metadata-only audit trail. It does not persist raw IP/MAC values. Corrupt state or unavailable protected storage must fail closed. This is currently an optional manager dependency and has not yet been connected to the IPC listeners; a single NativeRelay-owned broker process must serialize all mutations.

## Remaining grant requirements

The complete grant system must also provide all of the following:

- explicit user approval, not a boolean supplied by the requesting app;
- a named consumer and the exact `network.identity.read` permission;
- least-privilege scope (specific interface and identifier kinds where possible);
- bounded expiry and one-time grants where requested;
- immediate revocation;
- no raw identifiers in logs, audit records, exceptions or persisted grant data;
- OS-protected storage for per-consumer HMAC keys; optional protected grant-state storage is implemented but still needs broker-host integration;
- fail-closed behavior when secure storage or consent cannot be established.

MCP and other transports must call the same authorization layer; they must not
implement a parallel permission check or bypass it.

## Platform storage requirements

The current adapters are exposed from `nativerelay.privacy`:

- Windows: `WindowsDPAPISecretStore` uses DPAPI CurrentUser protection and
  stores only encrypted blobs under the user's LocalAppData directory.
- macOS: `MacOSKeychainSecretStore` uses the login Keychain through the system
  `security` utility.
- Linux: `LinuxSecretServiceStore` uses Secret Service through `secret-tool`
  (provided by libsecret-tools).
- `create_platform_secret_store()` selects the current platform backend and
  fails closed if its protected facility is unavailable.

The base implementation serializes get-or-create with a per-user inter-process
lock so concurrent NativeRelay processes do not generate competing keys.
There is no plaintext or in-memory fallback. Linux requires an active Secret
Service session; macOS may require Keychain authorization; Windows DPAPI keys
are tied to the current Windows user profile. These platform adapters still
need live testing on their native operating systems before being treated as
release-validated.
