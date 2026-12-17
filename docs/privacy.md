# Privacy

NativeRelay is local-first and has no network or cloud dependency. Collectors emit metadata only. They never read file contents, environment variable values, credentials, or secrets.

File paths, executable paths, PIDs, parent PIDs, and event times can still be sensitive. Process argv may contain tokens, passwords, or private paths. It is excluded by default; the Linux CLI requires explicit `--include-command` to read it from `/proc/<pid>/cmdline`. Consumers should keep event streams local and apply their own retention/access controls.

## Network identity

Network identity is a separate, opt-in API; it is never added to the ordinary hardware profile or event schema. Consumer-facing imports are provided by `nativerelay.privacy`: the preferred `request_network_identity_token_grant()` and `read_network_identity_tokens()` use the local consent broker and return pseudonyms only. Raw disclosure requires the separate `request_raw_network_identity_grant()` and `read_raw_network_identity()` flow. `NetworkIdentityVault` and `NetworkIdentityToken` provide the pseudonym primitives. Broker servers, grant managers, OS consent presenters and native collectors are internal implementation components and are not package-level consumer exports.

Raw IP and MAC addresses are not part of the ordinary hardware profile. A consumer can revoke its own outstanding grant through the broker or rotate its protected HMAC key; rotation changes future pseudonyms but cannot recall values already disclosed to another party. NativeRelay's
initial network-identity privacy primitives provide app-scoped HMAC-SHA-256
pseudonyms through `nativerelay.privacy`; these are stable within an app namespace
and are not reversible without the protected key. They are still linkable and
must be treated as sensitive metadata.

The pseudonymization API requires an injected OS-protected `SecretStore`. No
plaintext or in-memory production fallback is provided. The `network.identity.read` grant flow is brokered through the NativeRelay-owned
host and OS-protected state. Linux uses Polkit authentication; Windows uses the
Windows secure-desktop credential prompt. Raw network-interface collection is
internal to the broker and can return values only after grant authorization,
identity binding, scope validation and durable one-time-use accounting. See
[Network Identity and Privacy](network-identity-privacy.md).


## Network identity platform verification

The Windows interactive broker has been exercised successfully on a native Windows session in both modes. Token mode returned pseudonymous `nrid:v1:` identifiers; these are tokens, not raw IP/MAC addresses. The separate raw mode also completed successfully after its distinct Windows OS authorization was approved. Raw values are not included in logs or this documentation.

Linux desktop authentication remains pending real-session validation. A WSL2 environment without an active logind session and registered Polkit agent is not a valid substitute for that test. macOS broker support is not yet implemented.
