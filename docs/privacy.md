# Privacy

NativeRelay is local-first and has no network or cloud dependency. Collectors emit metadata only. They never read file contents, environment variable values, credentials, or secrets.

File paths, executable paths, PIDs, parent PIDs, and event times can still be sensitive. Process argv may contain tokens, passwords, or private paths. It is excluded by default; the Linux CLI requires explicit `--include-command` to read it from `/proc/<pid>/cmdline`. Consumers should keep event streams local and apply their own retention/access controls.

## Network identity

Raw IP and MAC addresses are not part of the ordinary hardware profile. NativeRelay's
initial network-identity privacy primitives provide app-scoped HMAC-SHA-256
pseudonyms through `nativerelay.privacy`; these are stable within an app namespace
and are not reversible without the protected key. They are still linkable and
must be treated as sensitive metadata.

The pseudonymization API requires an injected OS-protected `SecretStore`. No
plaintext or in-memory production fallback is provided. The raw-identity
permission `network.identity.read`, trusted consent flow, and platform secret
store implementations are still under development. See
[Network Identity and Privacy](network-identity-privacy.md).
