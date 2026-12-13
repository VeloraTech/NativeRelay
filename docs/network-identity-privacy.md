# Network Identity and Privacy

Status: the Linux and Windows broker paths now have OS-authenticated consent adapters, per-user lifecycle installers, a grant-bound raw identity read operation, and native interface collectors. These paths are implemented in source and covered by automated tests. Real desktop authentication and hardware/network-specific behavior still require interactive validation on both operating systems. macOS is not supported by this broker.

## Permission boundary

Raw IP and MAC addresses are sensitive data. They are not part of ordinary hardware profiles, resource snapshots, or the default telemetry API.

The separate permission is:

`network.identity.read`

A requester must obtain a grant through the NativeRelay-owned broker, then submit that grant ID on a separate read request. The broker derives the caller identity from the accepted server-side IPC connection, restores grant state from the OS-protected vault, verifies the exact process identity and requested kinds/interfaces, durably consumes one-time authorization, and only then invokes the internal native collector. Raw values are returned only in the successful authorized read response.

The raw collector is deliberately not exported from `nativerelay.privacy`. It is an internal broker implementation module. Ordinary collectors remain metadata-only.

## OS-authenticated consent

### Linux: Polkit

The broker refuses startup unless the kernel supports `SO_PEERPIDFD` (Linux 6.5+) and delegates authentication to the active system Polkit agent using `pkcheck --allow-user-interaction` and the OS-derived requester PID. The action is `org.nativerelay.network-identity.read`. The included policy requires active-session user authentication (`auth_self`) and denies inactive sessions and all other users by default. The broker passes application path, executable SHA-256, permission, kinds, interfaces and lifetime as Polkit request details. No Tk or Python-drawn window is used as an approval signal. Polkit verifies the authorization decision through its daemon and registered agent, but Linux does not provide one universal secure-desktop guarantee across desktop environments; a compromised session or credential-phishing overlay remains a residual risk.

Install the action file to `/usr/share/polkit-1/actions/` as root. A registered Polkit authentication agent must be running in the user's desktop session. If `pkcheck`, the policy, the agent, or authentication is unavailable, the broker denies.

### Windows: secure-desktop credential reauthentication

The broker calls `CredUIPromptForWindowsCredentialsW` with `CREDUIWIN_SECURE_PROMPT`, requesting the Windows secure desktop. The dialog shows the requesting executable, its SHA-256, permission, identifier kinds, interfaces, grant duration and use limit. Credentials are verified with `LogonUserW`; the authenticated SID and broker session must match the OS-derived requester identity. Password and authentication buffers are zeroed before release and are never persisted by NativeRelay.

This currently verifies Windows account credentials. Windows Hello and smart-card flows have not been validated. The OS credential prompt remains open until the user responds or cancels; Windows does not use the Linux Polkit timeout path.

Neither adapter trusts a boolean or UI result supplied by the requesting process. Windows explicitly requests the secure desktop; Linux delegates to the system Polkit agent and does not claim secure-desktop isolation. A failed, cancelled, mismatched, unavailable or unsupported authentication path denies.

## Broker installation and lifecycle

### Linux

`packaging/linux/install-broker.sh` installs the current checkout into the user's Python environment, installs the Polkit action with administrator authorization, and enables `nativerelay-broker.service` as a systemd user service. The unit runs in the user's interactive session, uses a private runtime directory and umask, restarts after failures, and applies systemd sandbox restrictions. Manage it with:

```sh
systemctl --user status nativerelay-broker
systemctl --user restart nativerelay-broker
journalctl --user -u nativerelay-broker -f
```

Uninstall the user service with `packaging/linux/uninstall-broker.sh`. The system Polkit action is left installed and can be removed by an administrator if desired.

### Windows

Run `packaging/windows/Install-NativeRelayBroker.ps1` from an elevated or normal PowerShell session as appropriate for the current-user Python installation. It installs the checkout into the current user's Python environment and registers a Task Scheduler task that starts the broker at interactive logon, runs with a limited user token, ignores duplicate instances and restarts after failures.

Manage it in Task Scheduler under **NativeRelay Privacy Broker**. Remove it with `packaging/windows/Uninstall-NativeRelayBroker.ps1`.

These are per-user interactive brokers, not LocalSystem/root services. They intentionally retain the logged-in user's OS secret-store and desktop authentication context. Lifecycle restart and filesystem/pipe permissions reduce accidental exposure, but a compromised same-user account can still modify its own user service/task or replace user-owned program files. Code signing and a separately privileged host-integrity boundary remain future hardening.

## Native collection and IPC

The internal native collector supports:

- Linux: interface enumeration, the primary IPv4 address via interface ioctl, IPv6 addresses from `/proc/net/if_inet6`, and MAC addresses from sysfs. Tentative and DAD-failed IPv6 addresses are excluded.
- Windows: active non-loopback adapters, IPv4/IPv6 unicast addresses, and physical MAC addresses via `GetAdaptersAddresses`.

The strict version-1 IPC protocol supports two operations:

1. `request_grant`: asks for a platform-authenticated grant and returns a grant ID only.
2. `read_identity`: supplies the grant ID and requested kinds/interfaces. The broker verifies the OS peer identity and scope, persists one-time use consumption, and only then collects and returns raw values.

Unknown fields, duplicate JSON keys, caller-supplied identity assertions, malformed grant IDs, out-of-scope kinds/interfaces, expired/revoked grants, storage errors, and collector failures all fail closed. A one-time grant is consumed once per complete collection operation, including a request for both IP and MAC.

The client helpers are `request_network_identity_grant()` and `read_network_identity()`. An interactive end-to-end smoke test is provided at `scripts/network_identity_smoke.py`. Raw values are intentionally printed by that explicit smoke-test script only after the broker grants the read.

## Automated and interactive validation

Automated tests cover protocol validation, denial before collector invocation, process identity binding, interface/kind scope, one-time consumption across IP+MAC, collector output validation, platform consent adapter invocation, and packaging composition. GitHub Actions Windows and Linux workflows must pass on the current branch head.

Run the real interactive smoke test separately on each supported OS:

```sh
python scripts/network_identity_smoke.py
```

The test should display the native OS authentication UI. Approve it to receive the current active interface values; cancel or deny it and confirm no values are returned. Then run it again and confirm a new one-time grant is required. Also test a specific interface with `--interfaces wlan0` (Linux) or the exact Windows adapter friendly name.

A CI pass does not substitute for these desktop tests. In particular, Linux requires a running Polkit agent and a kernel supporting `SO_PEERPIDFD`; Windows requires the secure-desktop credential prompt, DPAPI and named-pipe tests to run in an actual interactive user session.

## Storage and pseudonyms

Grant metadata and per-consumer HMAC keys remain protected by the OS secret store. The grant-state payload contains no raw network values. Pseudonyms generated by `NetworkIdentityVault` are app-scoped, stable while the protected key remains available, and still linkable within that namespace.

## Remaining work

- Complete interactive desktop testing on current Linux distributions with their Polkit agents and on supported Windows versions.
- Validate Windows Hello/smart-card compatibility or document password-only reauthentication as the supported contract.
- Sign and protect broker binaries/install locations, and add a separately privileged broker-host integrity boundary if protection against same-user compromise is required.
- Add macOS broker IPC, Keychain validation and an OS-native consent flow before claiming macOS support.
- Continue security review of platform API bindings and collector behavior across adapter types, VPNs, virtual interfaces, IPv6 scopes and unusual interface names.

MCP and any future transports must call the same broker authorization boundary. They must not import or invoke the internal raw collector directly.
