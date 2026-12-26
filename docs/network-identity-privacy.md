# Network Identity and Privacy

Status: the Linux and Windows broker paths have OS-authenticated consent adapters, per-user lifecycle installers, a grant-bound raw identity read operation, and native interface collectors. Automated tests cover both platforms. **Windows token and raw-disclosure flows have also passed interactive end-to-end smoke tests on a native Windows session. Linux interactive desktop validation remains pending.** macOS is not supported by this broker.

## Permission boundary

Raw IP and MAC addresses are sensitive data. They are not part of ordinary hardware profiles, resource snapshots, or the default telemetry API. The preferred consumer path returns pseudonymous tokens; raw disclosure is a separate explicit permission.

Token permission: `network.identity.token.read`

Raw disclosure permission: `network.identity.read`

A requester must obtain a grant through the NativeRelay-owned broker, then submit that grant ID on a separate read request. The broker derives caller identity from the accepted server-side IPC connection, restores grant state from the OS-protected vault, verifies the exact process identity and requested kinds/interfaces, durably consumes one-time authorization, and only then invokes the internal native collector. Token requests use `network.identity.token.read`; raw requests require `network.identity.read`. Token requests are pseudonymized inside the broker using an HMAC key from OS-protected secret storage and a namespace derived from authenticated consumer ID, OS user, and executable SHA-256. No caller-supplied app ID or namespace is accepted. Only pseudonymous tokens cross IPC for token requests.

The raw collector is deliberately not exported from `nativerelay.privacy`. It is an internal broker implementation module. Ordinary collectors remain metadata-only.

## OS-authenticated consent

### Linux: Polkit

The broker refuses startup unless the kernel supports `SO_PEERPIDFD` (Linux 6.5+) and delegates authentication to the active system Polkit agent using `pkcheck --allow-user-interaction` and the OS-derived requester PID. Token access uses `org.nativerelay.network-identity.token.read`; raw disclosure uses `org.nativerelay.network-identity.read`. Each action has its own policy and human-readable message. Both require active-session user authentication (`auth_self`) and deny inactive sessions and all other users by default. The broker passes application path, executable SHA-256, permission, kinds, interfaces and lifetime as Polkit request details. No Tk or Python-drawn window is used as an approval signal. Polkit verifies the authorization decision through its daemon and registered agent, but Linux does not provide one universal secure-desktop guarantee across desktop environments; a compromised session or credential-phishing overlay remains a residual risk.

The Linux installer installs both action files into `/usr/share/polkit-1/actions/` as root. A registered Polkit authentication agent must be running in the user's desktop session. If `pkcheck`, the policy, the agent, or authentication is unavailable, the broker denies.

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

The strict version-1 IPC protocol supports three operations:

1. `request_grant`: asks for a platform-authenticated grant and returns a grant ID only. Its permission is either `network.identity.token.read` or `network.identity.read`.
2. `read_identity_tokens`: supplies a token grant ID and requested kinds/interfaces. The broker verifies OS peer identity and scope, persists one-time use consumption, collects values internally, pseudonymizes them, and returns tokens only.
3. `read_identity`: supplies a raw-read grant ID and requested kinds/interfaces. The broker verifies the separate raw permission and returns raw values only after explicit approval.

Unknown fields, duplicate JSON keys, caller-supplied identity assertions, malformed grant IDs, out-of-scope kinds/interfaces, expired/revoked grants, storage errors, and collector failures all fail closed. A one-time grant is consumed once per complete collection operation, including a request for both IP and MAC.

The preferred client helpers are `request_network_identity_token_grant()` and `read_network_identity_tokens()`. Raw disclosure requires `request_raw_network_identity_grant()` and `read_raw_network_identity()`. Consumers can revoke their own grants with `revoke_network_identity_grant()` and rotate their own pseudonym key with `rotate_network_identity_tokens()`. Rotation changes future tokens for that consumer namespace; it cannot retract tokens already copied or shared. The legacy `request_network_identity_grant()` / `read_network_identity()` names remain compatibility aliases for the explicit raw flow; new consumers should use the token-first helpers. The interactive end-to-end smoke test is provided at `scripts/network_identity_smoke.py`. Its default mode first requests a token grant and reads pseudonyms, then requests a separate raw-disclosure grant and reads raw values. Raw values are intentionally printed by that explicit smoke-test script only after the second, distinct authorization succeeds. Use `--mode token` to test only the preferred token path or `--mode raw` to test only explicit raw disclosure.

## Automated and interactive validation

Automated tests cover protocol validation, denial before collector invocation, process identity binding, interface/kind scope, one-time consumption across IP+MAC, collector output validation, platform consent adapter invocation, and packaging composition. GitHub Actions Windows and Linux workflows must pass on the current branch head.

#### Maintainer validation — physical Windows 10

The maintainer has successfully run `scripts/network_identity_smoke.py` on a physical Windows 10 machine using a local Windows account. The secure Windows credential prompt appeared, Windows accepted the account credentials, and the NativeRelay consent/broker flow completed successfully. This confirms the local-account credential-verification path on that machine. It does not establish Windows Hello/PIN support, smart-card compatibility, Windows 11 client support, or compatibility with every Windows account policy. No password or credential material is recorded here.

Run the real interactive smoke test separately on each supported OS:

```sh
python scripts/network_identity_smoke.py
```

In the default `--mode both`, the test should display two distinct native OS authentication requests in sequence: first for pseudonymous tokens, then for raw IP/MAC disclosure. Approve both to validate both paths. Deny or cancel the first and confirm the raw request is never attempted; deny or cancel the second and confirm no raw values are returned. Each read uses a one-time grant. Also test a specific interface with `--interfaces wlan0` (Linux) or the exact Windows adapter friendly name.

A CI pass does not substitute for desktop tests. **Windows interactive verification (completed):** the maintainer ran `python scripts/network_identity_smoke.py --mode token` and `python scripts/network_identity_smoke.py --mode raw` on native Windows; both succeeded. The token test returned `nrid:v1:` pseudonyms, and the raw test succeeded only after the separate OS authorization was approved. No raw addresses are recorded here.

**Linux interactive verification (pending):** Linux requires a real active logind desktop session, a registered Polkit authentication agent, and a kernel supporting `SO_PEERPIDFD`. A tested WSL2 session had no active logind session and no registered Polkit agent, so it correctly refused to start the broker; this is an environment limitation, not a reason to weaken the authorization policy. Windows requires the secure-desktop credential prompt, DPAPI and named-pipe tests to run in an actual interactive user session.

## Storage and pseudonyms

Grant metadata and per-consumer HMAC keys remain protected by the OS secret store. The broker derives each token namespace from authenticated consumer identity (consumer ID, OS user, executable digest), not a caller-controlled application identifier. Tokens are stable across launches while the protected key remains unchanged and remain linkable within that consumer namespace. The grant-state payload contains no raw network values. Pseudonyms generated by `NetworkIdentityVault` are app-scoped, stable while the protected key remains available, and still linkable within that namespace.

## Remaining work

- Complete interactive desktop testing on current Linux distributions with their Polkit agents and on supported Windows versions.
- Validate Windows Hello/smart-card compatibility or document password-only reauthentication as the supported contract.
- Sign and protect broker binaries/install locations, and add a separately privileged broker-host integrity boundary if protection against same-user compromise is required.
- Add macOS broker IPC, Keychain validation and an OS-native consent flow before claiming macOS support.
- Continue security review of platform API bindings and collector behavior across adapter types, VPNs, virtual interfaces, IPv6 scopes and unusual interface names.

MCP and any future transports must call the same broker authorization boundary. They must not import or invoke the internal raw collector directly.
