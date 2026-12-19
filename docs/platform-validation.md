# Platform validation record

Last reviewed: 2026-12-19

This document separates automated test results, maintainer-run smoke tests, and checks that could not be completed because the host environment did not expose the required kernel or desktop facilities. A blocked or skipped check is not a pass.

## Current validation snapshot (v0.5.2)

| Area | Result | Evidence and limits |
|---|---|---|
| Physical Windows 10 full suite | Passed | 268 tests, 0 failures/errors, 16 expected platform skips. |
| Physical Windows 10 network identity smoke | Passed | Token-first mode and separately authorized raw-disclosure mode both completed. Sensitive raw values are not recorded. |
| WSL2 Ubuntu 24.04 Linux-specific suite | Passed with environment skips | 38 tests, 0 failures/errors, 2 live-kernel integration tests skipped. The other 36 tests passed. |
| WSL2 live CN_PROC process events | Blocked by environment | Kernel did not acknowledge the CN_PROC subscription in this WSL PID namespace. |
| WSL2 live fanotify events | Blocked by environment | `fanotify_init` failed with EPERM; live filesystem attribution was not verified. |
| Ubuntu 22.04/24.04 CI process integration | Passed | Controlled child start/exit and parent PID attribution passed on both hosted Ubuntu runners. |
| Ubuntu 22.04/24.04 CI fanotify integration | Not verified | Both runners reached the directory-only fallback but did not deliver the scoped directory-open event; the test explicitly skipped. |
| Linux broker protocol, peer identity, socket security, parser and runtime tests | Passed | Linux-specific WSL suite passed all non-live-kernel tests; Linux CI workflow also completed successfully on both Ubuntu versions. |
| Linux interactive Polkit desktop authorization | Pending | WSL2 has no active logind session or supported Polkit agent; a native desktop session is still needed. |
| macOS collector and broker | Unsupported | Native macOS event collection, Keychain storage and OS-native consent are not implemented. |

The release is proceeding with these limits disclosed. A skipped test is not counted as a pass. In particular, live Linux fanotify filesystem-event attribution remains an open community-validation item.

## Maintainer's WSL2 results

The maintainer's local Linux environment reported the WSL2 kernel:

`6.6.87.2-microsoft-standard-WSL2`

The WSL-compatible smoke suite produced these results:

### Passed

- Unix-domain socket peer identity: kernel PID/UID, pidfd, executable digest, and process-instance identity.
- Network interface enumeration and IP/MAC format and interface-scope validation. Raw identifiers were not printed.
- Local TCP and UDP loopback.
- Private broker socket directory and socket permissions (0700 and 0600).

### Blocked by the WSL environment

- **CN_PROC process lifecycle:** the kernel did not acknowledge the subscription. The diagnostic identified the distro's PID namespace/kernel configuration as the limitation. Running as root does not necessarily bypass PID namespace restrictions.
- **fanotify filesystem events:** elevated testing initialized fanotify in directory-only mode but did not deliver the expected scoped open event. The test therefore did not establish live filesystem event delivery.
- **Interactive Polkit authorization:** `nativerelay-privacy doctor` found no active logind session and no supported Polkit agent process. The broker refused to start rather than weakening OS authorization.

These results do not show that the collector code failed. They show that the current WSL environment cannot provide the required live kernel event or desktop-session conditions.

## Linux CI evidence

The Linux collector workflow ran on Ubuntu 22.04 and Ubuntu 24.04.

- The platform-neutral/parser suite completed with 268 tests and 21 skips on each runner.
- The WSL-compatible smoke suite passed peer identity, network identity collection, TCP/UDP loopback, private socket permissions, and process lifecycle on the CI host. Fanotify was blocked because `fanotify_init` could not initialize in that runner's environment.
- The privileged live CN_PROC integration test passed on both Ubuntu versions, including controlled child start/exit and parent PID attribution.
- The live fanotify integration test initialized the directory-only fallback but received no scoped directory-open event. It explicitly skipped with an environment-limitation message. Consequently, the workflow completed successfully, but live fanotify event attribution remains unverified by CI.

The live integration test is being kept honest: advanced file-capable fanotify modes must deliver the expected open and modify events or fail; the limited directory-only fallback only checks a directory-open event and reports a skip if the host does not deliver it. A skip is not counted as verification.

## Windows evidence

Windows CI jobs for Windows Server 2022 and 2025 passed the automated suite (238 tests, 18 skips per job). These tests cover Windows broker wiring, named-pipe peer identity, consent adapter behavior, and token/raw permission separation through automated test doubles and fixtures. They do not replace an interactive test on the maintainer's physical Windows session.

The maintainer also reran both smoke commands from the updated PR #39 checkout in a native Windows user session, after the direct-script import-path fix was added. Both token and raw modes completed successfully:

```powershell
python scripts\network_identity_smoke.py --mode token
python scripts\network_identity_smoke.py --mode raw
```

Confirm that token mode returns only `nrid:v1:` pseudonyms and does not request raw disclosure. Confirm that raw mode requires its separate Windows OS credential authorization. Do not paste raw IP or MAC values into issue reports or documentation.

## v0.5.0 release record

Release scope: feature release following v0.4.0. The 82 commits since v0.4.0 add the hardware/resource API, network-identity token and separately authorized raw-disclosure APIs, Linux and Windows privacy broker integrations, platform capability reporting, and expanded platform validation. This is an additive API and capability release; no breaking change is intended.

- PR #39 merged to `main`: `075f538b4a3c6dfe0be84ce053666545b1653de3`.
- Windows interactive token and raw smoke tests: passed on the maintainer's native Windows session.
- Linux unit, smoke, and privileged integration evidence: see the Linux CI and WSL2 sections above; fanotify event delivery and interactive Polkit remain unverified in the tested environments.
- Release CI and PyPI publication: pending the v0.5.0 tag workflow.

## Release gate

Do not describe Linux fanotify or Linux interactive Polkit authorization as fully verified until they pass on a real supported Linux desktop host. Windows native token/raw smoke verification is complete for the PR #39 revision; rerun it if the Windows broker or smoke-test implementation changes after this validation.

The release can proceed with clearly documented platform limits if all release-critical automated checks pass and the Windows native smoke tests pass. macOS must remain explicitly unsupported until its broker and authorization path are implemented and tested.


## Community Linux validation request for v0.5.2

We are looking for testers using a **native Ubuntu Server or Ubuntu Desktop installation** (not WSL or a restricted container) to help verify live fanotify filesystem events.

From a checkout of the release source, activate the project's virtual environment if used, then run this command from the repository root:

```sh
sudo env NATIVERELAY_LINUX_INTEGRATION=1 NATIVERELAY_LINUX_INTEGRATION_REQUIRED=1 "$(command -v python)" -m unittest discover -s tests -p test_linux_integration.py -v
```

The process test should report `ok`. For the filesystem test, a full file-capable fanotify mode should report `ok` after observing the scoped open and modify events. If the host only supports the directory-only fallback and cannot deliver the controlled directory-open event, the test will report a skip; please report that as **not verified**, not as a pass.

When reporting results, include:
- Ubuntu release and kernel version (`lsb_release -a` and `uname -a`).
- Whether the command was run on bare metal or a VM.
- The two test result lines and any capability/error messages.
- Whether the command was run with sudo.

Do not include raw IP/MAC addresses, private paths, usernames, or other sensitive machine details. Report results at [GitHub Issues](https://github.com/VeloraTech/NativeRelay/issues) with the title prefix `Linux fanotify validation:`.
