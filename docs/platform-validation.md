# Platform validation record

Last reviewed: 2026-12-18

This document separates automated test results, maintainer-run smoke tests, and checks that could not be completed because the host environment did not expose the required kernel or desktop facilities. A blocked or skipped check is not a pass.

## Summary

| Area | Result | Evidence and limits |
|---|---|---|
| Python/unit suite on maintainer's WSL2 environment | Passed | 238 tests, 0 failures/errors, 17 skipped. The 17 skips were 2 opt-in Linux live-kernel tests (the integration flag was not set) and 15 Windows-only tests. |
| WSL2 host smoke suite | Partial | 4 checks passed; process lifecycle and filesystem event checks were blocked by WSL/kernel limitations. |
| Linux CI unit suite | Passed | 238 tests, 0 failures/errors, 17 skipped on each Ubuntu runner. |
| Linux CI host smoke suite | Partial | 5 checks passed; fanotify was blocked because initialization failed in the runner environment. |
| Linux CI live CN_PROC integration | Passed | Controlled child process start/exit and parent PID were verified on Ubuntu 22.04 and 24.04. |
| Linux CI live fanotify integration | Not verified | Fanotify initialized only in directory-only mode, but the runner delivered no scoped directory-open event. The test explicitly skipped this environment limitation; the workflow's green result must not be interpreted as a fanotify pass. |
| Linux interactive broker authorization | Pending | WSL2 had no active logind session and no supported Polkit authentication agent. The broker correctly refused to start. |
| Windows CI | Passed | Windows 2022 and 2025 test jobs passed; each ran 238 tests with 18 platform/environment skips. These are automated tests, not an interactive secure-desktop prompt test. |
| Windows interactive token/raw broker smoke | Passed on PR revision | The maintainer reran both token and raw modes from the updated PR checkout in a native Windows user session after the smoke script import-path fix. Both commands completed successfully. Raw network identifiers are not included in this record. |
| macOS broker | Unsupported | Native macOS broker IPC, Keychain storage, and OS-native consent are not implemented. |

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

- The platform-neutral/parser suite completed with 238 tests and 17 skips on each runner.
- The WSL-compatible smoke suite passed peer identity, network identity collection, TCP/UDP loopback, private socket permissions, and process lifecycle on the CI host. Fanotify was blocked because `fanotify_init` could not initialize in that runner's environment.
- The privileged live CN_PROC integration test passed on both Ubuntu versions.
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
