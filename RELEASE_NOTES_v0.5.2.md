# NativeRelay v0.5.2 — Windows Attribution and Cross-Platform Validation

NativeRelay v0.5.2 is a patch release following v0.5.1.

## Highlights

- Improves Windows filesystem event attribution by combining recursive `ReadDirectoryChangesW` detection with independent Kernel-File ETW observations when file identity can be correlated to a scoped path.
- Preserves the ETW event-header process ID; directory-only notifications retain PID 0. NativeRelay does not guess the responsible process.
- Suppresses a matching directory notification only when its ETW counterpart has already been emitted.
- Excludes elevated WMI helper files from filesystem events by default, with an explicit `--include-self-events` opt-in.
- Continues the token-first network identity API and separate OS-authorized raw-disclosure path introduced in the 0.5.x series.

## Validation

- **Physical Windows 10:** 268 tests passed with 16 expected platform skips. Native token and separately authorized raw identity smoke tests passed.
- **WSL2 Ubuntu 24.04:** 38 Linux-specific tests ran; 36 passed and two live-kernel tests were skipped because the WSL kernel/PID namespace did not provide CN_PROC subscription acknowledgement or fanotify event delivery.
- **Ubuntu 22.04 and 24.04 GitHub Actions:** live CN_PROC child start/exit and parent attribution passed on both runners.
- **Linux fanotify:** live scoped filesystem-event attribution remains unverified. Both hosted Ubuntu runners reached a limited directory-only fallback but did not deliver the controlled event. The test explicitly skipped; this is not reported as a pass.
- Linux broker protocol, peer identity, socket permissions, parser, runtime and privacy tests passed.
- Linux interactive Polkit desktop authorization and macOS support remain pending/unsupported respectively.

## Community testing requested

Native Ubuntu Server/Desktop users are invited to help verify fanotify. Follow the exact command and reporting instructions in [docs/linux-support.md](docs/linux-support.md). Please report skipped tests as unverified and include Ubuntu/kernel details without sharing raw network identifiers or private machine data.

## Compatibility

- Python 3.11 or newer.
- No new runtime dependencies.
- No breaking API changes are intended.
- Linux and Windows capabilities remain dependent on OS/kernel facilities, permissions and session configuration. NativeRelay is best-effort observability, not a complete audit system.

## Installation

```sh
python -m pip install --upgrade nativerelay
```

Windows PowerShell installer and platform-specific guidance are documented in [docs/installation.md](docs/installation.md).
