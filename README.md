# NativeRelay
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/nativerelay?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/nativerelay)

NativeRelay is a local-first, embeddable operating-system observability layer for developer tools. It normalizes the event interface across platforms, while platform-specific collectors expose different capabilities and coverage.

**Linux and Windows 10/11 have collectors with platform-specific coverage.** Windows process start/exit events use WMI trace notifications when permitted, otherwise a degraded Toolhelp snapshot fallback. Scoped recursive file create/modify/delete/rename detection uses `ReadDirectoryChangesW`; Kernel-File ETW independently emits actor-attributed events when its path correlation succeeds. ETW events retain their event-header PID, while directory-only notifications retain PID `0`. A directory duplicate is suppressed when the matching ETW event has already been emitted. Elevated WMI helper files are excluded from filesystem events by default; `nativerelay run --include-self-events` opts into seeing those internal files. File-open events are unsupported on Windows. macOS collector work is future work. NativeRelay reports native observations; it does not identify AI agents, infer file contents, or depend on AgentTrace.

## Phase 3 status

The Linux collector implements filesystem create, delete, and rename events via fanotify file-handle reporting (FAN_CREATE, FAN_DELETE, FAN_MOVED_FROM/FAN_MOVED_TO), when the kernel and filesystem support the required mode. Events are attributed to the reported process ID and paths are resolved via file handles. Rename notifications are emitted as separate source/destination events with direction metadata; consumers must correlate the pair. File events are filtered by the selected scope and optional include/exclude patterns. The process connector
(`NETLINK_CONNECTOR/CN_PROC`) reports netlink overrun as loss with unknown count;
fanotify queue overflow and malformed events are similarly reported. File events
support fnmatch-style include/exclude patterns. Collector shutdown closes sockets
before joining threads to prevent hangs.

On Windows 10/11, WMI process trace notifications provide process start and stop
events when policy permits. If WMI subscription is denied, NativeRelay falls
back to Toolhelp process snapshots every 200 ms; that best-effort fallback can
miss short-lived processes. Process start events cover activity after collection
starts, not processes already running. `ReadDirectoryChangesW` is always used
as the scoped recursive file-change detector for create, modify, delete, and
rename notifications. Kernel-File ETW runs alongside it and independently emits
an event with its event-header PID when FileKey/FileObject-to-path correlation
succeeds. Directory notifications retain PID `0`; they are suppressed only
when the matching ETW event has already been emitted. If the directory event
arrives first, both observations may be delivered rather than guessing which
process caused it. Windows file-open events are unsupported.
Notification-buffer overflows are reported as loss with an unknown count.

| Event | Linux status | Notes |
|---|---|---|
| `process.started`, `process.exited` | Best effort | Kernel fork/leader-exit notifications; short-lived forked processes are included when notifications arrive. A leader exit does not guarantee all threads in its group have stopped. CN_PROC netlink overrun reported as loss. |
| `file.opened` | Best effort | `fanotify` open event with PID and path for the selected scope, filtered by path patterns. |
| `file.modified` | Best effort | `fanotify` modification notification; does not report changed bytes or guarantee durable storage. |
| `file.created` | Best effort | `fanotify` create event with PID and path for the selected scope, filtered by path patterns. |
| `file.deleted` | Best effort | `fanotify` delete event with PID and path for the selected scope, filtered by path patterns. |
| `file.renamed` | Best effort | `fanotify` move/rename event with PID and path for the selected scope, filtered by path patterns. |

Capabilities distinguish supported (implemented but not started), available (active), degraded, permission-denied, unavailable, and unsupported states through the capability API/CLI. Stream-full drops are counted exactly; fanotify overflow, malformed events, and path resolution failures are reported with unknown or known loss counts. CN_PROC netlink overrun is reported as loss. Inspect the stream loss ledger and Linux collector status even during receive timeouts. No file contents or environment values are read. Process argv collection is opt-in because arguments can contain secrets.

## Installation

See the [installation guide](docs/installation.md) for standard pip, the Windows per-user installer (including automatic PATH setup), and optional pipx installation.

Quick install on Windows (PowerShell):

```powershell
$installer = Join-Path $env:TEMP "Install-NativeRelay.ps1"
Invoke-WebRequest "https://raw.githubusercontent.com/VeloraTech/NativeRelay/main/packaging/windows/Install-NativeRelay.ps1" -OutFile $installer
& $installer
```

Quick install with pip on Linux/macOS (where user installs are permitted):

```sh
python3 -m pip install --user --upgrade nativerelay
```

## Run locally

Python 3.11 or newer is required. Linux and Windows 10/11 use only standard-library Python modules and native OS facilities. From a Linux checkout:

```sh
nativerelay --version
nativerelay -V
python -m nativerelay.cli capabilities --scope /path/to/workspace
python -m nativerelay.cli observe --scope /path/to/workspace
python -m nativerelay.cli observe --scope /path/to/workspace --json
nativerelay run --format json --scope /path/to/workspace
# Include NativeRelay's own elevated-helper event-log files:
nativerelay run --format json --scope /path/to/workspace --include-self-events
# Path filtering:
nativerelay run --format json --scope /path/to/workspace --include-paths "*.py" --exclude-paths "test_*"
```

`nativerelay run --format json` is the installed console command for machine consumers. It writes compact JSON Lines to stdout: normalized event objects retain the event schema, while control records use `record_type` values `nativerelay.status` and `nativerelay.loss` (both schema version 1). Status records report startup, capability/health changes, and shutdown; loss records include the loss generation and cumulative loss ledger. Human diagnostics go to stderr. The command uses the current directory as its default scope and exits cleanly on Ctrl-C, SIGTERM, or Ctrl+Break on Windows. Exit codes are 0 for clean shutdown, 2 for invalid arguments, 3 when collection cannot start or no source is available, and 4 for runtime failure. Loss is reported, never recovered.

The process connector may be unavailable depending on kernel configuration and privilege; subscribing to its netlink multicast group generally requires root or `CAP_NET_ADMIN`. `fanotify` mount monitoring requires `CAP_SYS_ADMIN`; the CLI reports each degraded state. Use least privilege that satisfies the kernel on the target system. `--include-command` opts into process argument collection and should be used with care. On Windows, WMI policy can prevent process trace subscriptions, in which case the collector falls back to 200 ms process snapshots and reports degraded coverage. Windows command-line collection is also opt-in. Path filtering uses fnmatch patterns matched against the full path and basename.

## Embed

The platform-neutral event model, bounded stream, and collector contract live in `nativerelay`; import platform-specific collectors only at the application boundary. A consumer receives normalized `Event` objects, handles timeout and shutdown explicitly, and may serialize with `Event.to_json()`:

```python
from nativerelay import EventStream, StreamClosed
from collectors.linux import LinuxCollector

stream = EventStream(capacity=1024)
collector = LinuxCollector("/workspace")
collector.start(stream)
try:
    while True:
        try:
            event = stream.receive(timeout=1.0)
        except TimeoutError:
            # Consult collector.capabilities and collector.status before treating silence as meaningful.
            continue
        actor = "unknown" if event.process.pid == 0 else str(event.process.pid)
        print(event.type.value, actor, event.resource)
except StreamClosed:
    pass
finally:
    collector.stop()
```

The event contract does not require consumers to import a platform collector at the core boundary. Linux and Windows collectors report their own capabilities; macOS remains future work.

## Documentation

- [Architecture](docs/architecture.md)
- [Hardware API](docs/hardware-contract.md)
- [Hardware consumers](docs/hardware-consumers.md)
- [Hardware support matrix](docs/hardware-support-matrix.md)
- [Hardware validation evidence](docs/hardware-validation.md)
- [Event model](docs/event-model.md)
- [Linux support and limits](docs/linux-support.md)
- [Platform support](docs/platform-support.md)
- [Platform validation record](docs/platform-validation.md)
- [Privacy](docs/privacy.md)
- [Network identity and privacy](docs/network-identity-privacy.md)
- [Installation](docs/installation.md)
- [Development and testing](docs/development.md)
- [Roadmap](ROADMAP.md)
- [Design principles](docs/design-principles.md)

## Network identity privacy verification

The Windows interactive broker path has now been manually verified on a native Windows session using the end-to-end smoke test:

- **Token mode: passed** — `python scripts\\network_identity_smoke.py --mode token`. The broker returned pseudonymous `nrid:v1:` identifiers. These are NativeRelay tokens, not literal IP or MAC addresses.
- **Raw mode: passed** — `python scripts\\network_identity_smoke.py --mode raw`. The separate raw-disclosure authorization path succeeded, and raw values were returned only after the distinct OS authorization was approved.

This confirms both Windows authorization paths end to end: `network.identity.token.read` and the separately authorized `network.identity.read`. The token path does not imply or grant raw access. The raw smoke test can display sensitive IP/MAC values locally; those values are deliberately not recorded in this documentation.

**Platform verification status:** Windows 10 physical validation passed, including the full 268-test suite and separate token/raw identity smoke tests. On WSL2 Ubuntu 24.04, 36 of 38 Linux-specific tests passed; the two live kernel tests were blocked by WSL limitations. GitHub Actions on Ubuntu 22.04 and 24.04 verified live CN_PROC process start/exit and parent attribution. Live fanotify filesystem-event attribution remains unverified because the hosted runners did not deliver the scoped event. We are inviting testers on native Ubuntu Server/desktop installations to run the documented fanotify integration test and share results. Interactive Linux Polkit desktop authorization remains pending. macOS broker support remains unimplemented.

## Hardware API verification

The hardware API is implemented for Windows and Linux, with a macOS adapter
whose field coverage remains platform-dependent. Resource snapshot calls wait
for initial CPU/disk/network rate samples by default; consumers can request an
immediate partial snapshot and inspect per-metric availability states. The maintainer has exercised
hardware/resource snapshots on a physical Windows 10 machine: CPU, memory,
battery, disk, network and thermal-zone temperature readings were observed working. See the [hardware support matrix](docs/hardware-support-matrix.md)
and [validation evidence](docs/hardware-validation.md) for exact test scope.
A CI pass is not presented as physical-device validation.

## Project status

NativeRelay 0.5.2 is a patch release following v0.5.1. This release adds the hardware/resource API, token-first network identity API with separately authorized raw disclosure, Linux and Windows privacy broker integration, and expanded platform validation. Linux Phases 1–3 in the roadmap are marked complete. Linux CI on Ubuntu 22.04 and 24.04 verified CN_PROC process lifecycle and parent attribution; live fanotify event delivery remains unverified because the CI runners did not deliver the expected scoped event. On WSL2 Ubuntu 24.04, 36 of 38 Linux-specific tests passed; the two live kernel integration tests were skipped because CN_PROC subscription and fanotify event delivery were unavailable in that environment. The WSL2 smoke suite also verified peer identity, network identity collection, loopback networking, and private socket permissions. Native Ubuntu testers are invited to run the live fanotify test as described in [Linux support and validation](docs/linux-support.md). Windows Phase 4 remains best-effort: live integration passed on Windows 10 using the Toolhelp process-polling fallback and on Windows Server 2022/2025 CI. Native Windows token and separately authorized raw-disclosure smoke tests passed. WMI-backed process delivery and Windows 11 client behavior remain unverified. Windows file-change detection uses ReadDirectoryChangesW; Kernel-File ETW independently emits actor-attributed observations when correlation succeeds. Directory-only observations retain PID 0. File-open events remain unsupported. macOS broker and collector support remain unsupported. Prerelease tags build and run tests without publishing to PyPI; stable `vX.Y.Z` tags publish to PyPI only after validation. Capabilities and coverage depend on OS facilities and permissions; use the runtime capability report and read the [platform support matrix](docs/platform-support.md). NativeRelay is best-effort observability, not complete audit coverage. See [the v0.5.2 release notes](RELEASE_NOTES_v0.5.2.md) for this release summary.

MIT licensed. No cloud service, account, network connection, or remote telemetry is required.


### Windows file attribution

On Windows, `ReadDirectoryChangesW` is the dependable scoped file-change detector for create, modify, delete, and rename notifications. NativeRelay also attempts real-time `Microsoft-Windows-Kernel-File` ETW collection. ETW observations retain the PID from their own event header when FileKey/FileObject path correlation succeeds. Directory notifications retain PID 0; a matching directory notification is suppressed only if the corresponding ETW event has already been published. If the directory notification arrives first, both observations may be delivered rather than guessing which process caused it. ETW requires permission to start and consume a real-time session (administrator or Performance Log Users access). GitHub-hosted Windows runners have started the provider and received system events but have not consistently surfaced the live test's scoped file operations; the live attribution test is skipped only when the runner reports no scoped name/create/write events. Deterministic decoder and identity-correlation tests remain required in CI, and live actor attribution still requires physical Windows validation. NativeRelay never guesses an actor PID.
