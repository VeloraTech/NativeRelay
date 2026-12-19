# Platform support — Capability Matrix

NativeRelay normalizes the event interface across platforms, while platform-specific collectors expose different capabilities and coverage.

**Status legend:**
- **Implemented & Verified** — Code exists, tests pass, validated on real OS in CI
- **Implemented (Best Effort)** — Code exists, but kernel/OS limits prevent complete coverage; loss reported
- **Partially Supported** — Some events implemented, others not; see details
- **Unsupported** — Intentionally not implemented; appears in `EventType` but never emitted
- **Planned / not supported** — No validated supported collector is available; experimental or incomplete source does not count as support

---

## Linux (Phases 1–3 — Implemented, best effort)

| Capability | Event Types | Status | OS Mechanism | Required Privileges | Known Limitations | Verification Evidence |
|---|---|---|---|---|---|---|
| Process start | `process.started` | Implemented & Verified | `NETLINK_CONNECTOR/CN_PROC` fork notification | `CAP_NET_ADMIN` (or root) | Short-lived children included when notification arrives; thread clones filtered; leader exit != all threads stopped; CN_PROC silently ignored outside initial PID/user namespaces; no precise kernel queue loss accounting | CI: Ubuntu 22.04 & 24.04 (root); unit tests for fork packet parsing, thread clone filtering, connector ack handling |
| Process exit | `process.exited` | Implemented & Verified | `NETLINK_CONNECTOR/CN_PROC` exit notification | `CAP_NET_ADMIN` (or root) | Reports thread-group leader exit with `leaderThreadExit: true`; multithreaded process may have other threads running; exit status/signal reported | CI: Ubuntu 22.04 & 24.04 (root); unit tests for exit packet parsing, metadata |
| Process connector loss detection | - | Implemented (Best Effort) | `NLMSG_OVERRUN` netlink message | `CAP_NET_ADMIN` | Only detects netlink buffer overrun; kernel-internal CN_PROC queue loss cannot be precisely quantified; reported as loss with unknown count | Unit test: `test_cn_proc_netlink_overrun_is_reported_as_native_loss` |
| File open | `file.opened` | Implemented & Verified | `fanotify` (`FAN_OPEN`) mount mark + `/proc/self/fd` resolution | `CAP_SYS_ADMIN` (or root) | Mount-wide notification filtered to scope + fnmatch patterns; bind mounts may bypass mark; container/PID/mount namespace boundaries apply; does not prove content read | CI: Ubuntu 22.04 & 24.04 (root); WSL2 6.6.87 (root); unit tests for fanotify parsing, overflow, malformed events, path resolution failures |
| File modify | `file.modified` | Implemented & Verified | `fanotify` (`FAN_MODIFY`) mount mark + `/proc/self/fd` resolution | `CAP_SYS_ADMIN` (or root) | Same as file open; does not identify changed bytes or guarantee durable storage | CI: Ubuntu 22.04 & 24.04 (root); WSL2 6.6.87 (root); unit tests |
| File create | `file.created` | Implemented (Best Effort) | `fanotify` (`FAN_CREATE`) file-handle reporting | `CAP_SYS_ADMIN` (or root) | Requires a compatible fanotify mode/kernel/filesystem; runtime capability may be unavailable; path filtered to scope | Implemented; live create delivery is not covered by current integration workflow |
| File delete | `file.deleted` | Implemented (Best Effort) | `fanotify` (`FAN_DELETE`) file-handle reporting | `CAP_SYS_ADMIN` (or root) | Requires a compatible fanotify mode/kernel/filesystem; runtime capability may be unavailable; path filtered to scope | Implemented; live delete delivery is not covered by current integration workflow |
| File rename | `file.renamed` | Implemented (Best Effort) | `fanotify` move notifications with file-handle reporting | `CAP_SYS_ADMIN` (or root) | Source and destination notifications are separate events with direction metadata; consumer correlation required; runtime capability may be unavailable | Implemented; live rename delivery is not covered by current integration workflow |
| Fanotify loss detection | - | Implemented | `FAN_Q_OVERFLOW`, malformed/truncated events, path resolution failures | `CAP_SYS_ADMIN` | Queue overflow reported with unknown count; malformed/truncated events reported; path resolution failures report known masked operation count | Unit tests: `test_fanotify_overflow_packet_is_reported_with_sequence`, `test_native_loss_reserves_sequence_and_reports_unknown_count`, `test_linux_stream_drop_creates_sequence_gap_and_loss_report` |
| Path filtering | - | Implemented & Verified | Userspace fnmatch on resolved absolute path + basename | None (userspace) | Patterns matched against full path and basename; include patterns require at least one match; exclude patterns filter out; scope boundary always enforced | 5 new unit tests: scope matching, include patterns, exclude patterns, combined, collector init |
| Shutdown reliability | - | Implemented | Socket/fd closure before thread join | None | Sockets closed to unblock blocking reads; threads joined with 2s timeout; loss info preserved after stream close | Unit tests verify stop() behavior; manual verification |
| Event stream bounded buffer | - | Implemented | In-process `queue.Queue` | None | Capacity configurable (default 1024); drops counted exactly; loss reported with sequence | Unit tests: `test_bounded_stream_and_timeout`, `test_linux_stream_drop_creates_sequence_gap_and_loss_report` |
| Process argv collection | - | Implemented (Opt-in) | `/proc/<pid>/cmdline` read | `CAP_DAC_READ_SEARCH` (or root) | Opt-in via `--include-command`; may contain secrets; excluded by default | Unit tests verify command field present/absent |

**Linux CI Verification (v0.5.2):**
- GitHub Actions: Ubuntu 22.04 and 24.04 — live CN_PROC child start/exit and parent PID attribution passed on both runners.
- GitHub Actions: fanotify initialized only in the directory-only fallback; the controlled scoped directory-open event was not delivered, so the live fanotify test explicitly skipped. Live fanotify attribution is not verified by CI.
- Maintainer WSL2 Ubuntu 24.04: 38 Linux-specific tests ran; 36 passed and the two live kernel integration tests were skipped because CN_PROC subscription and fanotify event delivery were unavailable in that WSL environment.
- Linux parser, broker protocol, peer identity, socket security, runtime and privacy tests passed in WSL2 and CI. See [platform validation](platform-validation.md) and [Linux support](linux-support.md) for exact evidence and the community test command.

## Windows (Phase 4 — Good-faith implementation; best effort)

The CLI selects `WindowsCollector` on Windows. This is a good-faith, best-effort implementation rather than a complete audit source. Scoped file-change detection is always provided by recursive `ReadDirectoryChangesW`. A real-time `Microsoft-Windows-Kernel-File` ETW session runs alongside it and independently emits actor-attributed observations when FileKey/FileObject identity records can be correlated to a scoped path. Directory notifications retain PID 0; they are suppressed only when the matching ETW event has already been emitted. If the directory notification arrives first, both observations may be delivered rather than inferring an actor. When ETW is unavailable or a path cannot be correlated, directory notifications remain available with PID 0. ETW real-time consumption requires an administrator or Performance Log Users access. The earlier Windows 10 physical check covered directory notifications; physical Windows 10 validation of ETW event attribution is still required. GitHub-hosted Windows 2022/2025 runners have started the Kernel-File session and received system ETW records, but the live attribution test has observed no scoped name/create/write events for its own test file. In that specific hosted-runner condition, the live test is reported as skipped rather than treating the runner's lack of scoped events as a decoder failure. Deterministic payload-decoding and identity-correlation tests remain mandatory in CI; live attribution remains unverified until exercised on a physical Windows host. No Windows 11 client was available for validation. On the local Windows 10 host, ordinary-user WMI trace subscriptions were denied while an elevated PowerShell session successfully registered both trace classes and received a process-start event. NativeRelay now retries WMI tracing through a separate, narrowly scoped PowerShell helper after an access-denied result. Windows displays the standard UAC consent prompt; only that helper is elevated. If consent is declined, unavailable, or the elevated subscription fails, NativeRelay continues with Toolhelp polling. The Python process, hardware collection, and filesystem monitoring remain at the caller's original privilege level. Direct library consumers default to `elevation_policy="never"` and can opt in with `WindowsCollector(..., elevation_policy="prompt")`. The interactive `observe` and `capabilities` CLI commands prompt by default and accept `--no-elevation`; machine-oriented `run` remains non-interactive unless `--elevate-process-monitoring` is supplied.

| Capability | Event Types | Status | OS Mechanism | Required Privileges | Known Limitations | Verification |
|---|---|---|---|---|---|---|
| Process start/exit | `process.started`, `process.exited` | Implemented (Best Effort) | WMI `Win32_ProcessStartTrace` / `Win32_ProcessStopTrace`, optional isolated UAC-elevated helper, with Toolhelp snapshot polling fallback | WMI trace subscription may require elevation on some hosts; standard process enumeration for fallback | No initial events for already-running processes; fallback polls every 200 ms and can miss short-lived processes; UAC may be declined; command line is only queried in WMI mode with explicit opt-in; exit records are enriched from cached start metadata when WMI reports zero parent/session values | Live Toolhelp integration passed on Windows 10 and Windows Server 2022/2025 CI; WMI class registration and event delivery separately verified in an elevated PowerShell session on Windows 10; NativeRelay's elevated-helper integration awaits physical validation |
| File open | `file.opened` | Unsupported | Not provided by `ReadDirectoryChangesW` | — | No file-open events | Capability reports unsupported |
| File create/modify/delete/rename | `file.created`, `file.modified`, `file.deleted`, `file.renamed` | Implemented (Best Effort) | Recursive `ReadDirectoryChangesW` for detection; `Microsoft-Windows-Kernel-File` ETW for independent best-effort actor-attributed observations | Directory watcher requires read/list access to selected directory; ETW enrichment requires administrator or Performance Log Users access | ReadDirectoryChangesW provides file-change coverage even when ETW is unavailable or cannot correlate a path. ETW observations retain their own event-header PID only when FileKey/FileObject-to-path correlation succeeds; directory observations retain PID 0. A directory duplicate is suppressed only if the matching ETW event has already been emitted; when the directory notification arrives first, both observations may be delivered. The ETW provider is system-wide and events are scope-filtered in userspace. Rename path semantics are provider-reported; old/new pairing is not inferred. Elevated helper files are suppressed by exact path by default and can be included with `--include-self-events`. | Parser and identity-correlation unit tests in CI; hosted Windows live test skips only when no scoped ETW events are delivered; physical Windows 10 ETW actor-attribution validation still required |
| Loss detection | - | Implemented (Best Effort) | Directory notification overflow / zero-byte completion and bounded event stream | Same as directory notifications | Native overflow count is unknown; no recovery/replay | Unit and live integration tests |
| Path filtering | - | Implemented | Userspace fnmatch against absolute path or basename | None beyond directory access | Scope boundary always enforced | Unit tests |
| Process command line | - | Implemented (Opt-in) | WMI `Win32_Process` query at process-start notification | WMI process-query access | May race with short-lived processes and can contain secrets; excluded by default | Unit coverage / opt-in |
| Shutdown | - | Implemented | Stop WMI subscription process and cancel overlapped directory I/O; JSONL CLI handles SIGINT, SIGTERM, and Windows SIGBREAK | None | Native cancellation behavior is OS-dependent | Unit and live integration tests |

Windows file-change detection always uses `ReadDirectoryChangesW` for scoped create, modify, delete, and rename notifications. Kernel-File ETW runs alongside it and independently emits actor-attributed observations only when its FileKey/FileObject-to-path correlation succeeds. Directory notifications retain PID 0; if the directory event arrives first, both observations may be delivered. Never infer an actor from timing or assign the collector PID. File-open telemetry and a complete audit guarantee are not provided. Elevated WMI helper output/stop files are filtered by exact path by default; `nativerelay run --include-self-events` opts into those internal file events.

---

## macOS (Phase 5 — Planned)

| Capability | Event Types | Status | OS Mechanism (Candidate) | Required Privileges | Known Limitations | Verification Evidence |
|---|---|---|---|---|---|---|
| Process start | `process.started` | Planned | Endpoint Security (`ES_EVENT_TYPE_NOTIFY_EXEC`), `proc_notify` | Full Disk Access + `com.apple.security.endpoint-security` entitlement | Requires Apple-granted entitlement; not available in App Store; SIP may limit visibility | None — Phase 5 research not started |
| Process exit | `process.exited` | Planned | Endpoint Security (`ES_EVENT_TYPE_NOTIFY_EXIT`) | Same as start | Same as start | None |
| File open | `file.opened` | Planned | Endpoint Security (`ES_EVENT_TYPE_NOTIFY_OPEN`), FSEvents | Same as start | ES requires entitlement; FSEvents no process attribution; no real-time modify | None |
| File modify | `file.modified` | Planned | Endpoint Security, FSEvents | Same as start | No native real-time modify with process attribution | None |
| File create/delete/rename | `file.created`, `file.deleted`, `file.renamed` | Planned | Endpoint Security, FSEvents | Same as start | FSEvents provides rename/create/delete but no process attribution | None |
| Loss detection | - | Planned | Endpoint Security dropped events | Same as start | ES reports dropped event count | None |
| Path filtering | - | Planned | Userspace fnmatch | None | Same as Linux | None |

**Research needed:** Endpoint Security entitlement process, App Store distribution constraints, SIP/transparency impacts, process attribution reliability, event ordering, event loss behavior, packaging requirements.

---

## Summary Matrix

| Capability | Linux | Windows | macOS |
|---|---|---|---|
| `process.started` | Implemented & Verified | Implemented (Best Effort) | Planned |
| `process.exited` | Implemented & Verified | Implemented (Best Effort) | Planned |
| `file.opened` | Implemented; live attribution unverified | Unsupported | Planned |
| `file.modified` | Implemented; live attribution unverified | Implemented (Best Effort) | Planned |
| `file.created` | Implemented (Best Effort) | Implemented (Best Effort) | Planned |
| `file.deleted` | Implemented (Best Effort) | Implemented (Best Effort) | Planned |
| `file.renamed` | Implemented (Best Effort) | Implemented (Best Effort) | Planned |
| Loss detection | Implemented (Best Effort) | Implemented (Best Effort) | Planned |
| Path filtering | Implemented & Verified | Implemented | Planned |
| Opt-in argv | Implemented | Implemented (Best Effort) | Planned |
| Shutdown reliability | Implemented | Implemented | Planned |

---

## Hardware API support and verification

The hardware profile/resource snapshot API has its own platform support
matrix and evidence record. Do not infer hardware sensor support from the
event collector status above.

- [Hardware support matrix](hardware-support-matrix.md) records implementation,
  automated coverage, and platform-specific sensor limitations.
- [Hardware validation evidence](hardware-validation.md) records the
  Windows 10 physical-device checks and hosted CI coverage.

Windows 10 hardware snapshots have been exercised on a physical device.
CPU, memory, battery, disk and network measurements were observed working;
temperature was not available on that device. Windows Server CI and Linux
Ubuntu CI are automated regression coverage, not substitutes for physical
Windows 10/11 or Linux device validation.

## Governance

- **Update this matrix** whenever a capability changes status (implementation, test, verification, limitation discovered).
- **Keep consistent** with `ROADMAP.md`, `linux-support.md`, implementation code, and test results.
- **Do not mark** Windows/macOS capabilities as implemented based on roadmap alone — only when code exists, tests pass, and real-OS verification is documented.
- **Query collector `capabilities`** at runtime; do not infer support from `EventType` enum presence.