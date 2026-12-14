# Development and testing

NativeRelay uses Python 3.11+ and has no runtime dependencies. Run from the repository root:

```sh
python -m unittest discover -s tests -v
python -m nativerelay.cli capabilities --scope /tmp
python -m nativerelay.cli observe --scope /tmp --json
nativerelay run --format json --scope /tmp
```

On Windows 10/11, use a Windows directory for `--scope`, for example:

```powershell
python -m nativerelay.cli capabilities --scope "$env:TEMP"
nativerelay run --format json --scope "$env:TEMP"
```

Core tests are platform-independent. Process decoder tests use constructed connector messages and do not require kernel privileges. Live integration checks for CN_PROC and fanotify must be performed on Linux; process connector subscription generally requires root or `CAP_NET_ADMIN`, and fanotify mount notification requires root or `CAP_SYS_ADMIN`. Use a fresh temporary directory and helper process for integration tests. Do not rely on the developer's home directory or internet access.

The live Linux checks are opt-in so ordinary unit runs remain unprivileged and deterministic:

```sh
NATIVERELAY_LINUX_INTEGRATION=1 python3 -m unittest discover -s tests -p test_linux_integration.py -v
```

The tests launch a short-lived controlled child and create/write a file under a temporary directory. They verify fork/exit delivery, parent PID, file open/modify delivery, and PID attribution. A test skips when its kernel facility or required privilege is unavailable. A passing skip is not evidence of live telemetry support; record whether each test ran or skipped on the target kernel.

Set `NATIVERELAY_LINUX_INTEGRATION_REQUIRED=1` in privileged CI to fail instead of skip when either kernel mechanism is unavailable. The Linux workflow runs this strict mode as root so missing CN_PROC or fanotify coverage makes the job fail visibly.

The controlled CN_PROC and fanotify integration tests passed in the privileged GitHub Actions Linux workflow targeting Ubuntu 22.04 and 24.04. On the current WSL2 Linux 6.6.87 kernel, fanotify passed as root and correctly failed without privilege. CN_PROC subscription timed out for both the normal distro user and root because the distro uses a non-initial PID namespace; the hosted Linux CI run provides the live CN_PROC validation.

Windows unit and live integration checks are in `tests/test_windows.py`. The live test uses WMI process start/stop notifications when available, otherwise the explicitly degraded Toolhelp snapshot fallback, and a temporary directory to verify recursive create/modify/delete/rename events. It requires a working process source and filesystem notifications. Run it on Windows 10/11 with:

```powershell
python -m unittest discover -s tests -p test_windows.py -v
```

The live integration test passed on Windows 10 and hosted Windows Server 2022/2025 runners. The local Windows 10 run used Toolhelp polling because WMI tracing was unavailable. No Windows 11 client was available, and WMI-backed process delivery has not yet been verified on a host that permits the subscription. Windows Server CI is useful regression coverage, but is not a substitute for Windows 11 client validation. File notifications do not include process identity, and Windows file-open events are unsupported.

The interactive network-identity consent path has also been exercised successfully by the maintainer on a physical Windows 10 machine using a local Windows account. `scripts/network_identity_smoke.py` completed successfully after the secure Windows credential prompt accepted the account credentials. This is a separate validation from the Windows process/file collector integration test above. It does not validate Windows Hello/PIN, smart cards, Windows 11 client behavior, or other account-policy configurations. To reproduce the interactive check, run `python scripts/network_identity_smoke.py` from the repository root in the signed-in desktop session; approve the NativeRelay prompt when it appears. Do not include passwords or credential buffers in logs or bug reports.

The legacy `observe --json` command emits one compact JSON event per line. The installed `nativerelay run --format json` command is intended for machine consumers: event lines use the canonical event schema, and `nativerelay.status` / `nativerelay.loss` control records make startup, health changes, known loss, and shutdown explicit. All human diagnostics go to stderr. Ctrl-C and SIGTERM stop the collector and drain already-buffered events before the final status record. Exit codes are 0 for clean shutdown, 2 for argument errors, 3 when collection cannot start or has no available source, and 4 for runtime failure. Stream overflow rejects new events; neither stream drops nor native-source loss can be recovered.


## Hardware and resource information

The package-root API and CLI are available without installing third-party
runtime dependencies:

```powershell
python -c "from nativerelay import get_hardware_profile; print(get_hardware_profile().to_json())"
python -m nativerelay.cli hardware
python -m nativerelay.cli hardware --json
python -m nativerelay.cli hardware --watch --json
```

The first resource snapshot establishes CPU and Linux disk-counter
baselines, so CPU utilization and Linux disk throughput may be `null`.
Windows formatted disk counters provide interval rates directly when
available. The native PDH thermal-zone query is independent of WMI; ACPI
WMI is only a fallback. Redirect JSON output to a file when needed:

```powershell
python -m nativerelay.cli hardware --json > hardware-profile.json
python -m nativerelay.cli hardware --watch --json > resource-snapshots.jsonl
```

The hardware profile is a snapshot. The watch command emits one resource
snapshot per line (JSONL when `--json` is supplied). GPU device identity and
driver information are distinct from a graphics API renderer; renderer selection
belongs to the graphics application/runtime and is not inferred from the GPU
model. Some metrics remain unavailable where Windows/Linux do not expose a
consistent unprivileged source.

The hardware profile is a snapshot. The watch command emits one resource
snapshot per line (JSONL when `--json` is supplied). GPU device identity and
driver information are distinct from a graphics API renderer; renderer selection
belongs to the graphics application/runtime and is not inferred from the GPU
model. Some metrics remain unavailable where Windows/Linux do not expose a
consistent unprivileged source.

### Native-first collection policy

Use OS-provided interfaces before optional packages or command-line tools.
The Windows adapter uses the processor registry, processor-topology API,
display enumeration API, memory/power APIs, IP Helper, and PDH for core
CPU/GPU/display/resource fields. WMI is optional enrichment or fallback for
physical storage inventory, CPU/GPU metadata, physical-disk throughput, and
ACPI thermal zones. Do not assume every WMI class or provider is present on
every Windows installation.

Windows temperature collection first reads the native PDH
`Thermal Zone Information(*)\Temperature` performance counter. It falls
back to `MSAcpi_ThermalZoneTemperature` in `root\WMI` only when PDH has no
usable zones. Both sources depend on firmware/driver exposure; neither
guarantees CPU-package or GPU-die temperature. A system with no exposed
thermal zones correctly returns `null`. NativeRelay does not install a
sensor driver, read undocumented vendor registers, or infer temperature
from CPU load.

Windows 10 hardware validation was performed on a physical developer
machine: CPU utilization, memory usage, battery state, disk throughput and
network throughput were observed in consecutive resource snapshots.
Temperature remained unavailable on that device. See
[hardware validation evidence](hardware-validation.md) for the exact scope
and limits of that verification.

The Linux adapter uses `/proc` and `/sys` for core resource and hardware
discovery. GPU identity and connected display discovery start with PCI/DRM
sysfs. A system `pci.ids` database, `lspci`, or `xrandr` may improve names
or provide fallback details, but basic collection must not require them.
No third-party Python runtime dependency is introduced by these adapters.

When adding a metric, record the exact OS interface, required permissions,
scope, counter units, baseline behavior, and unavailable conditions. Prefer
returning `null`/unavailable over guessing. Keep optional enrichment isolated
so its absence cannot prevent native collection.


### Disk throughput semantics and validation

The resource snapshot fields `disk_read_bytes_per_sec` and
`disk_write_bytes_per_sec` are aggregate host disk rates in bytes per
second. On Linux they are calculated from `/proc/diskstats` cumulative
sector counters (512 bytes per sector) using a monotonic elapsed-time
interval. The first sample is a baseline and therefore reports `null`.
Partitions are identified through `/sys/class/block`; if that metadata is
unavailable, Linux disk rates remain `null` rather than risk double-counting.
Common virtual/stacked devices are also excluded to reduce counting the same
I/O through both a logical layer and its backing device.
On Windows the adapter first opens the native PDH counters for
`FileSystem Disk Activity(_Total)` through `ctypes`. The query is persistent
across resource snapshots: the first collection establishes the rate
baseline and later collections return PDH-formatted bytes-per-second values.
No PowerShell process or WMI provider is required for this primary path. If
the counters are unavailable or invalid, the adapter falls back to the
optional `Win32_PerfFormattedData_PerfDisk_PhysicalDisk` WMI provider and
sums physical-device instances, excluding the aggregate `_Total` row. The
PDH source measures host-wide filesystem activity, not strictly physical
device I/O; the WMI fallback measures physical-device throughput.

The values are system-wide, not attributed to a process, drive letter,
mount point, or individual file. A value of `0` means a valid source
reported no throughput during the interval; `null` means no valid
measurement was available (including the first Linux sample, provider
failure, or an invalid/reset counter interval). The fields remain present
in JSON so existing consumers retain the same schema.

### Network throughput

`network_recv_bytes_per_sec` and `network_sent_bytes_per_sec` are calculated
from native cumulative interface byte counters. Linux uses `/proc/net/dev`;
Windows uses IP Helper `GetIfTable2` through `ctypes`. These paths do not
require WMI, PowerShell, or third-party Python packages. The first sample is
a baseline and returns `null`; subsequent samples calculate bytes per second
using monotonic elapsed time. Loopback is excluded; Windows additionally
excludes down and tunnel interfaces. Virtual/bridged interfaces can expose
overlapping counters, so aggregate values may count traffic at multiple
layers. These are interface totals, not per-process traffic.

Run parser and sampler unit tests with:

```powershell
python -m unittest discover -s tests -p test_metrics.py -v
```

On Windows 10/11, run `python -m nativerelay.cli hardware --watch --json`
for several snapshots. The first snapshot may report `null` for network
rates because it establishes the baseline. Generate ordinary network
activity between later snapshots and check that the rates change; an idle
interface may correctly report zero. On Linux, the same command uses
`/proc/net/dev`; loopback traffic is intentionally excluded.

Run the deterministic cross-platform sampler and parser tests with:

```powershell
python -m unittest discover -s tests -p test_metrics.py -v
```

On Windows, inspect at least two consecutive watch snapshots. Generate
controlled disk activity between samples to check that rates rise above
zero; idle samples may correctly report zero. WMI provider availability
varies by Windows installation and performance-counter configuration.
