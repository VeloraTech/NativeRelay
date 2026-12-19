# Architecture

NativeRelay separates the event contract from OS-specific collection.

```text
Operating system
        ↓
Platform collector (Linux; Windows 10/11; macOS future)
        ↓
NativeRelay normalized Event / bounded EventStream
        ↓
Consumer
```

Linux uses CN_PROC and fanotify. Windows uses WMI process trace notifications with a Toolhelp snapshot fallback when WMI is unavailable. Scoped Windows file-change detection uses `ReadDirectoryChangesW`, while Kernel-File ETW independently emits actor-attributed observations when file identity correlation succeeds. The core event, capability, and stream contract has no platform API imports. macOS collection remains future work.

The `nativerelay` package owns event types, validation/serialization, capability states, a collector contract, and a bounded in-process stream. `collectors/linux` owns the Linux kernel mechanisms, `/proc` metadata lookup, path scoping, and health reporting. `collectors/windows` owns WMI process subscription, `ReadDirectoryChangesW` file detection, optional Kernel-File ETW observations, path scoping, and Windows health reporting.

This architecture normalizes the interface, not the underlying guarantees. A consumer inspects capabilities and collector status; unsupported telemetry is never represented as an empty stream. Windows `ReadDirectoryChangesW` notifications provide scoped file-change coverage. Kernel-File ETW independently emits actor-attributed observations when its file identity-to-path correlation succeeds. Directory notifications retain PID `0`; a PID is never copied from a separate event. Windows does not emit `file.opened`. Elevated WMI helper output files are excluded from the scoped filesystem stream by default, with an explicit CLI opt-in to include them. See the [platform support matrix](platform-support.md) and [Linux support](linux-support.md) for source-specific behavior.

The current scope is a directory selected by the caller. Process lifecycle events are host-visible kernel notifications, subject to kernel policy and event loss. File events use a mount mark filtered to that directory. The local event stream is bounded and does not persist events. JSON is a serialization/debug format, not a trusted or tamper-proof ledger.

NativeRelay reports observations only. Process IDs are not application identities; file opens are not proof that file data was read. Higher-level identity or interpretation remains the responsibility of a consumer. NativeRelay has no AgentTrace dependency or integration logic.


## Information providers

NativeRelay also exposes local information providers through the hardware contract.
Hardware profiles are point-in-time snapshots; resource snapshots contain dynamic
measurements and may be polled by the caller. These are intentionally separate
from the v1 process/filesystem Event schema. The additive
`nativerelay.capabilities` report normalizes availability for event collectors
and information providers without changing the existing collector Capability
or Event contracts.

The hardware API is available from both `nativerelay.hardware` and the package
root. It does not transmit collected information. A metric that the native
adapter cannot obtain is represented as unavailable rather than fabricated.

### Native-first hardware sources

Platform adapters prefer interfaces supplied by the operating system itself.
On Windows, CPU identity comes from the system processor registry and physical
core topology from `GetLogicalProcessorInformationEx`; GPU/display adapter
identity comes from `EnumDisplayDevicesW`; memory and battery data come from
`GlobalMemoryStatusEx` and `GetSystemPowerStatus`; display modes come from
the Win32 display APIs; network counters come from IP Helper; and disk rates
come from PDH. These paths use Windows APIs through Python's standard-library
`ctypes`, not third-party Python packages.

WMI is an optional fallback/enrichment source where Windows does not expose a
simple, consistently available user-mode API for the requested inventory.
The current adapter still uses it for physical storage inventory and thermal
zones, and as a fallback for disk counters and incomplete CPU/GPU identity.
A WMI class/provider may be absent or disabled on a particular installation;
failure must leave the corresponding field unavailable, not fail the entire
hardware profile. The collector must not assume that a specific WMI provider
exists merely because the OS is Windows.

On Linux, CPU, memory, power, thermal, storage, disk and network counters are
read from `/proc` and `/sys`. GPU PCI identity and display connector/mode
discovery use kernel sysfs first. The optional `pci.ids` database can provide
friendly GPU model names; `lspci` and `xrandr` are fallback/enrichment
utilities, not requirements for basic collection. Missing enrichment must
not prevent collection of native identifiers.

Native-first does not mean inventing unsupported values or bypassing OS
permissions. If the OS does not expose a value through a supported interface,
NativeRelay reports it as unavailable. It also does not imply a kernel driver
or administrator privileges unless a specific facility requires them.



### Public API boundaries

The package keeps distinct responsibilities at explicit import boundaries:

- `nativerelay` exposes the normalized event model, bounded event stream, capability reporting, and convenience exports for the three hardware operations.
- `nativerelay.hardware` is the complete hardware API, including its typed profile/resource models and provider contract.
- `nativerelay.privacy` is a separate, explicitly opt-in API for consent-mediated network identity access and pseudonym primitives. It is not part of ordinary hardware profiles or event collection.
- Platform collectors and privacy broker servers, grant managers, consent presenters, and OS adapters are implementation details imported from their specific internal modules, not re-exported as package-level consumer APIs.

This separation keeps sensitive identity access out of ordinary telemetry while allowing consumers to opt into the dedicated privacy workflow.

## Disk throughput collection

Resource snapshots expose aggregate `disk_read_bytes_per_sec` and
`disk_write_bytes_per_sec` values in **bytes per second**. These are rates
over the latest sampling interval, not lifetime totals or disk capacity.

On Linux, NativeRelay reads cumulative sector counters from `/proc/diskstats`
and converts the kernel's 512-byte sectors into bytes. It uses
`/sys/class/block` to exclude partitions and common virtual or stacked
block-device names to reduce double-counting. If sysfs partition metadata is
unavailable, it reports `null` rather than risk double-counting. The first sample establishes a
baseline and returns `null`; later samples calculate counter deltas divided
by elapsed monotonic time. Counter resets or invalid intervals return
`null` and establish a new baseline.

On Windows, NativeRelay uses the built-in Performance Data Helper (PDH)
API through `ctypes` to maintain a persistent query for the
`FileSystem Disk Activity(_Total)` read/write byte-rate counters. PDH is a
Windows system API; no PowerShell process, WMI provider, Python package, or
administrator shell is required for this path. The first collection primes
the rate counters; later collections return PDH-formatted bytes per second.
If these counters cannot be opened or return invalid data, NativeRelay falls
back to the optional `Win32_PerfFormattedData_PerfDisk_PhysicalDisk` WMI
provider and sums per-device rates, excluding its aggregate `_Total` row.
The PDH counters represent host-wide filesystem activity, not strictly
physical-device traffic. The WMI fallback represents physical-device
throughput. Their scope difference is intentional and must not be hidden.
If neither source returns valid samples, both disk rates are `null`.

These are host-level disk counters, not per-process or per-volume attribution.
They may include operating-system, background, paging, and other process I/O.
Rates can be zero during an idle interval. A `null` value means the source
did not provide a valid measurement; it does not mean zero activity. Disk
rates are independent of the static storage inventory in the hardware profile.

## Network throughput collection

Resource snapshots expose aggregate `network_recv_bytes_per_sec` and
`network_sent_bytes_per_sec` in bytes per second. Linux reads cumulative
interface byte counters from `/proc/net/dev`; Windows reads cumulative
interface octet counters through the built-in IP Helper `GetIfTable2` API.
Neither path requires a Python package, WMI, PowerShell, or an administrator
shell. The first valid sample establishes a baseline. Later samples calculate
counter deltas over monotonic elapsed time. Counter resets, unavailable
interfaces, and invalid intervals produce `null` and reset the baseline.

Loopback is excluded. Windows also excludes down interfaces and tunnel
interfaces. Other virtual or bridged interfaces may expose the same traffic
at more than one network layer; the aggregate is therefore a host interface
counter total, not a guaranteed wire-level unique-byte count. The counters
include all protocols and processes and do not provide per-process attribution.
A valid idle interval may report zero; `null` means no valid measurement.
