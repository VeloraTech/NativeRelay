# NativeRelay Hardware API

Contract ID: `nativerelay.hardware-profile`
Version: `1.0.0`
Provider: `NativeRelay`
Status: implemented in the repository; hardware API changes are not yet included in a newer PyPI release.

## Purpose

NativeRelay exposes a platform-neutral API for collecting static hardware facts and on-demand resource snapshots. It is a general-purpose local system telemetry interface; it is not owned by, named for, or coupled to any consuming application.

Collection is local-only. NativeRelay does not transmit hardware information externally.

## Public API

All public hardware operations are available from `nativerelay.hardware`. The three operation functions are also re-exported from `nativerelay` for convenience; typed hardware models and provider details remain under `nativerelay.hardware`.

```python
from nativerelay.hardware import (
    get_hardware_profile,
    get_resource_snapshot,
    get_provider_info,
)

provider = get_provider_info()
profile = get_hardware_profile()
# get_resource_snapshot() waits for first valid interval-based readings by default.
snapshot = get_resource_snapshot()

# Opt out when the caller wants an immediate, explicitly partial snapshot.
partial = get_resource_snapshot(wait_until_ready=False)
```

### `get_provider_info() -> ProviderInfo`

Returns provider and contract identification:

- `name`: `"NativeRelay"`
- `contract_id`: `"nativerelay.hardware-profile"`
- `contract_version`: `"1.0.0"`
- `supported_platforms`: Windows, Linux, macOS
- `operations`: the three public API operations above
- `local_only`: `true`
- `requires_admin`: `false`

### `get_hardware_profile(platform=None) -> HardwareProfile`

Collects a static hardware profile on demand. It includes OS, CPU, memory, GPU adapters, power/battery, thermal zones, storage devices and displays.

### `get_resource_snapshot(platform=None) -> ResourceSnapshot`

Collects dynamic metrics on demand: CPU and memory use, disk and network throughput, battery state, and temperature when a supported thermal sensor is exposed.

The resource snapshot is separate from the static profile. It is not a background polling service.

By default, `get_resource_snapshot()` waits for metrics that need a counter baseline
(CPU utilization, disk throughput and network throughput) to produce their first
valid interval reading. The default timeout is 3 seconds; if a metric remains in
the initializing state, the call raises `TimeoutError` rather than returning an
unmarked null. Pass `wait_until_ready=False` to return immediately.

Every snapshot includes `metric_availability`, keyed by metric field name, and
a boolean `ready`. A null metric is therefore distinguishable as
`initializing`, `unavailable`, `unsupported`, `permission_denied`, or
`not_applicable`. A metric with a value is marked `available` (or
`estimated` / `stale` when applicable). The snapshot's top-level
`availability` describes overall collection, while `ready` specifically
means no metric is still waiting for its first valid sample.

The default wait is synchronous and performs additional native samples; it
does not start a background service or retain a history of readings. Static
hardware profile collection does not use interval counters and remains an
on-demand operation.

## Temperature semantics

- `temperature_celsius` in a resource snapshot is the highest valid reading among the thermal zones exposed by the platform adapter. It is not guaranteed to be CPU package temperature.
- Linux reads available zones from `/sys/class/thermal`.
- Windows first queries the native PDH `Thermal Zone Information(*)\Temperature` performance counter, then optionally falls back to the ACPI thermal-zone provider in WMI namespace `root\WMI`. Firmware may expose no usable zones, and Windows has no universal built-in API for reading every CPU/GPU die sensor. A missing reading remains `null`.
- macOS temperature collection is currently unsupported by this adapter.
- NativeRelay does not infer temperatures from fan speed, load, or other unrelated metrics.

## Schema versioning

Every `ResourceSnapshot` includes `schema_version`. It versions the JSON structure of the resource snapshot, independently of the package release and the hardware-profile contract version.

- The current resource snapshot schema is version `1`.
- Additive optional fields that preserve existing field meaning, units and types may be added without changing schema version 1.
- Removing or renaming fields, changing a field's type or unit, or changing its meaning incompatibly requires a schema-version increment.
- Consumers should branch on `schema_version` when they need to support multiple incompatible snapshot shapes.
- The public hardware-profile contract version (`1.0.0`) versions the broader profile contract; it is not a substitute for the resource snapshot schema version.

## Data semantics

- Units: bytes, bytes/second, MHz, Celsius, watts, mWh, mV and seconds where applicable.
- Percentages are 0–100.
- Timestamps are ISO-8601 with timezone offset.
- `null` means unavailable; empty arrays mean no devices/zones were reported. Unknown values are never represented as zero.
- Availability states: `available`, `initializing`, `unavailable`, `unsupported`, `permission_denied`, `not_applicable`, `estimated`, `stale`, `error`.

## Privacy and behavior

- Local-only collection; no external transmission.
- No serial numbers, MAC addresses, usernames or product keys in the hardware profile.
- No administrator privileges are required for ordinary fields.
- No host power, thermal or performance settings are changed.
- Existing NativeRelay process/file event contracts are independent of this API.

## Platform adapters

| Platform | Adapter | Primary sources |
|---|---|---|
| Windows | `nativerelay.hardware.platform.windows` | Win32 APIs, registry, IP Helper, PDH thermal/disk counters, optional ACPI WMI fallback/enrichment |
| Linux | `nativerelay.hardware.platform.linux` | `/proc`, `/sys`, optional system utilities for enrichment |
| macOS | `nativerelay.hardware.platform.darwin` | sysctl and system_profiler; thermal readings unsupported |

See [the hardware support matrix](hardware-support-matrix.md) for field-level limitations and [hardware validation evidence](hardware-validation.md) for what has actually been tested.

## Schema and tests

- JSON Schema: `schemas/hardware-profile.schema.json`
- Deterministic examples: `tests/fixtures/`
- Contract tests: `python -m unittest tests.test_hardware_contract`
- Full suite: `python -m unittest discover -s tests`

Python 3.11+ is required. The core runtime has no third-party Python dependencies.
