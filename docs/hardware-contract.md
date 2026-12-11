# NativeRelay Hardware API

Contract ID: `nativerelay.hardware-profile`
Version: `1.0.0`
Provider: `NativeRelay`
Status: implemented in the repository; hardware API changes are not yet included in a newer PyPI release.

## Purpose

NativeRelay exposes a platform-neutral API for collecting static hardware facts and on-demand resource snapshots. It is a general-purpose local system telemetry interface; it is not owned by, named for, or coupled to any consuming application.

Collection is local-only. NativeRelay does not transmit hardware information externally.

## Public API

All public hardware operations are available from `nativerelay.hardware`:

```python
from nativerelay.hardware import (
    get_hardware_profile,
    get_resource_snapshot,
    get_provider_info,
)

provider = get_provider_info()
profile = get_hardware_profile()
snapshot = get_resource_snapshot()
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

## Temperature semantics

- `temperature_celsius` in a resource snapshot is the highest valid reading among the thermal zones exposed by the platform adapter. It is not guaranteed to be CPU package temperature.
- Linux reads available zones from `/sys/class/thermal`.
- Windows first queries the native PDH `Thermal Zone Information(*)\\Temperature` performance counter, then optionally falls back to the ACPI thermal-zone provider in WMI namespace `root\\WMI`. Firmware may expose no usable zones, and Windows has no universal built-in API for reading every CPU/GPU die sensor. A missing reading remains `null`.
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
- Availability states: `available`, `unavailable`, `unsupported`, `permission_denied`, `not_applicable`, `estimated`, `error`.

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
