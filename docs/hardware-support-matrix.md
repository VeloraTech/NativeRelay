# NativeRelay Hardware Support Matrix

Hardware contract: `nativerelay.hardware-profile` v1.0.0  
Resource snapshot schema: `schema_version: 1`

This matrix separates implementation from verification. A passing unit test or hosted CI run proves the tested code path on that runner; it does not prove that every laptop exposes the same sensors or firmware interfaces.

## Platform verification summary

| Platform | Hardware API implementation | Automated verification | Physical-device verification |
|---|---|---|---|
| Windows 10 | Implemented; standard-library Python and native Windows APIs are primary | Hardware tests in Windows CI; optional sensor tests skip when the runner exposes no sensor | **Maintainer-tested on Windows 10** using the hardware CLI and consecutive resource snapshots. CPU, memory, battery, disk throughput, network throughput and thermal-zone temperature were observed working. |
| Windows 11 | Same Windows adapter | Windows Server CI is not Windows 11 client validation | Not yet independently verified on a Windows 11 client |
| Linux | Implemented using `/proc`, `/sys`, and native interfaces | Linux CI on Ubuntu 22.04 and 24.04; deterministic hardware and sampler tests | No separate physical Linux device validation recorded |
| macOS | Adapter exists; some fields are unavailable or best-effort | No current macOS hardware CI evidence recorded | Not yet physically verified |

## Field support and evidence

| Hardware / metric | Windows | Linux | macOS | Verification notes |
|---|---|---|---|---|
| OS identity and architecture | Implemented | Implemented | Implemented | Automated adapter coverage; physical coverage follows platform summary |
| CPU identity and topology | Native registry + processor topology API | `/proc` and `/sys` | `sysctl` | Windows 10 profile exercised; Windows native API tests run in CI |
| CPU utilization | Native `GetSystemTimes` sampler | `/proc/stat` sampler | Best effort / unavailable where not exposed | Windows 10 resource snapshots confirmed; Linux sampler tests |
| Memory total / available / usage | `GlobalMemoryStatusEx` | `/proc/meminfo` | Native system information | Windows 10 snapshots confirmed |
| GPU adapter identity | `EnumDisplayDevicesW`; WMI enrichment only if needed | PCI sysfs; optional `pci.ids` / `lspci` enrichment | System profiler | Windows CI adapter test; not a GPU utilization or rendering benchmark |
| GPU VRAM / driver | Partial; provider/driver-dependent | Partial; driver-dependent | Partial | Missing metadata remains unavailable |
| Power and battery | `GetSystemPowerStatus` | Native power-supply sysfs | Native power APIs | Windows 10 battery/charging snapshots confirmed |
| Disk throughput | Native PDH filesystem counters; optional WMI physical-disk fallback | `/proc/diskstats` | Not yet verified | Windows 10 read/write rates confirmed over consecutive snapshots |
| Network throughput | Native IP Helper `GetIfTable2` | `/proc/net/dev` | Not yet verified | Windows 10 receive/send rates confirmed after the IP Helper layout fix |
| Thermal-zone temperature | Native PDH `Thermal Zone Information(*)\Temperature`; ACPI WMI fallback | `/sys/class/thermal` | Unsupported in current adapter | Conditional on firmware/driver exposing a thermal zone; native PDH thermal-zone reading confirmed on the maintainer's Windows 10 device after PR #18 |
| Storage inventory | WMI provider | `/sys` and device metadata | Best effort | Provider and device naming vary |
| Display identity / resolution | `EnumDisplayDevicesW` and display APIs | DRM sysfs; optional `xrandr` enrichment | Native display information | Windows adapter test; Linux depends on driver/session |

## Windows temperature collection

Windows temperature collection now uses a native-first sequence:

1. **PDH performance counters:** query the Windows `Thermal Zone Information(*)\Temperature` counter through the Performance Data Helper API. This does not require a WMI query.
2. **ACPI WMI fallback:** query `MSAcpi_ThermalZoneTemperature` in `root\WMI` only when the PDH source yields no usable zones.
3. **Unavailable:** if neither source provides a valid reading, report no temperature. Never substitute zero, estimate from CPU load, or label a chassis/board zone as CPU-package temperature.

This is not a universal CPU/GPU die-temperature API. The counter represents thermal zones Windows knows about. Firmware and drivers determine whether those zones exist and what they represent. Some systems expose no zones; others expose motherboard or chassis temperatures rather than CPU package temperature. Vendor-specific CPU/GPU sensors may require vendor APIs or kernel drivers and are not silently installed or loaded by NativeRelay.

A missing temperature on a Windows host is therefore a real capability limitation, not proof that the computer has no physical temperature sensors.

## Availability states

- `available` — field collected successfully
- `unavailable` — collection was attempted but no usable value was returned
- `unsupported` — platform or field is not supported by the adapter
- `permission_denied` — collection requires elevated privileges
- `not_applicable` — field does not apply
- `estimated` — value is an estimate, not a direct measurement
- `error` — collection encountered an error

## Verification rules

- **Implemented** means the code path exists.
- **Automated-tested** means a named unit, integration, or CI test exercised the code path.
- **CI-tested** must identify the runner OS/version; Windows Server is not evidence of Windows 10/11 client behavior.
- **Physical-device-tested** means the collector was run on a real device and its observed output was checked.
- A test that skips because a sensor/provider is absent is not a successful sensor-reading test. Record the skip and the missing capability.
- Update this matrix whenever implementation, test coverage, or physical validation changes.
