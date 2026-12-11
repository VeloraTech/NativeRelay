# Hardware Validation Evidence

This document records what has actually been exercised. It intentionally separates physical-device checks from automated tests and hosted CI.

## Physical device: Windows 10

**Status: maintainer-reported hardware validation, 2026-12-11**

The NativeRelay hardware CLI was run on a physical Windows 10 laptop using consecutive resource snapshots.

| Field / capability | Observed result | Evidence status |
|---|---|---|
| CPU utilization | Numeric values returned and changed between snapshots | Confirmed by maintainer |
| Memory usage | Bytes and percentage returned | Confirmed by maintainer |
| Battery charge and charging state | Values returned | Confirmed by maintainer |
| Disk read/write throughput | Numeric rates returned; zero was observed when no activity was reported | Confirmed by maintainer |
| Network receive/send throughput | Native IP Helper path returned rates after the initial sampling baseline | Confirmed by maintainer |
| Temperature | Numeric thermal-zone reading returned by the native PDH collector after PR #18 | Confirmed by maintainer on Windows 10; value was not recorded in this evidence entry |

The Windows 10 result validates the hardware/resource collection workflow and the listed measurements on that machine, including a thermal-zone reading through native PDH. It does **not** prove that every Windows 10 laptop exposes the same hardware fields, that all GPU/storage/display metadata is correct, or that temperature sensors are universally accessible.

The native PDH thermal-zone source was subsequently validated on the maintainer's physical Windows 10 device: Windows exposed the thermal counter and NativeRelay returned a temperature reading. The Windows Server CI jobs still skipped the live PDH thermal read because those runners exposed no readable thermal-zone counters. This demonstrates why physical-device validation is recorded separately from hosted CI.

## Automated CI coverage

The hardware API changes in the merged implementation were exercised by the repository's GitHub Actions matrix:

| Runner | Reported result | What this establishes |
|---|---|---|
| Ubuntu 22.04 | Hardware and platform test suite passed | Linux code paths and deterministic tests run on this hosted image |
| Ubuntu 24.04 | Hardware and platform test suite passed | Linux code paths and deterministic tests run on this hosted image |
| Windows Server 2022 | Hardware and platform test suite passed; PDH thermal-zone read test skipped because the runner exposed no readable thermal-zone counters | Windows API declarations and available code paths are regression-tested on this server image; no live thermal reading was verified |
| Windows Server 2025 | Hardware and platform test suite passed; PDH thermal-zone read test skipped because the runner exposed no readable thermal-zone counters | Windows API declarations and available code paths are regression-tested on this server image; no live thermal reading was verified |

A skipped test is not a successful sensor-read validation. In particular, hosted Windows Server runners do not necessarily expose physical thermal sensors or the same PDH counters as laptops.

## Not yet physically verified

- Windows 11 client hardware.
- A separate physical Linux machine for the hardware profile/resource snapshot API.
- macOS hardware collection.
- Native PDH thermal-zone temperature on additional Windows 10/11 devices, to establish cross-device coverage.
- CPU-package and GPU-die temperature on any platform as a guaranteed, cross-device metric.

## Reproducing the Windows check

Run from the repository root on Windows 10/11:

```powershell
python -m unittest discover -s tests -p test_windows.py -v
python -m nativerelay.cli hardware --json
python -m nativerelay.cli hardware --watch --json
```

Keep several consecutive JSONL snapshots. The first CPU/network/disk sample may be a baseline or unavailable depending on the source. Confirm that later values are numeric and plausible. Generate ordinary disk/network activity between samples; idle intervals can legitimately report zero.

For temperature, check both the profile's thermal zones and `temperature_celsius` in resource snapshots. If both remain unavailable, inspect the Windows performance-counter set:

```powershell
Get-Counter '\Thermal Zone Information(*)\Temperature'
```

If Windows reports no instances or cannot read the counter, the device may not expose ACPI thermal zones to Windows. The optional ACPI WMI fallback may also return no data. This does not mean the physical CPU/GPU has no sensors; it means NativeRelay has no supported reading from the OS interfaces currently available on that device.

## Evidence policy

- Never label a platform "tested" merely because it appears in a CI matrix.
- Record the exact OS family/version and whether the test ran on hosted CI, a VM, or physical hardware.
- Record host-dependent skips explicitly.
- Keep "implemented", "automated-tested", "CI-tested", and "physical-device-tested" as distinct claims.
- When a maintainer confirms a new physical device, update this document and the support matrix with the fields actually observed.
