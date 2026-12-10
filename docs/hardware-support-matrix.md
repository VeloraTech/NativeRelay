# NativeRelay Hardware Support Matrix

Contract: `nativerelay.hardware-profile` v1.0.0

## Field support by platform

| Field | Windows | Linux | macOS | Notes |
|---|---|---|---|---|
| OS name/version/architecture | Available | Available | Available | |
| CPU vendor/brand/count | Available | Available | Available | Frequency may be unavailable |
| Memory total/available/usage | Available | Available | Available | |
| GPU vendor/model | Available | Available | Available | Adapter enumeration is best-effort |
| GPU VRAM/driver | Partial | Partial | Partial | Depends on platform/driver metadata |
| Power source and AC state | Available | Available | Available | |
| Battery present/charging/percent | Available | Available | Available | Desktop systems may report not applicable |
| Thermal zones in static profile | Partial | Best effort | Unsupported | Windows depends on firmware exposing ACPI thermal zones through `root\\WMI`; Linux depends on thermal sysfs sensors |
| Resource snapshot temperature | Partial | Best effort | Unsupported | Highest valid exposed thermal-zone reading; not guaranteed CPU/GPU die temperature |
| Storage device/type/size/model | Partial | Best effort | Best effort | Device naming/type details vary |
| Displays and resolution | Available | Best effort | Available | Linux display detail may depend on session/display server |

## Availability states

- `available` — field collected successfully
- `unavailable` — collection was attempted but no usable value was returned
- `unsupported` — platform or field is not supported by the adapter
- `permission_denied` — collection requires elevated privileges
- `not_applicable` — field does not apply
- `estimated` — value is an estimate, not a direct measurement
- `error` — collection encountered an error

## Temperature limitations

Windows' ACPI thermal-zone provider is firmware-dependent. Many laptops expose no usable zone through `MSAcpi_ThermalZoneTemperature`; some expose a motherboard or chassis zone rather than a CPU package sensor. NativeRelay queries the correct WMI namespace (`root\\WMI`) and reports only valid readings. It does not fabricate a CPU temperature when firmware does not provide one.

Linux reads thermal-zone values from `/sys/class/thermal`. The available zones and their labels depend on kernel drivers and hardware. A headless or unsupported device may expose none.

macOS temperature collection is not implemented in the current adapter.

## Privileges

Ordinary hardware fields do not require administrator privileges. Some device details may be hidden by platform policy or driver/provider availability; those fields remain unavailable rather than failing the entire profile.
