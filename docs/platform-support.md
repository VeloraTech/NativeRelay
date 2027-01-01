# Platform support

NativeRelay provides Linux, Windows and initial macOS event collection. The platforms do not expose identical events, so check capabilities on the machine where the application will run.

## Process and file events

| Platform | Process activity | File activity | Notes |
|---|---|---|---|
| Linux | Start and exit | Open, modify, create, delete and rename where the active fanotify mode supports them | Kernel settings, namespaces and permissions affect coverage. Live filesystem event validation is still incomplete on some test environments. |
| Windows | Start and exit | Create, modify, delete and rename | File-open events are not supported. Directory notifications may have no process ID. ETW can provide separate actor-attributed observations when its path correlation succeeds. |
| macOS | Not available | Create, modify, delete and rename observations via FSEvents | Recursive path notifications; actor PID and file-open events are unavailable. FSEvents can coalesce changes and reports loss flags. |

Linux process lifecycle events have passed the Ubuntu 22.04 and 24.04 CI integration checks. Linux live filesystem delivery and attribution still need broader confirmation on native Linux systems. WSL and hosted runners do not always expose the required facilities.

Windows collector tests have passed on a physical Windows 10 Home build 19045 machine: 39/39 tests passed, including live Kernel-File ETW actor-PID attribution when run from Administrator PowerShell. Windows Server 2022/2025 CI also passes. A Windows 11 client has not yet been independently tested.

The macOS FSEvents collector is implemented but has not yet been verified on a physical Mac. Process lifecycle monitoring is explicitly unsupported: Apple's Endpoint Security client entitlement must be approved for the distributed app, and the user must approve Full Disk Access. FSEvents does not provide actor PID attribution. See [macOS collection](macos-collection.md).

## Hardware information

The separate hardware API has adapters for Windows, Linux and macOS. The macOS adapter reads CPU utilization using Mach processor counters, obtains memory page size from `vm_stat`, reads battery state with `pmset`, gathers physical disk byte counters from I/O Registry statistics, and gathers network byte counters from BSD `netstat` interface statistics. Storage identification uses `diskutil`; GPU and active-display identification use structured `system_profiler` output. Disk and network rates require an initial baseline sample. GPU utilization and temperature are not exposed: no stable general-purpose unprivileged public sensor interface is available across the supported Mac hardware, and NativeRelay does not use private APIs or guess readings. Automated tests cover parsing and metric behavior, but macOS hardware collection has not been physically verified.

- Windows 10 hardware readings have been checked on a physical device.
- Linux hardware code has automated test coverage; a separate physical Linux device check is still needed.
- Windows 11 and macOS hardware collection still need device-level checks.

Hardware profile coverage is different from process/file event collector support. See the [hardware API](hardware-contract.md).

## What to check

Run this on the target machine:

\`\`\`sh
nativerelay capabilities --scope PATH
\`\`\`

The report describes what the current collector can provide. Permissions, OS versions, kernel settings and session setup can change the result.

NativeRelay reports observations, not a guarantee that every system event will be captured. A successful CI run does not mean every event has been verified on every device.


## macOS hardware telemetry notes

- System thermal pressure is available through the public Foundation `NSProcessInfo.thermalState` API and does not require administrator privileges. It reports `nominal`, `fair`, `serious`, or `critical`; it is not a temperature in degrees.
- Exact CPU/GPU temperatures and system-wide GPU utilization remain unsupported. NativeRelay does not rely on undocumented IOKit performance properties or privileged `powermetrics` collection.
- GPU vendor/model and explicitly reported VRAM are identification/profile fields, not live utilization metrics.
