# Platform support

NativeRelay provides Linux and Windows event collectors. The two platforms do not expose identical events, so check capabilities on the machine where the application will run.

## Process and file events

| Platform | Process activity | File activity | Notes |
|---|---|---|---|
| Linux | Start and exit | Open, modify, create, delete and rename where the active fanotify mode supports them | Kernel settings, namespaces and permissions affect coverage. Live filesystem event validation is still incomplete on some test environments. |
| Windows | Start and exit | Create, modify, delete and rename | File-open events are not supported. Directory notifications may have no process ID. ETW can provide separate actor-attributed observations when its path correlation succeeds. |
| macOS | Not available | Not available | A NativeRelay event collector is future work. |

Linux process lifecycle events have passed the Ubuntu 22.04 and 24.04 CI integration checks. Linux live filesystem delivery and attribution still need broader confirmation on native Linux systems. WSL and hosted runners do not always expose the required facilities.

Windows collector tests have passed on Windows 10 and Windows Server 2022/2025. The maintainer's Windows 10 checks used the Toolhelp process fallback when WMI tracing was unavailable. A Windows 11 client has not yet been independently tested.

## Hardware information

The separate hardware API has adapters for Windows and Linux. The macOS adapter is present, but macOS hardware collection has not been physically verified.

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
