# NativeRelay

[![PyPI](https://img.shields.io/pypi/v/nativerelay)](https://pypi.org/project/nativerelay/)
[![Downloads](https://static.pepy.tech/personalized-badge/nativerelay?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/nativerelay)

NativeRelay gives developer tools one local way to observe what is happening on a machine.

Without it, an application that needs process or file activity has to deal with different operating-system APIs, permissions, event formats, and limitations. NativeRelay handles the platform-specific collection and gives your application a shared event stream to work with.

It is not an AI-agent detector or a complete audit system. It reports what the operating system makes available; your application decides what those observations mean.

**Built and maintained by [VeloraTech](https://github.com/VeloraTech).**

## Try it

Install NativeRelay:

```bash
python -m pip install --upgrade nativerelay
```

Python 3.11 or newer is required.

### 1. Run the command-line demo

Create a directory for the demo and ask NativeRelay what it can observe there.

**Linux**

```bash
mkdir -p demo-workspace
nativerelay capabilities --scope "$(pwd)/demo-workspace"
nativerelay run --format json --scope "$(pwd)/demo-workspace"
```

**Windows PowerShell**

```powershell
New-Item -ItemType Directory -Force .\demo-workspace | Out-Null
$scope = (Resolve-Path .\demo-workspace).Path
nativerelay capabilities --scope $scope
nativerelay run --format json --scope $scope
```

**macOS**

```bash
mkdir -p demo-workspace
nativerelay capabilities --scope "$(pwd)/demo-workspace"
nativerelay run --format json --scope "$(pwd)/demo-workspace"
```

Leave the last command running. In a second terminal, create, change, rename, and delete a file inside `demo-workspace`.

**Linux**

```bash
printf "hello NativeRelay\n" > demo-workspace/hello.txt
printf "updated\n" >> demo-workspace/hello.txt
mv demo-workspace/hello.txt demo-workspace/renamed.txt
rm demo-workspace/renamed.txt
```

**Windows PowerShell**

```powershell
Set-Content .\demo-workspace\hello.txt "hello NativeRelay"
Add-Content .\demo-workspace\hello.txt "updated"
Rename-Item .\demo-workspace\hello.txt renamed.txt
Remove-Item .\demo-workspace\renamed.txt
```

You should see JSON Lines records in the first terminal. Press Ctrl+C to stop.

The capability report matters: available events depend on the operating system, kernel, permissions, and collection source. For example, Linux filesystem monitoring may need additional privileges, and Windows does not currently provide NativeRelay file-open events.

You can also inspect the machine and watch changing resource values:

```bash
nativerelay hardware
nativerelay hardware --json
nativerelay hardware --watch
```

### 2. Use NativeRelay inside an application

The command above is useful for trying the collector. An application can also consume the event stream directly instead of starting a separate process.

The following example watches a directory and prints each event. The runnable version is in [examples/workspace_monitor.py](examples/workspace_monitor.py).

```python
import sys
from pathlib import Path

from nativerelay import EventStream, StreamClosed

scope = str(Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve())

if sys.platform == "win32":
    from collectors.windows import WindowsCollector
    collector = WindowsCollector(scope, elevation_policy="never")
elif sys.platform.startswith("linux"):
    from collectors.linux import LinuxCollector
    collector = LinuxCollector(scope)
elif sys.platform == "darwin":
    from collectors.macos import DarwinCollector
    collector = DarwinCollector(scope)
else:
    raise SystemExit("NativeRelay currently has no collector for this platform.")

stream = EventStream(capacity=1024)

try:
    collector.start(stream)
    print(f"Watching: {scope}")

    while True:
        try:
            event = stream.receive(timeout=1.0)
        except TimeoutError:
            # A quiet stream is not proof that nothing happened.
            # Check collector capabilities and status before drawing conclusions.
            continue
        except StreamClosed:
            break

        actor = "unknown" if event.process.pid == 0 else f"pid={event.process.pid}"
        resource = event.resource.path if event.resource else "-"
        print(event.type.value, actor, resource)

except KeyboardInterrupt:
    pass
finally:
    collector.stop()
```

Run the example from a NativeRelay source checkout:

```bash
python examples/workspace_monitor.py ./demo-workspace
```

Your application receives normalized `Event` objects. It can decide what to log, display, alert on, or ignore. It does not need to parse each operating system's native event format itself.

## What it can observe

- **Process activity** — process start and exit observations on Linux and Windows. macOS process events are not yet available.
- **File activity** — supported file create, modify, delete, rename, and (on supported Linux configurations) open observations within a selected scope. macOS uses FSEvents and reports unknown actor PID.
- **Machine information** — hardware profile and changing CPU, memory, disk, network, battery, and temperature readings where available.
- **Network identity** — privacy-first identity APIs, with raw identifier disclosure handled separately and only through explicit authorization.

The exact coverage is platform-dependent. Check the runtime capability report instead of assuming every event is available on every machine.

## Where NativeRelay is going

The goal is to make NativeRelay a reusable local observation layer that other applications can build on. A developer should be able to focus on the application they are building instead of repeatedly implementing and maintaining low-level collection for each operating system.

Linux and Windows provide process and file collectors. macOS now has an FSEvents-based file-change collector; process lifecycle monitoring remains unavailable until an appropriately entitled Endpoint Security component is delivered. See [macOS collection](docs/macos-collection.md) for the exact limitations.

## Privacy and limits

NativeRelay runs locally. It does not send telemetry to a hosted service. It reports observations, not conclusions: an event may have incomplete attribution, a source may lose events, and a timeout does not prove that no activity occurred. Hardware and network identifiers are handled with privacy controls; raw network identity access is separate from token access.

## Project

- [Architecture](docs/architecture.md)
- [Event model](docs/event-model.md)
- [Platform support](docs/platform-support.md)
- [Installation](docs/installation.md)
- [Privacy](docs/privacy.md)
- [Hardware API](docs/hardware-contract.md)
- [Roadmap](ROADMAP.md)
- [Report a problem](https://github.com/VeloraTech/NativeRelay/issues)
- [Contributing](CONTRIBUTING.md)

NativeRelay is open source under the MIT License.
