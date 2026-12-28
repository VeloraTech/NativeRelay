"""A small application that consumes NativeRelay events for one directory."""
from __future__ import annotations

import sys
from pathlib import Path

from nativerelay import EventStream, StreamClosed


def make_collector(scope: str):
    if sys.platform == "win32":
        from collectors.windows import WindowsCollector
        return WindowsCollector(scope, elevation_policy="never")
    if sys.platform.startswith("linux"):
        from collectors.linux import LinuxCollector
        return LinuxCollector(scope)
    raise RuntimeError("NativeRelay currently has no collector for this platform.")


def main() -> int:
    scope = str(Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve())
    collector = make_collector(scope)
    stream = EventStream(capacity=1024)

    try:
        collector.start(stream)
        print(f"Watching {scope}. Press Ctrl+C to stop.")

        while True:
            try:
                event = stream.receive(timeout=1.0)
            except TimeoutError:
                status = collector.status
                for error in status.get("errors", []):
                    print(f"collector warning: {error}", file=sys.stderr)
                continue
            except StreamClosed:
                break

            actor = "unknown" if event.process.pid == 0 else f"pid={event.process.pid}"
            resource = event.resource.path if event.resource else "-"
            print(f"{event.type.value} {actor} {resource}", flush=True)

    except KeyboardInterrupt:
        pass
    finally:
        collector.stop()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
