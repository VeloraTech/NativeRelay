"""Opt-in live Linux tests for CN_PROC and fanotify.

Run on a Linux host with NATIVERELAY_LINUX_INTEGRATION=1. Advanced fanotify
modes require CAP_SYS_ADMIN; the directory-only fallback may initialize with
less privilege but can be unavailable in containerized environments. The
process test generally requires CAP_NET_ADMIN.
"""
import os
import platform
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from collectors.linux import LinuxCollector
from nativerelay.model import CollectorStatus, EventType
from nativerelay.stream import EventStream

ENABLED = platform.system() == "Linux" and os.environ.get("NATIVERELAY_LINUX_INTEGRATION") == "1"
REQUIRED = os.environ.get("NATIVERELAY_LINUX_INTEGRATION_REQUIRED") == "1"


def require_capability(testcase, capability, name):
    if capability.status == CollectorStatus.AVAILABLE:
        return
    message = f"{name} unavailable: {capability.reason}"
    if REQUIRED:
        testcase.fail(message)
    testcase.skipTest(message)


@unittest.skipUnless(ENABLED, "set NATIVERELAY_LINUX_INTEGRATION=1 on Linux to run kernel integration tests")
class LinuxCollectorIntegrationTests(unittest.TestCase):
    def test_controlled_child_process_lifecycle_and_parent(self):
        with tempfile.TemporaryDirectory(prefix="nativerelay-proc-") as temp:
            collector = LinuxCollector(temp)
            stream = EventStream(capacity=4096)
            collector.start(stream)
            try:
                process_cap = next(c for c in collector.capabilities if c.event_type == EventType.PROCESS_STARTED)
                require_capability(self, process_cap, "CN_PROC")
                child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.2)"])
                seen = {}
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not {
                    EventType.PROCESS_STARTED, EventType.PROCESS_EXITED
                }.issubset(seen):
                    try:
                        event = stream.receive(timeout=max(0, deadline - time.monotonic()))
                    except TimeoutError:
                        break
                    if event.process.pid == child.pid and event.type in (
                        EventType.PROCESS_STARTED, EventType.PROCESS_EXITED
                    ):
                        seen[event.type] = event
                child.wait(timeout=2)
                self.assertIn(EventType.PROCESS_STARTED, seen)
                self.assertIn(EventType.PROCESS_EXITED, seen)
                self.assertEqual(seen[EventType.PROCESS_STARTED].process.parent_pid, os.getpid())
                self.assertTrue(seen[EventType.PROCESS_EXITED].metadata["leaderThreadExit"])
            finally:
                collector.stop()

    def test_scoped_fanotify_open_and_modify_attribution(self):
        with tempfile.TemporaryDirectory(prefix="nativerelay-fan-") as temp:
            collector = LinuxCollector(temp)
            stream = EventStream(capacity=4096)
            collector.start(stream)
            try:
                file_cap = next(c for c in collector.capabilities if c.event_type == EventType.FILE_OPENED)
                require_capability(self, file_cap, "fanotify")

                mode = collector.fanotify_mode
                if mode == "dir-only":
                    # The fallback marks only the selected directory itself. It
                    # cannot verify file modification events for child files.
                    watch_path = Path(temp)
                    expected_types = {EventType.FILE_OPENED}
                    directory_fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY)
                    os.close(directory_fd)
                else:
                    # File-capable modes can attribute both open and modify on
                    # the selected file. Create and modify it after collection
                    # starts so the events cannot predate the watch.
                    watch_path = Path(temp) / "controlled.txt"
                    expected_types = {EventType.FILE_OPENED, EventType.FILE_MODIFIED}
                    with watch_path.open("w", encoding="utf-8") as handle:
                        handle.write("initial")
                    with watch_path.open("a", encoding="utf-8") as handle:
                        handle.write("-modified")
                    with watch_path.open("r", encoding="utf-8") as handle:
                        handle.read()

                seen = set()
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not expected_types.issubset(seen):
                    try:
                        event = stream.receive(timeout=max(0, deadline - time.monotonic()))
                    except TimeoutError:
                        break
                    if (
                        event.resource
                        and Path(event.resource.path) == watch_path
                        and event.process.pid == os.getpid()
                        and event.type in expected_types
                    ):
                        seen.add(event.type)

                if not expected_types.issubset(seen):
                    if mode == "dir-only":
                        self.skipTest(
                            "fanotify initialized in dir-only mode, but this environment "
                            "did not deliver the scoped directory-open event; live fanotify "
                            "behavior remains unverified in this environment"
                        )
                    self.fail(
                        f"fanotify mode {mode} did not deliver expected events "
                        f"{sorted(event.value for event in expected_types)}; "
                        f"observed {sorted(event.value for event in seen)}"
                    )
            finally:
                collector.stop()


if __name__ == "__main__":
    unittest.main()
