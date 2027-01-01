"""Opt-in live FSEvents verification for a native macOS host.

Run with NATIVERELAY_MACOS_INTEGRATION=1 from the repository root.
"""
import os
import platform
import tempfile
import time
import unittest
from pathlib import Path

from collectors.macos import DarwinCollector
from nativerelay.model import EventType
from nativerelay.stream import EventStream

ENABLED = platform.system() == "Darwin" and os.environ.get("NATIVERELAY_MACOS_INTEGRATION") == "1"
REQUIRED = os.environ.get("NATIVERELAY_MACOS_INTEGRATION_REQUIRED") == "1"


@unittest.skipUnless(
    ENABLED,
    "set NATIVERELAY_MACOS_INTEGRATION=1 on a native macOS host to test live FSEvents",
)
class DarwinCollectorIntegrationTests(unittest.TestCase):
    def test_scoped_file_create_modify_rename_delete(self):
        with tempfile.TemporaryDirectory(prefix="nativerelay-macos-") as temp:
            scope = Path(temp).resolve()
            collector = DarwinCollector(str(scope))
            stream = EventStream(capacity=2048)
            collector.start(stream)
            try:
                capability = next(
                    item for item in collector.capabilities
                    if item.event_type == EventType.FILE_CREATED
                )
                if capability.status.value != "available":
                    message = f"FSEvents unavailable: {capability.reason}"
                    if REQUIRED:
                        self.fail(message)
                    self.skipTest(message)

                original = scope / "created.txt"
                renamed = scope / "renamed.txt"
                original.write_text("first", encoding="utf-8")
                time.sleep(0.35)
                original.write_text("second", encoding="utf-8")
                time.sleep(0.35)
                original.rename(renamed)
                time.sleep(0.35)
                renamed.unlink()

                expected = {
                    EventType.FILE_CREATED, EventType.FILE_MODIFIED,
                    EventType.FILE_RENAMED, EventType.FILE_DELETED,
                }
                observed = set()
                deadline = time.monotonic() + 12
                while time.monotonic() < deadline and not expected.issubset(observed):
                    try:
                        event = stream.receive(timeout=min(0.5, deadline - time.monotonic()))
                    except TimeoutError:
                        continue
                    if event.type in expected and event.resource:
                        observed.add(event.type)
                        self.assertEqual(event.process.pid, 0)
                        self.assertEqual(event.metadata.get("observedBy"), "fsevents")

                self.assertTrue(
                    expected.issubset(observed),
                    f"missing {expected - observed}; collector status: {collector.status}",
                )
            finally:
                collector.stop()


if __name__ == "__main__":
    unittest.main()
