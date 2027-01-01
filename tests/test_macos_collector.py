import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from nativerelay.model import CollectorStatus, EventType
from nativerelay.stream import EventStream


class FakeFSEventsSource:
    instances = []

    def __init__(self):
        self.callback = None
        self.stopped = False
        self.path = None
        type(self).instances.append(self)

    def start(self, path, callback):
        self.path = path
        self.callback = callback

    def stop(self):
        self.stopped = True


class DarwinCollectorTests(unittest.TestCase):
    def setUp(self):
        FakeFSEventsSource.instances.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.scope = Path(self.temp.name).resolve()

    def tearDown(self):
        self.temp.cleanup()

    def make_collector(self, **kwargs):
        with patch("collectors.macos.collector.platform.system", return_value="Darwin"):
            from collectors.macos.collector import DarwinCollector
            return DarwinCollector(str(self.scope), **kwargs)

    def start_collector(self, **kwargs):
        with patch("collectors.macos.collector.platform.system", return_value="Darwin"), patch(
            "collectors.macos.collector._FSEventsSource", FakeFSEventsSource
        ):
            from collectors.macos.collector import DarwinCollector
            collector = DarwinCollector(str(self.scope), **kwargs)
            stream = EventStream(capacity=64)
            collector.start(stream)
        return collector, stream, FakeFSEventsSource.instances[-1]

    def test_collector_rejects_non_macos_platform(self):
        with patch("collectors.macos.collector.platform.system", return_value="Linux"):
            from collectors.macos.collector import DarwinCollector
            with self.assertRaisesRegex(OSError, "only on macOS"):
                DarwinCollector(str(self.scope))

    def test_filesystem_capabilities_are_available_but_process_is_explicitly_unsupported(self):
        collector, stream, source = self.start_collector()
        try:
            capabilities = {item.event_type: item for item in collector.capabilities}
            self.assertEqual(capabilities[EventType.FILE_CREATED].status, CollectorStatus.AVAILABLE)
            self.assertEqual(capabilities[EventType.FILE_MODIFIED].status, CollectorStatus.AVAILABLE)
            self.assertEqual(capabilities[EventType.FILE_DELETED].status, CollectorStatus.AVAILABLE)
            self.assertEqual(capabilities[EventType.FILE_RENAMED].status, CollectorStatus.AVAILABLE)
            self.assertEqual(capabilities[EventType.PROCESS_STARTED].status, CollectorStatus.UNSUPPORTED)
            self.assertEqual(capabilities[EventType.PROCESS_EXITED].status, CollectorStatus.UNSUPPORTED)
            self.assertEqual(capabilities[EventType.FILE_OPENED].status, CollectorStatus.UNSUPPORTED)
            self.assertEqual(collector.status["file_attribution"], "unavailable")
        finally:
            collector.stop()
        self.assertTrue(source.stopped)
        self.assertTrue(stream.closed)

    def test_fsevents_flags_map_to_normalized_file_events_with_unknown_actor(self):
        from collectors.macos.collector import (
            FSEVENT_ITEM_CREATED, FSEVENT_ITEM_MODIFIED, FSEVENT_ITEM_REMOVED,
            FSEVENT_ITEM_RENAMED,
        )
        collector, stream, _ = self.start_collector()
        target = self.scope / "document.txt"
        try:
            flags = (
                FSEVENT_ITEM_CREATED | FSEVENT_ITEM_MODIFIED |
                FSEVENT_ITEM_REMOVED | FSEVENT_ITEM_RENAMED
            )
            collector._handle_fsevent(str(target), flags, 1234)
            events = [stream.receive(timeout=0) for _ in range(4)]
            self.assertEqual(
                {event.type for event in events},
                {
                    EventType.FILE_CREATED, EventType.FILE_MODIFIED,
                    EventType.FILE_DELETED, EventType.FILE_RENAMED,
                },
            )
            for event in events:
                self.assertEqual(event.platform, "darwin")
                self.assertEqual(event.process.pid, 0)
                self.assertEqual(event.resource.path, str(target))
                self.assertEqual(event.metadata["observedBy"], "fsevents")
                self.assertEqual(event.metadata["fseventId"], 1234)
                self.assertEqual(event.metadata["actorAttribution"], "unavailable")
                self.assertIsNotNone(event.sequence)
        finally:
            collector.stop()

    def test_path_filters_are_applied_before_publishing(self):
        from collectors.macos.collector import FSEVENT_ITEM_CREATED
        collector, stream, _ = self.start_collector(
            include_paths=["*.py"], exclude_paths=["test_*"],
        )
        try:
            collector._handle_fsevent(str(self.scope / "notes.txt"), FSEVENT_ITEM_CREATED, 1)
            collector._handle_fsevent(str(self.scope / "test_module.py"), FSEVENT_ITEM_CREATED, 2)
            collector._handle_fsevent(str(self.scope.parent / "outside.py"), FSEVENT_ITEM_CREATED, 3)
            collector._handle_fsevent(str(self.scope / "module.py"), FSEVENT_ITEM_CREATED, 4)
            event = stream.receive(timeout=0)
            self.assertEqual(event.resource.path, str(self.scope / "module.py"))
            with self.assertRaises(TimeoutError):
                stream.receive(timeout=0)
        finally:
            collector.stop()

    def test_native_drop_flags_are_reported_as_loss_with_unknown_count(self):
        from collectors.macos.collector import FSEVENT_KERNEL_DROPPED
        collector, stream, _ = self.start_collector()
        try:
            collector._handle_fsevent(str(self.scope / "file.txt"), FSEVENT_KERNEL_DROPPED, 50)
            loss = stream.losses["macos-fsevents"]["fsevents_kernel_dropped"]
            self.assertEqual(loss["occurrences"], 1)
            self.assertTrue(loss["unknown_count"])
            self.assertEqual(loss["known_dropped"], 0)
        finally:
            collector.stop()

    def test_permission_failure_is_reported_without_claiming_file_support(self):
        with patch("collectors.macos.collector.platform.system", return_value="Darwin"), patch(
            "collectors.macos.collector._FSEventsSource",
            side_effect=PermissionError("Full Disk Access required for this location"),
        ):
            from collectors.macos.collector import DarwinCollector
            collector = DarwinCollector(str(self.scope))
            stream = EventStream(capacity=8)
            collector.start(stream)
        try:
            self.assertEqual(collector.status["filesystem"], "permission_denied")
            self.assertTrue(any("Full Disk Access" in error for error in collector.status["errors"]))
            self.assertEqual(
                next(c for c in collector.capabilities if c.event_type == EventType.FILE_CREATED).status,
                CollectorStatus.PERMISSION_DENIED,
            )
        finally:
            collector.stop()

    def test_cli_selects_darwin_collector(self):
        from nativerelay import cli
        with patch.object(cli, "LinuxCollector", None), patch.object(
            cli.sys, "platform", "darwin"
        ):
            self.assertEqual(cli._platform_collector().__name__, "DarwinCollector")


if __name__ == "__main__":
    unittest.main()
