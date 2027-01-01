import ctypes
import os
import platform
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace
from threading import Event, Lock

from collectors.windows.etw_fileio import (
    KernelFileEventDecoder, decode_kernel_file_payload, normalize_kernel_file_path,
)
from collectors.windows.collector import (
    FILE_ACTION_ADDED,
    WindowsCollector,
    _PathFilter,
)
from nativerelay.model import CollectorStatus, EventType
from nativerelay.stream import EventStream
from nativerelay.hardware.models import Availability, ThermalZone


class WindowsElevationHelperTests(unittest.TestCase):
    def test_elevated_wmi_script_quotes_temp_paths_and_keeps_command_opt_in(self):
        from collectors.windows.elevation import _watcher_script

        script = _watcher_script(
            r"C:\Users\A'B\AppData\Local\Temp\events.jsonl",
            r"C:\Users\A'B\AppData\Local\Temp\stop.flag",
            include_command=False,
        )
        self.assertIn(r"'C:\Users\A''B\AppData\Local\Temp\events.jsonl'", script)
        self.assertIn("$includeCommand = $false", script)
        self.assertIn("Win32_ProcessStartTrace", script)
        self.assertIn("Test-Path -LiteralPath $stopPath", script)
        self.assertIn("(Get-Item -LiteralPath $stopPath).Length -gt 0", script)

    def test_elevated_wmi_script_enables_command_query_only_when_requested(self):
        from collectors.windows.elevation import _watcher_script

        script = _watcher_script("events.jsonl", "stop.flag", include_command=True)
        self.assertIn("$includeCommand = $true", script)
        self.assertIn("Get-CimInstance -ClassName Win32_Process", script)


class WindowsElevationPolicyTests(unittest.TestCase):
    def test_successful_elevation_clears_recovered_unelevated_wmi_errors(self):
        collector = object.__new__(WindowsCollector)
        collector.health = {
            "errors": [
                "WMI: #< CLIXML",
                "WMI: Register-WmiEvent : Access denied",
                "process: [WinError 5] Access is denied.",
                "filesystem: unrelated diagnostic",
            ]
        }

        collector._clear_recovered_wmi_startup_errors()

        self.assertEqual(
            collector.health["errors"],
            ["filesystem: unrelated diagnostic"],
        )

    def test_elevation_policy_can_disable_uac_prompt(self):
        with tempfile.TemporaryDirectory() as temp, patch(
            "collectors.windows.collector.platform.system", return_value="Windows"
        ):
            collector = WindowsCollector(temp, elevation_policy="never")
            self.assertEqual(collector.status["elevation_policy"], "never")

    def test_invalid_elevation_policy_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp, patch(
            "collectors.windows.collector.platform.system", return_value="Windows"
        ):
            with self.assertRaisesRegex(ValueError, "elevation_policy"):
                WindowsCollector(temp, elevation_policy="automatic")


class WindowsCollectorUnitTests(unittest.TestCase):
    def test_path_filter_enforces_scope_and_patterns(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            path_filter = _PathFilter(scope, ["*.py"], ["test_*"])
            self.assertTrue(path_filter.matches(scope / "module.py"))
            self.assertFalse(path_filter.matches(scope / "test_module.py"))
            self.assertFalse(path_filter.matches(scope.parent / "outside.py"))

    def test_file_notification_maps_to_canonical_event_and_unknown_actor(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            name = "created.txt"
            encoded = name.encode("utf-16le")
            data = struct.pack("<III", 0, FILE_ACTION_ADDED, len(encoded)) + encoded

            collector._parse_notifications(data)
            event = collector._stream.receive(timeout=0)
            self.assertEqual(event.type, EventType.FILE_CREATED)
            self.assertEqual(event.process.pid, 0)
            self.assertEqual(event.resource.path, str(scope / name))
            self.assertEqual(event.sequence, 1)

    def test_internal_elevated_watcher_files_are_suppressed_by_default(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            internal = scope / "nativerelay-wmi-test.jsonl"
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = {
                os.path.normcase(os.path.abspath(str(internal)))
            }
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            encoded = internal.name.encode("utf-16le")
            data = struct.pack("<III", 0, FILE_ACTION_ADDED, len(encoded)) + encoded

            collector._parse_notifications(data)
            with self.assertRaises(TimeoutError):
                collector._stream.receive(timeout=0)

    def test_internal_elevated_watcher_files_can_be_opted_in(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            internal = scope / "nativerelay-wmi-test.jsonl"
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = True
            collector._internal_paths = {
                os.path.normcase(os.path.abspath(str(internal)))
            }
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            encoded = internal.name.encode("utf-16le")
            data = struct.pack("<III", 0, FILE_ACTION_ADDED, len(encoded)) + encoded

            collector._parse_notifications(data)
            event = collector._stream.receive(timeout=0)
            self.assertEqual(event.type, EventType.FILE_CREATED)
            self.assertEqual(event.resource.path, str(internal))
            self.assertEqual(event.process.pid, 0)

    def test_wmi_access_is_denied_message_triggers_elevation_fallback(self):
        collector = object.__new__(WindowsCollector)
        collector._process = SimpleNamespace(
            stderr=["Register-WmiEvent : Access is denied.\n"]
        )
        collector._stop = SimpleNamespace(is_set=lambda: False)
        collector.health = {"errors": []}
        failures = []
        collector._failure = lambda source, exc: failures.append(
            (source, getattr(exc, "winerror", None))
        )
        ready = Event()
        with patch(
            "collectors.windows.collector.ctypes.WinError",
            side_effect=lambda code: SimpleNamespace(winerror=code),
            create=True,
        ):
            collector._read_process_errors(ready)

        self.assertTrue(ready.is_set())
        self.assertEqual(failures, [("process", 5)])

    def test_process_trace_record_preserves_native_identity(self):
        collector = object.__new__(WindowsCollector)
        collector.name = "windows-native"
        collector.platform = "windows"
        collector._stream = EventStream(8)
        collector._lock = Lock()
        collector._sequence = 0
        collector._process_metadata = {}
        collector.health = {"dropped": 0, "errors": []}

        collector._publish_process_record({
            "kind": "start",
            "pid": 42,
            "parent_pid": 7,
            "process_name": "demo.exe",
            "session_id": 3,
        })
        event = collector._stream.receive(timeout=0)
        self.assertEqual(event.type, EventType.PROCESS_STARTED)
        self.assertEqual(event.process.pid, 42)
        self.assertEqual(event.process.parent_pid, 7)
        self.assertEqual(event.process.executable, "demo.exe")
        self.assertEqual(event.metadata["sessionId"], 3)

        collector._publish_process_record({
            "kind": "stop",
            "pid": 42,
            "parent_pid": 0,
            "process_name": "demo.exe",
            "session_id": 0,
            "exit_status": 4294967295,
        })
        exited = collector._stream.receive(timeout=0)
        self.assertEqual(exited.type, EventType.PROCESS_EXITED)
        self.assertEqual(exited.process.pid, 42)
        self.assertEqual(exited.process.parent_pid, 7)
        self.assertEqual(exited.process.executable, "demo.exe")
        self.assertEqual(exited.metadata["sessionId"], 3)
        self.assertEqual(exited.metadata["exitStatus"], 4294967295)
        self.assertNotIn(42, collector._process_metadata)

    @unittest.skipUnless(os.name == "nt", "Windows command-line parsing requires Windows")
    def test_opt_in_command_line_is_parsed_into_arguments(self):
        parsed = WindowsCollector._split_command_line(
            '"C:\\Program Files\\demo.exe" --name "two words"'
        )
        self.assertEqual(parsed, (
            "C:\\Program Files\\demo.exe", "--name", "two words",
        ))

    def test_unsupported_open_capability_is_explicit(self):
        if platform.system() != "Windows":
            self.skipTest("Windows collector constructor requires Windows")
        with tempfile.TemporaryDirectory() as temp:
            collector = WindowsCollector(temp)
            opened = next(c for c in collector.capabilities if c.event_type == EventType.FILE_OPENED)
            self.assertEqual(opened.status, CollectorStatus.UNSUPPORTED)

    def test_kernel_file_etw_maps_file_key_to_real_event_header_pid(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            path = str(scope / "written.txt")
            decoder.handle(10, {
                "EventHeader": {"ProcessId": 4},
                "FileKey": 1234,
                "FileName": path,
            })
            decoder._resolve_thread_pid = lambda thread_id: 9876
            decoder.handle(16, {
                "EventHeader": {"ProcessId": 4},
                "FileKey": 1234,
                "IssuingThreadId": 7654,
            })
            event = collector._stream.receive(timeout=0)
            self.assertEqual(event.type, EventType.FILE_MODIFIED)
            self.assertEqual(event.process.pid, 9876)
            self.assertEqual(event.resource.path, path)
            self.assertEqual(event.metadata["observedBy"], "kernel_etw")

    def test_kernel_file_etw_keeps_file_key_and_file_object_namespaces_separate(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            file_key_path = str(scope / "file-key.txt")
            file_object_path = str(scope / "file-object.txt")
            decoder.handle(10, {
                "EventHeader": {"ProcessId": 100},
                "FileKey": 7,
                "FileName": file_key_path,
            })
            decoder.handle(12, {
                "EventHeader": {"ProcessId": 100},
                "FileObject": 7,
                "FileName": file_object_path,
            })
            decoder.handle(16, {
                "EventHeader": {"ProcessId": 123},
                "FileKey": 7,
                "FileObject": 7,
            })
            event = collector._stream.receive(timeout=0)
            self.assertEqual(event.type, EventType.FILE_MODIFIED)
            self.assertEqual(event.resource.path, file_key_path)

    def test_directory_notification_is_suppressed_after_matching_etw_event(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector._recent_etw_file_events = {}
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            path = str(scope / "created.txt")
            decoder.handle(30, {
                "EventHeader": {"ProcessId": 4321},
                "FileName": path,
            })
            event = collector._stream.receive(timeout=0)
            self.assertEqual(event.type, EventType.FILE_CREATED)
            self.assertEqual(event.process.pid, 4321)
            self.assertEqual(event.metadata.get("observedBy"), "kernel_etw")

            encoded = "created.txt".encode("utf-16le")
            data = struct.pack("<III", 0, FILE_ACTION_ADDED, len(encoded)) + encoded
            collector._parse_notifications(data)
            with self.assertRaises(TimeoutError):
                collector._stream.receive(timeout=0)

    def test_kernel_file_etw_create_new_file_identity_correlates_subsequent_write(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            path = str(scope / "created-and-written.txt")

            # Kernel-File event 30 (CreateNewFile) is the first event that
            # exposes this new FileObject and its path on this event sequence.
            decoder.handle(30, {
                "EventHeader": {"ProcessId": 4321},
                "FileObject": 0xABC,
                "FileName": path,
            })
            decoder.handle(16, {
                "EventHeader": {"ProcessId": 4321},
                "FileObject": 0xABC,
                "FileKey": 0xDEF,
            })

            created = collector._stream.receive(timeout=0)
            modified = collector._stream.receive(timeout=0)
            self.assertEqual(created.type, EventType.FILE_CREATED)
            self.assertEqual(created.resource.path, path)
            self.assertEqual(modified.type, EventType.FILE_MODIFIED)
            self.assertEqual(modified.resource.path, path)
            self.assertEqual(modified.process.pid, 4321)
            self.assertEqual(modified.metadata["observedBy"], "kernel_etw")

    def test_kernel_file_etw_direct_create_delete_and_rename_paths(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            decoder.handle(30, {
                "EventHeader": {"ProcessId": 21},
                "FileName": str(scope / "created.txt"),
            })
            decoder.handle(27, {
                "EventHeader": {"ProcessId": 22},
                "FilePath": str(scope / "renamed.txt"),
            })
            decoder.handle(26, {
                "EventHeader": {"ProcessId": 23},
                "FilePath": str(scope / "deleted.txt"),
            })
            events = [collector._stream.receive(timeout=0) for _ in range(3)]
            self.assertEqual([event.type for event in events], [
                EventType.FILE_CREATED, EventType.FILE_RENAMED, EventType.FILE_DELETED,
            ])
            self.assertEqual([event.process.pid for event in events], [21, 22, 23])


    def test_kernel_file_etw_correlates_rename_operation_with_new_name_event(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            key = 0x1234
            old_path = str(scope / "before.txt")
            new_path = str(scope / "after.txt")
            decoder.handle(10, {
                "EventHeader": {"ProcessId": 321}, "FileKey": key, "FileName": old_path,
            })
            decoder.handle(29, {
                "EventHeader": {"ProcessId": 321}, "FileKey": key, "FileObject": 0x5678,
            })
            decoder.handle(10, {
                "EventHeader": {"ProcessId": 321}, "FileKey": key, "FileName": new_path,
            })
            event = collector._stream.receive(timeout=0)
            self.assertEqual(event.type, EventType.FILE_RENAMED)
            self.assertEqual(event.process.pid, 321)
            self.assertEqual(event.resource.path, new_path)

    def test_kernel_file_etw_decodes_rename_v1_payload(self):
        payload = (
            (1).to_bytes(8, "little") + (2).to_bytes(8, "little")
            + (3).to_bytes(8, "little") + (4).to_bytes(8, "little")
            + (77).to_bytes(4, "little") + (10).to_bytes(4, "little")
        )
        decoded = decode_kernel_file_payload(29, 1, 0, payload)
        self.assertEqual(decoded["FileObject"], 2)
        self.assertEqual(decoded["FileKey"], 3)
        self.assertEqual(decoded["InfoClass"], 10)
        self.assertEqual(decoded["IssuingThreadId"], 77)

    def test_kernel_file_etw_does_not_invent_path_when_file_key_is_unknown(self):
        with tempfile.TemporaryDirectory() as temp:
            scope = Path(temp).resolve()
            collector = object.__new__(WindowsCollector)
            collector.scope = scope
            collector.name = "windows-native"
            collector.platform = "windows"
            collector.include_self_events = False
            collector._internal_paths = set()
            collector.recursive = True
            collector._path_filter = _PathFilter(scope)
            collector._stream = EventStream(8)
            collector._lock = Lock()
            collector._sequence = 0
            collector.health = {"dropped": 0, "errors": []}
            decoder = KernelFileEventDecoder(collector, device_map={})
            decoder.handle(16, {
                "EventHeader": {"ProcessId": 123},
                "FileKey": 999999,
            })
            with self.assertRaises(TimeoutError):
                collector._stream.receive(timeout=0)

    def test_kernel_file_etw_translates_nt_device_paths_only_with_known_mapping(self):
        self.assertEqual(
            normalize_kernel_file_path(
                r"\Device\HarddiskVolume4\work\file.txt",
                {r"\Device\HarddiskVolume4": "D:\\"},
            ),
            r"D:\work\file.txt",
        )
        self.assertIsNone(normalize_kernel_file_path(
            r"\Device\HarddiskVolume99\unknown.txt", {}
        ))


    def test_kernel_file_etw_decodes_raw_name_and_write_records(self):
        path = r"C:\Temp\etw-write.txt"
        name_payload = (0x1234).to_bytes(8, "little") + (path + "\0").encode("utf-16le")
        name = decode_kernel_file_payload(10, 0, 0, name_payload)
        self.assertEqual(name["FileKey"], 0x1234)
        self.assertEqual(name["FileName"], path)

        write_payload = (
            (0).to_bytes(8, "little")
            + (0x100).to_bytes(8, "little")
            + (0x200).to_bytes(8, "little")
            + (0x1234).to_bytes(8, "little")
            + (77).to_bytes(4, "little")
            + (512).to_bytes(4, "little")
            + (0).to_bytes(4, "little")
            + (0).to_bytes(4, "little")
        )
        write = decode_kernel_file_payload(16, 1, 0, write_payload)
        self.assertEqual(write["FileObject"], 0x200)
        self.assertEqual(write["FileKey"], 0x1234)
        self.assertEqual(write["IssuingThreadId"], 77)

    def test_kernel_file_etw_decodes_raw_v1_path_and_create_records(self):
        path = r"C:\Temp\etw-path.txt"
        path_bytes = (path + "\0").encode("utf-16le")
        pointer_fields = b"".join((value).to_bytes(8, "little") for value in (1, 2, 3, 4))
        delete_payload = pointer_fields + (55).to_bytes(4, "little") + (1).to_bytes(4, "little") + path_bytes
        deleted = decode_kernel_file_payload(26, 1, 0, delete_payload)
        self.assertEqual(deleted["FileObject"], 2)
        self.assertEqual(deleted["FileKey"], 3)
        self.assertEqual(deleted["FilePath"], path)
        self.assertEqual(deleted["IssuingThreadId"], 55)

        create_payload = (
            (1).to_bytes(8, "little") + (2).to_bytes(8, "little")
            + (77).to_bytes(4, "little") + (0).to_bytes(4, "little")
            + (0).to_bytes(4, "little") + (3).to_bytes(4, "little")
            + path_bytes
        )
        created = decode_kernel_file_payload(12, 1, 0, create_payload)
        self.assertEqual(created["FileObject"], 2)
        self.assertEqual(created["FileName"], path)
        self.assertEqual(created["IssuingThreadId"], 77)


    def test_kernel_file_etw_decodes_create_new_file_v1_payload(self):
        path = r"C:\Temp\created-v1.txt"
        payload = (
            (0x100).to_bytes(8, "little")
            + (0x200).to_bytes(8, "little")
            + (99).to_bytes(4, "little")
            + (0x5000060).to_bytes(4, "little")
            + (0x80).to_bytes(4, "little")
            + (3).to_bytes(4, "little")
            + (path + "\0").encode("utf-16le")
        )
        decoded = decode_kernel_file_payload(30, 1, 0, payload)
        self.assertEqual(decoded["FileObject"], 0x200)
        self.assertEqual(decoded["FileName"], path)


    def test_kernel_file_etw_decodes_raw_write_v0_payload(self):
        payload = (
            (0).to_bytes(8, "little")
            + (0x100).to_bytes(8, "little")
            + (0x150).to_bytes(8, "little")
            + (0x200).to_bytes(8, "little")
            + (0x300).to_bytes(8, "little")
            + (4096).to_bytes(4, "little")
            + (0).to_bytes(4, "little")
        )
        decoded = decode_kernel_file_payload(16, 0, 0, payload)
        self.assertEqual(decoded["FileObject"], 0x200)
        self.assertEqual(decoded["FileKey"], 0x300)
        self.assertEqual(decoded["IssuingThreadId"], 0x150)




@unittest.skipUnless(platform.system() == "Windows", "native hardware API tests require Windows")
class WindowsNativeHardwareApiTests(unittest.TestCase):
    def setUp(self):
        from nativerelay.hardware.platform.windows import WindowsHardwareAdapter
        self.adapter = WindowsHardwareAdapter()

    def test_native_cpu_identity_and_physical_topology(self):
        cpu = self.adapter._collect_cpu()
        self.assertGreater(cpu.logical_count, 0)
        self.assertTrue(cpu.brand)
        physical = self.adapter._physical_core_count()
        self.assertIsNotNone(physical)
        self.assertGreater(physical, 0)

    def test_native_pdh_thermal_source_does_not_require_wmi(self):
        zones = (ThermalZone(
            id="CPU", temperature_celsius=51.25,
            availability=Availability.AVAILABLE,
        ),)
        with (
            patch.object(self.adapter._thermal_counter, "sample", return_value=zones),
            patch.object(self.adapter, "_wmi") as query,
        ):
            collected = self.adapter._collect_thermal()

        self.assertEqual(collected, zones)
        query.assert_not_called()

    def test_acpi_thermal_query_is_fallback_in_root_wmi_namespace(self):
        with (
            patch.object(self.adapter._thermal_counter, "sample", return_value=()),
            patch.object(
                self.adapter,
                "_wmi",
                return_value=[{"CurrentTemperature": 3182}],
            ) as query,
        ):
            zones = self.adapter._collect_thermal()

        query.assert_called_once_with(
            "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature",
            namespace="root\\wmi",
        )
        self.assertEqual(len(zones), 1)
        self.assertAlmostEqual(zones[0].temperature_celsius, 45.05, places=2)

    def test_native_pdh_thermal_counter_when_windows_exposes_zones(self):
        zones = self.adapter._thermal_counter.sample()
        if not zones:
            self.skipTest("Windows host exposes no readable thermal-zone PDH counters")
        for zone in zones:
            self.assertTrue(zone.id)
            self.assertIsNotNone(zone.temperature_celsius)
            self.assertGreaterEqual(zone.temperature_celsius, -40.0)
            self.assertLessEqual(zone.temperature_celsius, 150.0)

    def test_resource_snapshot_uses_highest_available_thermal_zone(self):
        memory = SimpleNamespace(total_bytes=100, available_bytes=40, usage_percent=60.0)
        power = SimpleNamespace(battery=SimpleNamespace(
            charge_percent=None, charging=None
        ))
        zones = (
            ThermalZone(id="zone-a", temperature_celsius=42.0),
            ThermalZone(id="zone-b", temperature_celsius=57.5),
            ThermalZone(id="zone-c", temperature_celsius=None,
                        availability=Availability.UNAVAILABLE),
        )
        with (
            patch.object(self.adapter, "_collect_memory", return_value=memory),
            patch.object(self.adapter, "_collect_power", return_value=power),
            patch.object(self.adapter, "_collect_cpu_usage", return_value=None),
            patch.object(self.adapter, "_collect_disk_io", return_value=(None, None)),
            patch.object(self.adapter, "_collect_network_io", return_value=(None, None)),
            patch.object(self.adapter, "_collect_thermal_cached", return_value=zones),
        ):
            snapshot = self.adapter.get_resource_snapshot()

        self.assertEqual(snapshot.temperature_celsius, 57.5)

    def test_native_display_adapter_enumeration_is_well_formed(self):
        gpus = self.adapter._collect_gpus()
        self.assertIsInstance(gpus, tuple)
        for gpu in gpus:
            self.assertTrue(gpu.model)
            self.assertIsNotNone(gpu.availability)

    def test_gpu_enumeration_deduplicates_same_pnp_adapter_but_keeps_distinct_devices(self):
        from nativerelay.hardware.platform import windows

        rows = [
            ("Intel(R) HD Graphics Family", r"PCI\\VEN_8086&DEV_0A16&SUBSYS_00000000&REV_0B"),
            ("Intel(R) HD Graphics Family", r"PCI\\VEN_8086&DEV_0A16&SUBSYS_00000000&REV_0B"),
            ("Intel(R) HD Graphics Family", r"PCI\\VEN_8086&DEV_0A17&SUBSYS_00000000&REV_0B"),
        ]

        def enumerate_devices(_device, index, display_ptr, _flags):
            if index >= len(rows):
                return 0
            display = ctypes.cast(
                display_ptr, ctypes.POINTER(windows._DISPLAY_DEVICEW)
            ).contents
            display.DeviceString = rows[index][0]
            display.DeviceID = rows[index][1]
            return 1

        with patch.object(
            windows.user32, "EnumDisplayDevicesW", side_effect=enumerate_devices
        ):
            gpus = self.adapter._collect_gpus()

        self.assertEqual(len(gpus), 2)
        self.assertEqual([gpu.model for gpu in gpus], [rows[0][0], rows[2][0]])

    def test_gpu_enumeration_uses_model_fallback_when_pnp_id_is_missing(self):
        from nativerelay.hardware.platform import windows

        rows = [
            ("Intel(R) HD Graphics Family", ""),
            ("Intel(R) HD Graphics Family", ""),
        ]

        def enumerate_devices(_device, index, display_ptr, _flags):
            if index >= len(rows):
                return 0
            display = ctypes.cast(
                display_ptr, ctypes.POINTER(windows._DISPLAY_DEVICEW)
            ).contents
            display.DeviceString = rows[index][0]
            display.DeviceID = rows[index][1]
            return 1

        with patch.object(
            windows.user32, "EnumDisplayDevicesW", side_effect=enumerate_devices
        ):
            gpus = self.adapter._collect_gpus()

        self.assertEqual(len(gpus), 1)

    def test_native_ip_helper_row_matches_windows_sdk_layout(self):
        from nativerelay.hardware.platform.windows import _MIB_IF_ROW2

        field_names = [name for name, *_ in _MIB_IF_ROW2._fields_]
        status_fields = field_names[
            field_names.index("InterfaceAndOperStatusFlags"):
            field_names.index("XmitLinkSpeed")
        ]
        self.assertEqual(status_fields, [
            "InterfaceAndOperStatusFlags",
            "OperStatus",
            "AdminStatus",
            "MediaConnectState",
            "NetworkGuid",
            "ConnectionType",
        ])

    def test_native_ip_helper_network_counter_path(self):
        first = self.adapter._collect_network_io()
        time.sleep(0.15)
        second = self.adapter._collect_network_io()
        self.assertEqual(len(first), 2)
        self.assertEqual(len(second), 2)
        self.assertTrue(any(value is not None for value in second), second)
        for value in second:
            self.assertTrue(value is None or value >= 0)

    def test_native_pdh_disk_counter_when_provider_exists(self):
        if not self.adapter._disk_counter.available:
            self.skipTest("FileSystem Disk Activity PDH counters are unavailable")
        counter = self.adapter._disk_counter
        counter.sample()  # baseline
        time.sleep(1.1)
        rates = counter.sample()
        if not counter.available:
            self.skipTest("PDH counter was registered but this runner did not provide valid samples")
        self.assertTrue(any(value is not None for value in rates), rates)
        for value in rates:
            self.assertTrue(value is None or value >= 0)


@unittest.skipUnless(platform.system() == "Windows", "live collector test requires Windows 10/11")
class WindowsCollectorIntegrationTests(unittest.TestCase):
    def test_process_and_recursive_file_notifications(self):
        with tempfile.TemporaryDirectory(prefix="nativerelay-win-") as temp:
            scope = Path(temp)
            child_code = "import time; time.sleep(0.5)"
            collector = WindowsCollector(temp)
            stream = EventStream(capacity=4096)
            collector.start(stream)
            child = None
            try:
                status = collector.status
                self.assertIn(status["filesystem"], {
                    CollectorStatus.AVAILABLE.value, CollectorStatus.DEGRADED.value,
                }, status)
                self.assertIn(status["process"], {
                    CollectorStatus.AVAILABLE.value, CollectorStatus.DEGRADED.value,
                }, status)

                nested = scope / "nested"
                nested.mkdir()
                target = nested / "created.txt"
                target.write_text("native relay", encoding="utf-8")
                target.write_text("updated", encoding="utf-8")
                renamed = nested / "renamed.txt"
                target.rename(renamed)
                renamed.unlink()

                child = subprocess.Popen([sys.executable, "-c", child_code])
                deadline = time.monotonic() + 15
                observed = set()
                while time.monotonic() < deadline:
                    try:
                        event = stream.receive(timeout=min(0.5, max(0, deadline - time.monotonic())))
                    except TimeoutError:
                        continue
                    if event.type == EventType.PROCESS_STARTED and event.process.pid == child.pid:
                        observed.add(EventType.PROCESS_STARTED)
                    if event.type == EventType.PROCESS_EXITED and event.process.pid == child.pid:
                        observed.add(EventType.PROCESS_EXITED)
                    if event.type == EventType.FILE_CREATED and event.resource.path.endswith("created.txt"):
                        observed.add(EventType.FILE_CREATED)
                    if event.type == EventType.FILE_MODIFIED and event.resource.path.endswith("created.txt"):
                        observed.add(EventType.FILE_MODIFIED)
                        if event.metadata.get("observedBy") == "kernel_etw":
                            self.assertEqual(event.process.pid, os.getpid())
                        else:
                            self.assertEqual(event.process.pid, 0)
                    if event.type == EventType.FILE_RENAMED:
                        observed.add(EventType.FILE_RENAMED)
                    if event.type == EventType.FILE_DELETED and event.resource.path.endswith("renamed.txt"):
                        observed.add(EventType.FILE_DELETED)
                    file_events = {
                        EventType.FILE_CREATED, EventType.FILE_MODIFIED,
                        EventType.FILE_RENAMED, EventType.FILE_DELETED,
                    }
                    expected = file_events | {
                        EventType.PROCESS_STARTED, EventType.PROCESS_EXITED,
                    }
                    if expected.issubset(observed):
                        break
                child.wait(timeout=3)
                expected = {
                    EventType.FILE_CREATED, EventType.FILE_MODIFIED,
                    EventType.FILE_RENAMED, EventType.FILE_DELETED,
                    EventType.PROCESS_STARTED, EventType.PROCESS_EXITED,
                }
                self.assertTrue(
                    expected.issubset(observed),
                    f"missing {expected - observed}; collector status: {collector.status}",
                )
            finally:
                if child is not None and child.poll() is None:
                    child.terminate()
                    child.wait(timeout=3)
                collector.stop()

    def test_kernel_file_etw_live_actor_pid_when_provider_is_available(self):
        with tempfile.TemporaryDirectory(prefix="nativerelay-etw-") as temp:
            collector = WindowsCollector(temp)
            stream = EventStream(capacity=2048)
            collector.start(stream)
            try:
                if collector.status.get("file_attribution") != "kernel_etw":
                    self.skipTest(
                        "Kernel-File ETW unavailable on this runner: "
                        + "; ".join(collector.status["errors"])
                    )
                target = Path(temp) / "etw-attribution.txt"

                # Exercise native Win32 file operations explicitly so this
                # integration test does not depend on Python buffering.
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                create_file = kernel32.CreateFileW
                create_file.argtypes = [
                    ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                    ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                    ctypes.c_void_p,
                ]
                create_file.restype = ctypes.c_void_p
                write_file = kernel32.WriteFile
                write_file.argtypes = [
                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
                    ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
                ]
                write_file.restype = ctypes.c_int
                set_file_pointer = kernel32.SetFilePointerEx
                set_file_pointer.argtypes = [
                    ctypes.c_void_p, ctypes.c_longlong,
                    ctypes.POINTER(ctypes.c_longlong), ctypes.c_uint32,
                ]
                set_file_pointer.restype = ctypes.c_int
                flush_file = kernel32.FlushFileBuffers
                flush_file.argtypes = [ctypes.c_void_p]
                flush_file.restype = ctypes.c_int
                close_handle = kernel32.CloseHandle
                close_handle.argtypes = [ctypes.c_void_p]
                close_handle.restype = ctypes.c_int

                handle = create_file(
                    str(target), 0x40000000, 0x00000007, None, 2,
                    0x00000080, None,
                )
                invalid_handle = ctypes.c_void_p(-1).value
                self.assertNotIn(
                    handle, (None, invalid_handle),
                    f"CreateFileW failed: {ctypes.get_last_error()}",
                )
                try:
                    for index, payload in enumerate((b"first", b"second")):
                        if index:
                            self.assertTrue(
                                set_file_pointer(handle, 0, None, 0),
                                f"SetFilePointerEx failed: {ctypes.get_last_error()}",
                            )
                        buffer = ctypes.create_string_buffer(payload)
                        written = ctypes.c_uint32()
                        self.assertTrue(
                            write_file(handle, buffer, len(payload),
                                       ctypes.byref(written), None),
                            f"WriteFile failed: {ctypes.get_last_error()}",
                        )
                        self.assertEqual(written.value, len(payload))
                    self.assertTrue(
                        flush_file(handle),
                        f"FlushFileBuffers failed: {ctypes.get_last_error()}",
                    )
                finally:
                    close_handle(handle)

                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    try:
                        event = stream.receive(timeout=min(0.5, deadline - time.monotonic()))
                    except TimeoutError:
                        continue
                    if (event.type == EventType.FILE_MODIFIED
                            and event.resource.path.endswith("etw-attribution.txt")
                            and event.metadata.get("observedBy") == "kernel_etw"):
                        self.assertEqual(event.process.pid, os.getpid())
                        return
                status = collector.status
                etw_stats = status.get("etw_stats", {})
                scoped_names = etw_stats.get("scope_name_events") or {}
                scoped_writes = etw_stats.get("scope_write_events") or {}
                if (os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
                        and not scoped_names and not scoped_writes):
                    self.skipTest(
                        "GitHub-hosted Windows runner started Kernel-File ETW and "
                        "received system events, but exposed no ETW name/create/write "
                        "events for this test's scoped file. Live actor attribution "
                        "must be verified on a physical Windows host; deterministic "
                        f"decoder/correlation tests remain enforced. ETW stats={etw_stats}"
                    )
                self.fail(
                    "ETW write event not observed for native Win32 WriteFile despite "
                    "scoped ETW activity; "
                    f"target={target}; status={status}"
                )
            finally:
                collector.stop()



if __name__ == "__main__":
    unittest.main()



@unittest.skipUnless(platform.system() == "Windows", "Windows PDH counters require Windows")
def test_windows_gpu_counter_aggregates_process_scoped_engine_instances():
    from nativerelay.hardware.platform.windows import _WindowsGpuCounter
    values = [
        ("pid_1_luid_0x00000000_0x00012345_phys_0_eng_0", 25.0),
        ("pid_2_luid_0x00000000_0x00012345_phys_0_eng_0", 30.0),
        ("pid_1_luid_0x00000000_0x00012345_phys_0_eng_1", 40.0),
    ]
    assert _WindowsGpuCounter._aggregate(values) == 55.0





@unittest.skipUnless(platform.system() == "Windows", "Windows PDH counters require Windows")
class WindowsGpuCounterTests(unittest.TestCase):
    def test_aggregates_process_scoped_engine_instances(self):
        from nativerelay.hardware.platform.windows import _WindowsGpuCounter
        values = [
            ("pid_1_luid_0x00000000_0x00012345_phys_0_eng_0", 25.0),
            ("pid_2_luid_0x00000000_0x00012345_phys_0_eng_0", 30.0),
            ("pid_1_luid_0x00000000_0x00012345_phys_0_eng_1", 40.0),
        ]
        self.assertEqual(_WindowsGpuCounter._aggregate(values), 55.0)

    def test_clamps_engine_aggregation(self):
        from nativerelay.hardware.platform.windows import _WindowsGpuCounter
        values = [
            ("pid_1_luid_0x00000000_0x00012345_phys_0_eng_0", 70.0),
            ("pid_2_luid_0x00000000_0x00012345_phys_0_eng_0", 60.0),
        ]
        self.assertEqual(_WindowsGpuCounter._aggregate(values), 100.0)
