import json
import unittest
from types import SimpleNamespace

from nativerelay.capabilities import (
    CapabilityDescriptor,
    CapabilityKind,
    build_capability_report,
)
from nativerelay.hardware import (
    Availability, CollectionMetadata, CpuInfo, CpuVendor, HardwareProfile,
    MemoryInfo, OsInfo, PowerInfo, PowerSource, ResourceSnapshot,
)
from nativerelay.model import Capability, CollectorStatus, EventType


class CapabilityReportTests(unittest.TestCase):
    def setUp(self):
        self.profile = HardwareProfile(
            metadata=CollectionMetadata(platform="windows"),
            os=OsInfo(name="Windows", version="11", architecture="x86_64"),
            cpu=CpuInfo(vendor=CpuVendor.INTEL, brand="Test CPU", logical_count=8),
            memory=MemoryInfo(total_bytes=16_000, available_bytes=8_000, usage_percent=50),
            power=PowerInfo(source=PowerSource.AC, ac_present=True),
        )
        self.snapshot = ResourceSnapshot(
            cpu_usage_percent=25.0, memory_usage_bytes=8_000,
            memory_usage_percent=50.0,
        )

    def test_combines_event_and_information_capabilities(self):
        collector = SimpleNamespace(
            name="test-collector",
            capabilities=(Capability(
                EventType.PROCESS_STARTED, CollectorStatus.AVAILABLE,
                "kernel notifications active", "host", "PID",
            ),),
        )
        report = build_capability_report(
            collector=collector, hardware_profile=self.profile,
            resource_snapshot=self.snapshot,
        )
        data = json.loads(report.to_json())
        self.assertEqual(data["record_type"], "nativerelay.capabilities")
        process = next(item for item in data["capabilities"] if item["name"] == "process.started")
        cpu = next(item for item in data["capabilities"] if item["name"] == "hardware.cpu")
        cpu_usage = next(item for item in data["capabilities"] if item["name"] == "resources.cpu_usage")
        self.assertEqual(process["kind"], CapabilityKind.EVENT.value)
        self.assertEqual(process["status"], "available")
        self.assertEqual(cpu["kind"], CapabilityKind.SNAPSHOT.value)
        self.assertEqual(cpu["status"], "available")
        self.assertEqual(cpu_usage["status"], "available")

    def test_missing_dynamic_metric_is_not_reported_as_available(self):
        snapshot = ResourceSnapshot(cpu_usage_percent=None)
        report = build_capability_report(
            hardware_profile=self.profile, resource_snapshot=snapshot
        )
        cpu_usage = next(item for item in report.to_dict()["capabilities"]
                         if item["name"] == "resources.cpu_usage")
        self.assertEqual(cpu_usage["status"], "unavailable")

    def test_descriptor_rejects_unknown_status(self):
        with self.assertRaises(ValueError):
            CapabilityDescriptor("hardware.cpu", "hardware", CapabilityKind.SNAPSHOT,
                                 "maybe", "not a valid state")


if __name__ == "__main__":
    unittest.main()
