"""Regression tests for the macOS hardware adapter's portable parsing paths."""
from types import SimpleNamespace

from nativerelay.hardware.models import (
    Availability,
    MemoryInfo,
    PowerInfo,
    PowerSource,
)
from nativerelay.hardware.platform import darwin


def test_vm_stat_uses_reported_page_size(monkeypatch):
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter,
        "_sysctl",
        lambda name: str(16 * 1024 * 1024 * 1024) if name == "hw.memsize" else None,
    )
    monkeypatch.setattr(
        darwin.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=(
                "Mach Virtual Memory Statistics: (page size of 16384 bytes)\n"
                "Pages free: 100.\n"
                "Pages inactive: 200.\n"
                "Pages speculative: 50.\n"
            ),
        ),
    )

    memory = adapter._collect_memory()

    assert memory.total_bytes == 16 * 1024 * 1024 * 1024
    assert memory.available_bytes == 350 * 16384
    assert memory.usage_percent is not None


def test_vm_stat_without_page_size_does_not_guess(monkeypatch):
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter,
        "_sysctl",
        lambda name: str(8 * 1024 * 1024 * 1024) if name == "hw.memsize" else None,
    )
    monkeypatch.setattr(
        darwin.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout="Pages free: 100.\nPages inactive: 200.\n",
        ),
    )

    memory = adapter._collect_memory()

    assert memory.total_bytes == 8 * 1024 * 1024 * 1024
    assert memory.available_bytes is None
    assert memory.usage_percent is None


def test_apple_cpu_vendor_is_not_collapsed_to_generic_arm():
    assert darwin.DarwinHardwareAdapter._map_cpu_vendor("Apple") == darwin.CpuVendor.APPLE


def test_resource_snapshot_reports_unsupported_metrics_explicitly(monkeypatch):
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter,
        "_collect_memory",
        lambda: MemoryInfo(total_bytes=1000, available_bytes=250, usage_percent=75.0),
    )
    monkeypatch.setattr(
        adapter,
        "_collect_power",
        lambda: PowerInfo(source=PowerSource.UNKNOWN, availability=Availability.UNAVAILABLE),
    )
    monkeypatch.setattr(adapter, "_collect_cpu_usage", lambda: 25.0)
    monkeypatch.setattr(adapter, "_collect_disk_io", lambda: (None, None))
    monkeypatch.setattr(adapter, "_collect_network_io", lambda: (None, None))

    snapshot = adapter.get_resource_snapshot()

    assert snapshot.cpu_usage_percent == 25.0
    assert snapshot.memory_usage_bytes == 750
    assert snapshot.metric_availability["cpu_usage_percent"] == Availability.AVAILABLE
    assert snapshot.metric_availability["disk_read_bytes_per_sec"] == Availability.UNAVAILABLE
    assert snapshot.metric_availability["network_recv_bytes_per_sec"] == Availability.UNAVAILABLE
    assert snapshot.metric_availability["temperature_celsius"] == Availability.UNSUPPORTED

import plistlib


def test_network_counter_parser_deduplicates_interface_address_rows():
    output = """Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
en0 1500 link#4 aa:bb 10 0 1000 20 0 2000 0
en0 1500 192.0.2/24 192.0.2.4 10 0 1000 20 0 2000 0
lo0 16384 loop localhost 100 0 9000 100 0 9000 0
utun4 1380 link#8 - 5 0 800 5 0 700 0
en1 1500 link#5 cc:dd 1 0 300 2 0 400 0
"""
    assert darwin.DarwinHardwareAdapter._parse_network_counters(output) == (1300, 2400)


def test_disk_counter_collection_sums_ioreg_statistics(monkeypatch):
    payload = [{
        "Statistics": {"Bytes (Read)": 1000, "Bytes (Write)": 2000},
    }, {
        "Statistics": {"Bytes (Read)": 300, "Bytes (Write)": 400},
    }]
    monkeypatch.setattr(
        darwin.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=plistlib.dumps(payload).decode("utf-8")
        ),
    )
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(adapter._disk_sampler, "sample", lambda read, write: (read, write))

    assert adapter._collect_disk_io() == (1300, 2400)


def test_disk_counter_collection_reports_unavailable_when_registry_has_no_counters(monkeypatch):
    monkeypatch.setattr(
        darwin.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout=plistlib.dumps([{"BSD Name": "disk0"}]).decode("utf-8")
        ),
    )
    adapter = darwin.DarwinHardwareAdapter()
    assert adapter._collect_disk_io() == (None, None)


def test_vram_parser_respects_explicit_units():
    parse = darwin.DarwinHardwareAdapter._parse_vram
    assert parse("8 GB") == 8 * 1000**3
    assert parse("1536 MiB") == 1536 * 1024**2
    assert parse("8") is None


def test_gpu_discovery_uses_vendor_and_model_fields(monkeypatch):
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter,
        "_system_profiler",
        lambda datatype: [{
            "_items": [{
                "_name": "Apple M3",
                "sppci_model": "Apple M3",
                "sppci_vendor": "sppci_vendor_Apple",
                "spdisplays_vram": "8 GB",
            }]
        }],
    )
    devices = adapter._collect_gpus()
    assert len(devices) == 1
    assert devices[0].vendor == darwin.GpuVendor.APPLE
    assert devices[0].model == "Apple M3"
    assert devices[0].vram_bytes == 8 * 1000**3


def test_display_discovery_reads_nested_active_display_records(monkeypatch):
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter,
        "_system_profiler",
        lambda datatype: [{
            "_items": [{
                "spdisplays_ndrvs": [{
                    "_name": "Built-in Liquid Retina Display",
                    "spdisplays_displayID": "12345",
                    "spdisplays_display_type": "spdisplays_builtin",
                    "spdisplays_pixels": "2560 x 1664",
                    "spdisplays_refresh_rate": "60 Hz",
                    "spdisplays_online": "spdisplays_yes",
                }, {
                    "_name": "External Monitor",
                    "spdisplays_displayID": "67890",
                    "spdisplays_connection_type": "spdisplays_displayport",
                    "spdisplays_resolution": "1920 x 1080",
                    "spdisplays_refresh_rate": "144 Hz",
                }]
            }]
        }],
    )
    displays = adapter._collect_displays()
    assert len(displays) == 2
    assert displays[0].type == darwin.DisplayType.BUILTIN
    assert (displays[0].width_px, displays[0].height_px) == (2560, 1664)
    assert displays[1].type == darwin.DisplayType.EXTERNAL
    assert displays[1].refresh_rate_hz == 144.0


def test_storage_discovery_uses_diskutil_metadata(monkeypatch):
    listing = {"WholeDisks": ["disk0", "disk2"]}
    info = {
        "disk0": {
            "DeviceIdentifier": "disk0", "TotalSize": 512000,
            "MediaName": "APPLE SSD", "BusProtocol": "Apple Fabric",
            "SolidState": True, "DeviceLocation": "Internal",
        },
        "disk2": {
            "DeviceIdentifier": "disk2", "TotalSize": 1000000,
            "MediaName": "USB External", "BusProtocol": "USB",
            "SolidState": True, "DeviceLocation": "External",
        },
    }
    def fake_run(args, **kwargs):
        if args[1:3] == ["list", "-plist"]:
            payload = listing
        else:
            payload = info[args[-1]]
        return SimpleNamespace(returncode=0, stdout=plistlib.dumps(payload).decode("utf-8"))
    monkeypatch.setattr(darwin.subprocess, "run", fake_run)

    devices = darwin.DarwinHardwareAdapter()._collect_storage()
    assert len(devices) == 2
    assert devices[0].type == darwin.StorageType.SSD
    assert devices[1].type == darwin.StorageType.USB
    assert devices[1].size_bytes == 1000000


def test_resource_snapshot_includes_disk_and_network_rates(monkeypatch):
    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter, "_collect_memory",
        lambda: MemoryInfo(total_bytes=1000, available_bytes=400, usage_percent=60.0),
    )
    monkeypatch.setattr(
        adapter, "_collect_power",
        lambda: PowerInfo(source=PowerSource.UNKNOWN, availability=Availability.UNAVAILABLE),
    )
    monkeypatch.setattr(adapter, "_collect_cpu_usage", lambda: 10.0)
    monkeypatch.setattr(adapter, "_collect_disk_io", lambda: (120.5, 45.25))
    monkeypatch.setattr(adapter, "_collect_network_io", lambda: (800.0, 300.0))

    snapshot = adapter.get_resource_snapshot()

    assert snapshot.disk_read_bytes_per_sec == 120.5
    assert snapshot.disk_write_bytes_per_sec == 45.25
    assert snapshot.network_recv_bytes_per_sec == 800.0
    assert snapshot.network_sent_bytes_per_sec == 300.0
    assert snapshot.metric_availability["disk_read_bytes_per_sec"] == Availability.AVAILABLE
    assert snapshot.metric_availability["network_sent_bytes_per_sec"] == Availability.AVAILABLE


def test_batteryless_mac_is_not_reported_as_a_battery(monkeypatch):
    monkeypatch.setattr(
        darwin.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="Now drawing from 'AC Power'\nNo batteries available.\n"
        ),
    )
    power = darwin.DarwinHardwareAdapter()._collect_power()
    assert power.ac_present is True
    assert power.battery is not None
    assert power.battery.present is False
    assert power.battery.availability == Availability.NOT_APPLICABLE



def test_apple_thermal_state_mapping():
    state = darwin.DarwinHardwareAdapter._map_thermal_state
    assert state(0).value == "nominal"
    assert state(1).value == "fair"
    assert state(2).value == "serious"
    assert state(3).value == "critical"
    assert state(99).value == "unknown"


def test_thermal_profile_reports_system_pressure_without_fabricating_temperature(monkeypatch):
    from nativerelay.hardware.models import ThermalState

    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(adapter, "_collect_thermal_state", lambda: ThermalState.FAIR)

    zones = adapter._collect_thermal()

    assert len(zones) == 1
    assert zones[0].id == "system"
    assert zones[0].state == ThermalState.FAIR
    assert zones[0].temperature_celsius is None
    assert zones[0].availability == Availability.AVAILABLE


def test_resource_snapshot_exposes_thermal_pressure_and_explicit_gpu_limit(monkeypatch):
    from nativerelay.hardware.models import ThermalState

    adapter = darwin.DarwinHardwareAdapter()
    monkeypatch.setattr(
        adapter, "_collect_memory",
        lambda: MemoryInfo(total_bytes=1000, available_bytes=400, usage_percent=60.0),
    )
    monkeypatch.setattr(
        adapter, "_collect_power",
        lambda: PowerInfo(source=PowerSource.UNKNOWN, availability=Availability.UNAVAILABLE),
    )
    monkeypatch.setattr(adapter, "_collect_cpu_usage", lambda: 10.0)
    monkeypatch.setattr(adapter, "_collect_disk_io", lambda: (None, None))
    monkeypatch.setattr(adapter, "_collect_network_io", lambda: (None, None))
    monkeypatch.setattr(adapter, "_collect_thermal_state", lambda: ThermalState.SERIOUS)

    snapshot = adapter.get_resource_snapshot()

    assert snapshot.thermal_state == ThermalState.SERIOUS
    assert snapshot.metric_availability["thermal_state"] == Availability.AVAILABLE
    assert snapshot.temperature_celsius is None
    assert snapshot.metric_availability["temperature_celsius"] == Availability.UNSUPPORTED
    assert snapshot.gpu_utilization_percent is None
    assert snapshot.metric_availability["gpu_utilization_percent"] == Availability.UNSUPPORTED
