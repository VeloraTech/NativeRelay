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

    snapshot = adapter.get_resource_snapshot()

    assert snapshot.cpu_usage_percent == 25.0
    assert snapshot.memory_usage_bytes == 750
    assert snapshot.metric_availability["cpu_usage_percent"] == Availability.AVAILABLE
    assert snapshot.metric_availability["disk_read_bytes_per_sec"] == Availability.UNSUPPORTED
    assert snapshot.metric_availability["network_recv_bytes_per_sec"] == Availability.UNSUPPORTED
    assert snapshot.metric_availability["temperature_celsius"] == Availability.UNSUPPORTED
