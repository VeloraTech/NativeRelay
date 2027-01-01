"""Linux hardware adapter for the NativeRelay hardware contract.

Uses only the Python standard library (ctypes, platform, subprocess). No
third-party dependencies. Admin is not required for ordinary fields.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import re
import subprocess
import shutil
import time
from ctypes import util
from ...metrics import (CpuUsageSampler, DiskIoSampler, NetworkIoSampler,
                        parse_linux_diskstats, parse_linux_network_dev)

from ..models import (
    Availability,
    BatteryInfo,
    CpuInfo,
    CpuVendor,
    DisplayInfo,
    DisplayType,
    GpuDevice,
    GpuVendor,
    HardwareProfile,
    MemoryInfo,
    OsInfo,
    PowerInfo,
    PowerSource,
    StorageDevice,
    StorageType,
    ThermalZone,
)
from .base import HardwareAdapter

libc = ctypes.CDLL(util.find_library("c") or "libc.so.6", use_errno=True)


class _SYSINFO(ctypes.Structure):
    _fields_ = [
        ("uptime", ctypes.c_long),
        ("loads", ctypes.c_ulong * 3),
        ("totalram", ctypes.c_ulonglong),
        ("freeram", ctypes.c_ulonglong),
        ("sharedram", ctypes.c_ulonglong),
        ("bufferram", ctypes.c_ulonglong),
        ("totalswap", ctypes.c_ulonglong),
        ("freeswap", ctypes.c_ulonglong),
        ("procs", ctypes.c_ushort),
        ("pad", ctypes.c_ushort),
        ("totalhigh", ctypes.c_ulonglong),
        ("freehigh", ctypes.c_ulonglong),
        ("mem_unit", ctypes.c_uint),
        ("_f", ctypes.c_char * 20),
    ]


class LinuxHardwareAdapter(HardwareAdapter):
    platform = "linux"

    def __init__(self):
        self._cpu_sampler = CpuUsageSampler()
        self._disk_sampler = DiskIoSampler()
        self._network_sampler = NetworkIoSampler()
        self._gpu_engine_previous: dict[tuple[str, str], int] = {}
        self._gpu_sample_time_ns: int | None = None

    def get_hardware_profile(self) -> HardwareProfile:
        os_info = self._collect_os()
        cpu = self._collect_cpu()
        memory = self._collect_memory()
        gpus = self._collect_gpus()
        power = self._collect_power()
        thermal = self._collect_thermal()
        storage = self._collect_storage()
        displays = self._collect_displays()

        return HardwareProfile(
            metadata=self._metadata(),
            os=os_info,
            cpu=cpu,
            memory=memory,
            gpus=gpus,
            power=power,
            thermal=thermal,
            storage=storage,
            displays=displays,
        )

    def get_resource_snapshot(self):
        from ..models import ResourceSnapshot

        memory = self._collect_memory()
        power = self._collect_power()
        cpu_usage = self._collect_cpu_usage()
        disk_read, disk_write = self._collect_disk_io()
        network_recv, network_sent = self._collect_network_io()
        gpu_utilization = self._collect_gpu_utilization()
        thermal = self._collect_thermal()
        temperature = max(
            (zone.temperature_celsius for zone in thermal
             if zone.temperature_celsius is not None
             and zone.availability == Availability.AVAILABLE),
            default=None,
        )
        memory_used = (memory.total_bytes - memory.available_bytes
                       if memory.available_bytes is not None and memory.total_bytes >= memory.available_bytes
                       else None)
        battery_charge = power.battery.charge_percent if power and power.battery else None
        battery_charging = power.battery.charging if power and power.battery else None
        metric_availability = {
            "cpu_usage_percent": (
                Availability.AVAILABLE if cpu_usage is not None else
                Availability.INITIALIZING if self._cpu_sampler.has_baseline else
                Availability.UNAVAILABLE
            ),
            "disk_read_bytes_per_sec": (
                Availability.AVAILABLE if disk_read is not None else
                Availability.INITIALIZING if self._disk_sampler.has_baseline else
                Availability.UNAVAILABLE
            ),
            "disk_write_bytes_per_sec": (
                Availability.AVAILABLE if disk_write is not None else
                Availability.INITIALIZING if self._disk_sampler.has_baseline else
                Availability.UNAVAILABLE
            ),
            "network_recv_bytes_per_sec": (
                Availability.AVAILABLE if network_recv is not None else
                Availability.INITIALIZING if self._network_sampler.has_baseline else
                Availability.UNAVAILABLE
            ),
            "network_sent_bytes_per_sec": (
                Availability.AVAILABLE if network_sent is not None else
                Availability.INITIALIZING if self._network_sampler.has_baseline else
                Availability.UNAVAILABLE
            ),
            "battery_charge_percent": (
                Availability.AVAILABLE if battery_charge is not None else
                Availability.NOT_APPLICABLE if not power.battery or not getattr(power.battery, "present", True) else
                Availability.UNAVAILABLE
            ),
            "battery_charging": (
                Availability.AVAILABLE if battery_charging is not None else
                Availability.NOT_APPLICABLE if not power.battery or not getattr(power.battery, "present", True) else
                Availability.UNAVAILABLE
            ),
            "temperature_celsius": (
                Availability.AVAILABLE if temperature is not None else
                Availability.UNSUPPORTED if not thermal else
                Availability.UNAVAILABLE
            ),
            "gpu_utilization_percent": (
                Availability.AVAILABLE if gpu_utilization is not None else
                Availability.UNAVAILABLE
            ),
        }
        snapshot_availability = (
            Availability.AVAILABLE if any(
                value is not None for value in (
                    cpu_usage, memory_used, memory.usage_percent,
                    battery_charge, battery_charging, disk_read, disk_write,
                    network_recv, network_sent, temperature, gpu_utilization,
                )
            ) else Availability.INITIALIZING if any(
                status == Availability.INITIALIZING
                for status in metric_availability.values()
            ) else Availability.UNAVAILABLE
        )
        return ResourceSnapshot(
            cpu_usage_percent=cpu_usage,
            memory_usage_bytes=memory_used,
            memory_usage_percent=memory.usage_percent,
            disk_read_bytes_per_sec=disk_read,
            disk_write_bytes_per_sec=disk_write,
            network_sent_bytes_per_sec=network_sent,
            network_recv_bytes_per_sec=network_recv,
            battery_charge_percent=battery_charge,
            battery_charging=battery_charging,
            temperature_celsius=temperature,
            gpu_utilization_percent=gpu_utilization,
            availability=snapshot_availability,
            metric_availability=metric_availability,
        )

    def _collect_gpu_utilization(self) -> float | None:
        """Read AMD/Intel DRM counters and optional NVIDIA utilization.

        Intel engine counters are cumulative nanoseconds; the first sample
        establishes a baseline. Return the busiest engine/device, not a sum.
        """
        now_ns = time.monotonic_ns()
        samples = []
        next_previous = {}
        try:
            cards = sorted(name for name in os.listdir("/sys/class/drm")
                           if re.fullmatch(r"card[0-9]+", name))
        except OSError:
            cards = []
        elapsed = now_ns - self._gpu_sample_time_ns if self._gpu_sample_time_ns is not None else 0
        for card in cards:
            device = os.path.join("/sys/class/drm", card, "device")
            direct = self._read_first_line(os.path.join(device, "gpu_busy_percent"))
            if direct is not None:
                try:
                    value = float(direct)
                    if 0 <= value <= 100:
                        samples.append(value)
                except ValueError:
                    pass
            engine_root = os.path.join(device, "engine")
            try:
                engines = sorted(os.listdir(engine_root))
            except OSError:
                engines = []
            for engine in engines:
                key = (card, engine)
                raw = self._read_first_line(os.path.join(engine_root, engine, "busy"))
                if raw is None:
                    continue
                try:
                    current = int(raw)
                except ValueError:
                    continue
                next_previous[key] = current
                previous = self._gpu_engine_previous.get(key)
                if previous is not None and elapsed > 0 and current >= previous:
                    percent = (current - previous) / elapsed * 100.0
                    if 0 <= percent <= 100:
                        samples.append(percent)
        self._gpu_engine_previous = next_previous
        self._gpu_sample_time_ns = now_ns
        if samples:
            return round(max(samples), 2)
        nvidia_smi = shutil.which("nvidia-smi")
        if nvidia_smi:
            try:
                result = subprocess.run(
                    [nvidia_smi, "--query-gpu=utilization.gpu",
                     "--format=csv,noheader,nounits"],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=3, check=False,
                    env={"PATH": os.path.dirname(nvidia_smi), "LC_ALL": "C"})
                values = []
                if result.returncode == 0:
                    for line in result.stdout.splitlines():
                        raw = line.strip().split()[0] if line.strip() else ""
                        if raw.isdigit() and 0 <= int(raw) <= 100:
                            values.append(float(raw))
                if values:
                    return round(max(values), 2)
            except (OSError, subprocess.SubprocessError, ValueError):
                pass
        return None

    def _collect_cpu_usage(self):
        """Sample aggregate CPU utilization from Linux cumulative CPU counters."""
        line = self._read_first_line("/proc/stat")
        if not line:
            self._cpu_sampler.reset()
            return None
        fields = line.split()
        if not fields or fields[0] != "cpu" or len(fields) < 5:
            self._cpu_sampler.reset()
            return None
        try:
            counters = [int(value) for value in fields[1:]]
        except ValueError:
            self._cpu_sampler.reset()
            return None
        # Linux guest/guest_nice counters are already included in user/nice.
        # Count the first eight aggregate fields to avoid double-counting them.
        total = sum(counters[:8])
        idle = counters[3] + (counters[4] if len(counters) > 4 else 0)
        return self._cpu_sampler.sample(total, idle)

    def _collect_disk_io(self):
        """Return aggregate whole-device disk throughput in bytes/second."""
        content = self._read_file("/proc/diskstats")
        if content is None:
            self._disk_sampler.reset()
            return None, None
        partitions = set()
        try:
            block_devices = os.listdir("/sys/class/block")
        except OSError:
            # Without sysfs partition metadata, summing diskstats could count
            # both a whole disk and its partitions. Prefer null to bad totals.
            self._disk_sampler.reset()
            return None, None
        for name in block_devices:
            marker = os.path.join("/sys/class/block", name, "partition")
            if self._read_first_line(marker) is not None:
                partitions.add(name)
        read_bytes, write_bytes = parse_linux_diskstats(content, partitions)
        return self._disk_sampler.sample(read_bytes, write_bytes)

    def _collect_network_io(self):
        """Return aggregate non-loopback network throughput in bytes/second."""
        content = self._read_file("/proc/net/dev")
        if content is None:
            self._network_sampler.reset()
            return None, None
        received, sent = parse_linux_network_dev(content)
        return self._network_sampler.sample(received, sent)

    def _metadata(self):
        from ..models import CollectionMetadata
        return CollectionMetadata(platform=self.platform)

    def _read_file(self, path: str) -> str | None:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except OSError:
            return None

    def _read_first_line(self, path: str) -> str | None:
        content = self._read_file(path)
        if content is None:
            return None
        return content.splitlines()[0] if content.strip() else None

    def _collect_os(self) -> OsInfo:
        name = self._read_first_line("/etc/os-release") or platform.system()
        # Parse PRETTY_NAME from os-release if present
        content = self._read_file("/etc/os-release") or ""
        pretty = None
        for line in content.splitlines():
            if line.startswith("PRETTY_NAME="):
                pretty = line.split("=", 1)[1].strip().strip('"')
                break
        if pretty:
            name = pretty
        version = platform.release()
        architecture = platform.machine().lower()
        return OsInfo(name=name, version=version, architecture=architecture,
                      availability=Availability.AVAILABLE)

    def _collect_cpu(self) -> CpuInfo:
        content = self._read_file("/proc/cpuinfo") or ""
        vendor_raw = ""
        brand = "unknown"
        logical_count = 0
        physical_count = None
        max_mhz = None
        for line in content.splitlines():
            if line.startswith("vendor_id"):
                vendor_raw = line.split(":", 1)[1].strip()
            elif line.startswith("model name"):
                brand = line.split(":", 1)[1].strip() or "unknown"
            elif line.startswith("processor"):
                logical_count += 1
            elif line.startswith("cpu cores") and physical_count is None:
                try:
                    physical_count = int(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
            elif line.startswith("cpu MHz") and max_mhz is None:
                try:
                    max_mhz = float(line.split(":", 1)[1].strip())
                except ValueError:
                    pass
        if logical_count == 0:
            logical_count = 1
        vendor = self._map_cpu_vendor(vendor_raw)
        return CpuInfo(
            vendor=vendor,
            brand=brand,
            logical_count=logical_count,
            physical_count=physical_count,
            max_frequency_mhz=max_mhz,
            availability=Availability.AVAILABLE,
        )

    @staticmethod
    def _map_cpu_vendor(raw: str) -> CpuVendor:
        lower = raw.lower()
        if "intel" in lower or "genuineintel" in lower:
            return CpuVendor.INTEL
        if "amd" in lower or "authenticamd" in lower:
            return CpuVendor.AMD
        if "arm" in lower:
            return CpuVendor.ARM
        if "apple" in lower:
            return CpuVendor.APPLE
        if "qualcomm" in lower:
            return CpuVendor.QUALCOMM
        if "nvidia" in lower:
            return CpuVendor.NVIDIA
        return CpuVendor.OTHER

    def _collect_memory(self) -> MemoryInfo:
        content = self._read_file("/proc/meminfo") or ""
        total_bytes = 0
        available_bytes = None
        for line in content.splitlines():
            if line.startswith("MemTotal:"):
                try:
                    total_bytes = int(line.split()[1]) * 1024
                except (IndexError, ValueError):
                    pass
            elif line.startswith("MemAvailable:"):
                try:
                    available_bytes = int(line.split()[1]) * 1024
                except (IndexError, ValueError):
                    pass
        usage_percent = None
        if total_bytes > 0 and available_bytes is not None:
            usage_percent = round(((total_bytes - available_bytes) / total_bytes) * 100, 2)
        return MemoryInfo(
            total_bytes=total_bytes,
            available_bytes=available_bytes,
            usage_percent=usage_percent,
            availability=Availability.AVAILABLE if total_bytes > 0 else Availability.UNAVAILABLE,
        )

    def _collect_gpus(self):
        """Read PCI display-controller identity from kernel sysfs first."""
        devices = []
        pci_root = "/sys/bus/pci/devices"
        try:
            entries = os.listdir(pci_root)
        except OSError:
            entries = []

        for entry in sorted(entries):
            device_path = os.path.join(pci_root, entry)
            class_code = self._read_first_line(os.path.join(device_path, "class")) or ""
            if not class_code.lower().startswith("0x03"):
                continue
            vendor_id = (self._read_first_line(os.path.join(device_path, "vendor")) or "").lower()
            device_id = (self._read_first_line(os.path.join(device_path, "device")) or "").lower()
            vendor = self._map_pci_gpu_vendor(vendor_id)
            model = self._pci_device_name(vendor_id, device_id)
            if not model:
                model = f"PCI display controller {device_id or 'unknown'}"
            driver_version = self._read_first_line(
                os.path.join(device_path, "driver", "module", "version")
            )
            devices.append(GpuDevice(
                vendor=vendor,
                model=model,
                vram_bytes=None,
                driver_version=driver_version,
                availability=Availability.AVAILABLE,
            ))

        if devices:
            return tuple(devices)

        # Optional pciutils fallback can provide friendlier names on systems
        # where kernel sysfs is restricted or unavailable.
        records = self._lspci()
        for rec in records:
            class_code = rec.get("class", "")
            if "VGA compatible controller" not in class_code and "3D controller" not in class_code:
                continue
            devices.append(GpuDevice(
                vendor=self._map_gpu_vendor(rec.get("vendor", "").lower()),
                model=rec.get("device", "unknown"),
                vram_bytes=None,
                driver_version=None,
                availability=Availability.AVAILABLE,
            ))
        return tuple(devices)

    @staticmethod
    def _map_pci_gpu_vendor(vendor_id: str) -> GpuVendor:
        vendor_id = vendor_id.removeprefix("0x").lower()
        return {
            "10de": GpuVendor.NVIDIA,
            "1002": GpuVendor.AMD,
            "1022": GpuVendor.AMD,
            "8086": GpuVendor.INTEL,
            "106b": GpuVendor.APPLE,
            "5143": GpuVendor.QUALCOMM,
            "13b5": GpuVendor.OTHER,
        }.get(vendor_id, GpuVendor.UNKNOWN)

    @staticmethod
    def _pci_device_name(vendor_id: str, device_id: str) -> str | None:
        """Resolve a friendly model from an optional system pci.ids database."""
        vendor_id = vendor_id.removeprefix("0x").lower()
        device_id = device_id.removeprefix("0x").lower()
        if len(vendor_id) != 4 or len(device_id) != 4:
            return None
        for database in (
            "/usr/share/misc/pci.ids",
            "/usr/share/hwdata/pci.ids",
            "/usr/share/pci.ids",
        ):
            active_vendor = False
            try:
                with open(database, "r", encoding="utf-8", errors="replace") as handle:
                    for line in handle:
                        if not line.strip() or line.startswith("#"):
                            continue
                        if not line[0].isspace():
                            fields = line.split(None, 1)
                            active_vendor = bool(fields and fields[0].lower() == vendor_id)
                        elif active_vendor and line.startswith("\t") and not line.startswith("\t\t"):
                            fields = line.strip().split(None, 1)
                            if len(fields) == 2 and fields[0].lower() == device_id:
                                return fields[1].strip()
            except OSError:
                continue
        return None

    def _lspci(self):
        try:
            result = subprocess.run(["lspci", "-mm"], capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError):
            return []
        if result.returncode != 0:
            return []
        devices = []
        for line in result.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            devices.append({
                "slot": parts[0],
                "vendor": parts[1],
                "device": parts[2],
                "class": parts[4] if len(parts) > 4 else "",
            })
        return devices

    @staticmethod
    def _map_gpu_vendor(raw: str) -> GpuVendor:
        if "nvidia" in raw:
            return GpuVendor.NVIDIA
        if "amd" in raw or "ati" in raw:
            return GpuVendor.AMD
        if "intel" in raw:
            return GpuVendor.INTEL
        if "apple" in raw:
            return GpuVendor.APPLE
        if "qualcomm" in raw:
            return GpuVendor.QUALCOMM
        return GpuVendor.OTHER

    def _collect_power(self) -> PowerInfo:
        # Read AC adapter and battery from sysfs (class/power_supply)
        ac_present = None
        battery = None
        try:
            ps_dir = "/sys/class/power_supply"
            entries = os.listdir(ps_dir)
        except OSError:
            entries = []
        for entry in entries:
            entry_path = os.path.join(ps_dir, entry)
            type_file = os.path.join(entry_path, "type")
            type_val = self._read_first_line(type_file)
            if type_val == "Mains":
                ac_file = os.path.join(entry_path, "online")
                ac_val = self._read_first_line(ac_file)
                ac_present = (ac_val == "1") if ac_val is not None else None
            elif type_val == "Battery":
                charge_file = os.path.join(entry_path, "charge_now")
                energy_file = os.path.join(entry_path, "energy_now")
                full_file = os.path.join(entry_path, "charge_full")
                full_energy_file = os.path.join(entry_path, "energy_full")
                voltage_file = os.path.join(entry_path, "voltage_now")
                status_file = os.path.join(entry_path, "status")
                capacity_file = os.path.join(entry_path, "capacity")

                charge_now = self._read_int(charge_file)
                energy_now = self._read_int(energy_file)
                charge_full = self._read_int(full_file)
                energy_full = self._read_int(full_energy_file)
                voltage = self._read_int(voltage_file)
                status = self._read_first_line(status_file)
                capacity = self._read_int(capacity_file)

                charging = None
                if status:
                    charging = status.strip().lower() in ("charging",)

                charge_pct = None
                if capacity is not None:
                    charge_pct = float(capacity)
                elif charge_now is not None and charge_full:
                    charge_pct = round((charge_now / charge_full) * 100, 2)
                elif energy_now is not None and energy_full:
                    charge_pct = round((energy_now / energy_full) * 100, 2)

                energy_full_mwh = energy_full if energy_full is not None else None
                energy_now_mwh = energy_now if energy_now is not None else None

                battery = BatteryInfo(
                    present=True,
                    charging=charging,
                    charge_percent=charge_pct,
                    energy_full_mwh=energy_full_mwh,
                    energy_now_mwh=energy_now_mwh,
                    voltage_mv=voltage,
                    availability=Availability.AVAILABLE,
                )
        source = PowerSource.AC if ac_present is True else (
            PowerSource.BATTERY if ac_present is False else PowerSource.UNKNOWN)
        return PowerInfo(
            source=source,
            ac_present=ac_present,
            battery=battery,
            availability=Availability.AVAILABLE,
        )

    @staticmethod
    def _read_int(path: str) -> int | None:
        val = LinuxHardwareAdapter()._read_first_line(path)
        if val is None:
            return None
        try:
            return int(val.strip())
        except ValueError:
            return None

    def _collect_thermal(self):
        zones = []
        try:
            thermal_dir = "/sys/class/thermal"
            entries = os.listdir(thermal_dir)
        except OSError:
            return tuple(zones)
        for i, entry in enumerate(sorted(entries)):
            entry_path = os.path.join(thermal_dir, entry)
            type_file = os.path.join(entry_path, "type")
            temp_file = os.path.join(entry_path, "temp")
            crit_file = os.path.join(entry_path, "critical_temp")
            zone_type = self._read_first_line(type_file) or entry
            temp_raw = self._read_first_line(temp_file)
            temp_c = None
            if temp_raw is not None:
                try:
                    temp_c = round(int(temp_raw.strip()) / 1000.0, 2)
                except ValueError:
                    pass
            crit_raw = self._read_first_line(crit_file)
            crit_c = None
            if crit_raw is not None:
                try:
                    crit_c = round(int(crit_raw.strip()) / 1000.0, 2)
                except ValueError:
                    pass
            zones.append(ThermalZone(
                id=zone_type,
                temperature_celsius=temp_c,
                critical_celsius=crit_c,
                availability=Availability.AVAILABLE if temp_c is not None else Availability.UNAVAILABLE,
            ))
        return tuple(zones)

    def _collect_storage(self):
        devices = []
        try:
            block_dir = "/sys/class/block"
            entries = os.listdir(block_dir)
        except OSError:
            return tuple(devices)
        for entry in sorted(entries):
            if entry.startswith("loop") or entry.startswith("ram"):
                continue
            dev_path = os.path.join(block_dir, entry)
            size_file = os.path.join(dev_path, "size")
            model_file = os.path.join(dev_path, "device", "model")
            size_raw = self._read_first_line(size_file)
            model = self._read_first_line(model_file) or entry
            size_bytes = None
            if size_raw is not None:
                try:
                    size_bytes = int(size_raw.strip()) * 512
                except ValueError:
                    pass
            devices.append(StorageDevice(
                device_id=entry,
                type=StorageType.UNKNOWN,
                size_bytes=size_bytes if size_bytes is not None else 0,
                model=model,
                availability=Availability.AVAILABLE if size_bytes is not None else Availability.UNAVAILABLE,
            ))
        return tuple(devices)

    def _collect_displays(self):
        """Read connected DRM connectors from kernel sysfs before optional xrandr."""
        displays = []
        drm_root = "/sys/class/drm"
        try:
            entries = os.listdir(drm_root)
        except OSError:
            entries = []
        for entry in sorted(entries):
            if not entry.startswith("card") or "-" not in entry:
                continue
            connector = os.path.join(drm_root, entry)
            if self._read_first_line(os.path.join(connector, "status")) != "connected":
                continue
            modes = self._read_file(os.path.join(connector, "modes")) or ""
            width = height = 0
            for mode in modes.splitlines():
                match = re.fullmatch(r"\s*(\d+)x(\d+)\s*", mode)
                if match:
                    width, height = int(match.group(1)), int(match.group(2))
                    break
            connector_name = entry.split("-", 1)[1]
            dev_type = (
                DisplayType.BUILTIN
                if connector_name.startswith(("eDP", "LVDS", "DSI"))
                else DisplayType.EXTERNAL
            )
            displays.append(DisplayInfo(
                id=entry,
                type=dev_type,
                width_px=width,
                height_px=height,
                refresh_rate_hz=None,
                availability=Availability.AVAILABLE,
            ))
        if displays:
            return tuple(displays)

        # xrandr is an optional userspace enrichment/fallback, not a runtime
        # requirement for basic connector and mode discovery.
        try:
            result = subprocess.run(["xrandr", "--query"], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return tuple(displays)
        if result.returncode != 0:
            return tuple(displays)
        for line in result.stdout.splitlines():
            if " connected " in line:
                parts = line.split()
                name = parts[0]
                dev_type = DisplayType.BUILTIN if "eDP" in name or "LVDS" in name else DisplayType.EXTERNAL
                width, height, refresh = self._parse_xrandr_mode(line)
                displays.append(DisplayInfo(
                    id=name,
                    type=dev_type,
                    width_px=width,
                    height_px=height,
                    refresh_rate_hz=refresh,
                    availability=Availability.AVAILABLE,
                ))
        return tuple(displays)

    @staticmethod
    def _parse_xrandr_mode(line: str):
        # Look for a mode like "1920x1080" followed by optional refresh
        import re
        match = re.search(r"(\d+)x(\d+)", line)
        if not match:
            return 0, 0, None
        width = int(match.group(1))
        height = int(match.group(2))
        refresh = None
        refresh_match = re.search(r"(\d+\.?\d*)\s*\*", line)
        if refresh_match:
            try:
                refresh = float(refresh_match.group(1))
            except ValueError:
                pass
        return width, height, refresh
