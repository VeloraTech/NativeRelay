"""macOS hardware adapter for the NativeRelay hardware contract.

Uses only the Python standard library (ctypes, platform, subprocess). No
third-party dependencies. Admin is not required for ordinary fields.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import plistlib
import re
import subprocess

from ...metrics import CpuUsageSampler, DiskIoSampler, NetworkIoSampler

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
    ThermalState,
)
from .base import HardwareAdapter



class DarwinHardwareAdapter(HardwareAdapter):
    platform = "darwin"

    def __init__(self):
        self._cpu_sampler = CpuUsageSampler()
        self._disk_sampler = DiskIoSampler()
        self._network_sampler = NetworkIoSampler()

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
        thermal_state = self._collect_thermal_state()
        gpu_utilization = self._collect_gpu_utilization()
        memory_used = (
            memory.total_bytes - memory.available_bytes
            if memory.available_bytes is not None and memory.total_bytes >= memory.available_bytes
            else None
        )
        battery_charge = power.battery.charge_percent if power.battery else None
        battery_charging = power.battery.charging if power.battery else None
        metric_availability = {
            "cpu_usage_percent": (
                Availability.AVAILABLE if cpu_usage is not None else
                Availability.INITIALIZING if self._cpu_sampler.has_baseline else
                Availability.UNAVAILABLE
            ),
            "memory_usage_bytes": Availability.AVAILABLE if memory_used is not None else Availability.UNAVAILABLE,
            "memory_usage_percent": Availability.AVAILABLE if memory.usage_percent is not None else Availability.UNAVAILABLE,
            "disk_read_bytes_per_sec": (
                Availability.AVAILABLE if disk_read is not None else
                Availability.INITIALIZING if self._disk_sampler.has_baseline else Availability.UNAVAILABLE
            ),
            "disk_write_bytes_per_sec": (
                Availability.AVAILABLE if disk_write is not None else
                Availability.INITIALIZING if self._disk_sampler.has_baseline else Availability.UNAVAILABLE
            ),
            "network_sent_bytes_per_sec": (
                Availability.AVAILABLE if network_sent is not None else
                Availability.INITIALIZING if self._network_sampler.has_baseline else Availability.UNAVAILABLE
            ),
            "network_recv_bytes_per_sec": (
                Availability.AVAILABLE if network_recv is not None else
                Availability.INITIALIZING if self._network_sampler.has_baseline else Availability.UNAVAILABLE
            ),
            "battery_charge_percent": (
                Availability.AVAILABLE if battery_charge is not None else
                Availability.NOT_APPLICABLE if power.battery and not power.battery.present else Availability.UNAVAILABLE
            ),
            "battery_charging": (
                Availability.AVAILABLE if battery_charging is not None else
                Availability.NOT_APPLICABLE if power.battery and not power.battery.present else Availability.UNAVAILABLE
            ),
            "temperature_celsius": Availability.UNSUPPORTED,
            "thermal_state": Availability.AVAILABLE if thermal_state is not None else Availability.UNAVAILABLE,
            "gpu_utilization_percent": (
                Availability.AVAILABLE if gpu_utilization is not None
                else Availability.UNSUPPORTED
            ),
        }
        values = (
            cpu_usage, memory_used, memory.usage_percent, battery_charge,
            battery_charging, disk_read, disk_write, network_recv, network_sent,
            thermal_state, gpu_utilization,
        )
        overall = (
            Availability.AVAILABLE if any(value is not None for value in values)
            else Availability.INITIALIZING if any(
                status == Availability.INITIALIZING for status in metric_availability.values()
            )
            else Availability.UNAVAILABLE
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
            temperature_celsius=None,
            thermal_state=thermal_state,
            gpu_utilization_percent=gpu_utilization,
            availability=overall,
            metric_availability=metric_availability,
        )

    def _collect_disk_io(self) -> tuple[float | None, float | None]:
        """Read cumulative physical-device byte counters from the I/O Registry."""
        try:
            result = subprocess.run(
                ["ioreg", "-r", "-c", "IOBlockStorageDriver", "-d", "3", "-a"],
                capture_output=True, text=True, timeout=10,
            )
            if result.returncode != 0 or not result.stdout.strip():
                self._disk_sampler.reset()
                return None, None
            payload = plistlib.loads(result.stdout.encode("utf-8"))
            read_total = write_total = 0
            found = False
            for node in self._walk_dicts(payload):
                stats = node.get("Statistics")
                if not isinstance(stats, dict):
                    continue
                normalized = {
                    re.sub(r"[^a-z]", "", str(key).casefold()): value
                    for key, value in stats.items()
                }
                read_value = normalized.get("bytesread")
                write_value = normalized.get("byteswrite")
                if write_value is None:
                    write_value = normalized.get("byteswritten")
                if read_value is None:
                    read_value = normalized.get("bytesreadtotal")
                if write_value is None:
                    write_value = normalized.get("byteswrittentotal")
                if isinstance(read_value, int) and isinstance(write_value, int):
                    if read_value >= 0 and write_value >= 0:
                        read_total += read_value
                        write_total += write_value
                        found = True
            if not found:
                self._disk_sampler.reset()
                return None, None
            return self._disk_sampler.sample(read_total, write_total)
        except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException):
            self._disk_sampler.reset()
            return None, None

    def _collect_network_io(self) -> tuple[float | None, float | None]:
        """Read aggregate non-loopback interface byte counters using BSD netstat."""
        try:
            result = subprocess.run(
                ["netstat", "-ibn"], capture_output=True, text=True, timeout=10,
            )
            if result.returncode != 0:
                self._network_sampler.reset()
                return None, None
            received, sent = self._parse_network_counters(result.stdout)
            if received is None or sent is None:
                self._network_sampler.reset()
                return None, None
            return self._network_sampler.sample(received, sent)
        except (OSError, subprocess.SubprocessError):
            self._network_sampler.reset()
            return None, None

    @staticmethod
    def _walk_dicts(value):
        if isinstance(value, dict):
            yield value
            for child in value.values():
                yield from DarwinHardwareAdapter._walk_dicts(child)
        elif isinstance(value, (list, tuple)):
            for child in value:
                yield from DarwinHardwareAdapter._walk_dicts(child)

    @staticmethod
    def _parse_network_counters(output: str) -> tuple[int | None, int | None]:
        excluded = ("lo", "utun", "awdl", "llw", "gif", "stf", "bridge", "anpi",
                    "ap", "p2p", "vmenet", "vmnet", "tap", "tun", "vboxnet", "docker")
        per_interface = {}
        for line in output.splitlines():
            fields = line.split()
            if len(fields) < 10 or fields[0] in ("Name", "Kernel"):
                continue
            name = fields[0]
            if name.startswith(excluded):
                continue
            try:
                received, sent = int(fields[6]), int(fields[9])
            except (ValueError, IndexError):
                continue
            if received < 0 or sent < 0:
                continue
            previous = per_interface.get(name, (0, 0))
            per_interface[name] = (max(previous[0], received), max(previous[1], sent))
        if not per_interface:
            return None, None
        return (
            sum(values[0] for values in per_interface.values()),
            sum(values[1] for values in per_interface.values()),
        )

    def _collect_cpu_usage(self) -> float | None:
        """Read aggregate per-core CPU ticks from the native Mach host API."""
        try:
            system = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            host_self = system.mach_host_self
            host_self.restype = ctypes.c_uint
            host_processor_info = system.host_processor_info
            host_processor_info.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.POINTER(ctypes.c_int)), ctypes.POINTER(ctypes.c_uint)]
            host_processor_info.restype = ctypes.c_int
            task_self = system.mach_task_self
            task_self.restype = ctypes.c_uint
            vm_deallocate = system.vm_deallocate
            vm_deallocate.argtypes = [ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint]
            vm_deallocate.restype = ctypes.c_int
            port_deallocate = system.mach_port_deallocate
            port_deallocate.argtypes = [ctypes.c_uint, ctypes.c_uint]
            port_deallocate.restype = ctypes.c_int
            host = host_self()
            count = ctypes.c_uint()
            info = ctypes.POINTER(ctypes.c_int)()
            info_count = ctypes.c_uint()
            result = host_processor_info(host, 2, ctypes.byref(count), ctypes.byref(info), ctypes.byref(info_count))
            try:
                if result != 0 or not info or count.value == 0:
                    self._cpu_sampler.reset()
                    return None
                ticks = ctypes.cast(info, ctypes.POINTER(ctypes.c_uint32))
                total = idle = 0
                for cpu in range(count.value):
                    offset = cpu * 4
                    user, system_ticks, idle_ticks, nice = (int(ticks[offset + i]) for i in range(4))
                    total += user + system_ticks + idle_ticks + nice
                    idle += idle_ticks
                return self._cpu_sampler.sample(total, idle)
            finally:
                if info:
                    vm_deallocate(task_self(), ctypes.cast(info, ctypes.c_void_p), info_count.value * ctypes.sizeof(ctypes.c_int))
                port_deallocate(task_self(), host)
        except (AttributeError, OSError, TypeError, ValueError):
            self._cpu_sampler.reset()
            return None
    def _metadata(self):
        from ..models import CollectionMetadata
        return CollectionMetadata(platform=self.platform)

    def _sysctl(self, name: str) -> str | None:
        try:
            result = subprocess.run(["sysctl", "-n", name], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return None
        if result.returncode != 0:
            return None
        return result.stdout.strip() or None

    def _system_profiler(self, datatype: str) -> list[dict]:
        try:
            result = subprocess.run(
                ["system_profiler", datatype, "-json"],
                capture_output=True, text=True, timeout=30,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        if result.returncode != 0 or not result.stdout.strip():
            return []
        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError:
            return []
        return data

    def _collect_os(self) -> OsInfo:
        name = self._sysctl("kern.osproductname") or "macOS"
        version = platform.mac_ver()[0] or self._sysctl("kern.osproductversion") or platform.release()
        architecture = platform.machine().lower()
        if architecture in ("arm64", "aarch64"):
            architecture = "arm64"
        elif architecture in ("x86_64", "i386"):
            architecture = "x86_64"
        else:
            architecture = "unknown"
        return OsInfo(name=name, version=version, architecture=architecture,
                      availability=Availability.AVAILABLE)

    def _collect_cpu(self) -> CpuInfo:
        brand = self._sysctl("machdep.cpu.brand_string") or "unknown"
        vendor_raw = self._sysctl("machdep.cpu.vendor") or ""
        logical_raw = self._sysctl("hw.ncpu")
        physical_raw = self._sysctl("hw.physicalcpu")
        max_mhz_raw = self._sysctl("hw.cpufrequency")
        logical_count = 1
        if logical_raw is not None:
            try:
                logical_count = int(logical_raw)
            except ValueError:
                pass
        physical_count = None
        if physical_raw is not None:
            try:
                physical_count = int(physical_raw)
            except ValueError:
                pass
        max_mhz = None
        if max_mhz_raw is not None:
            try:
                max_mhz = float(max_mhz_raw) / 1_000_000.0
            except ValueError:
                pass
        vendor = self._map_cpu_vendor(vendor_raw or brand)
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
        if "apple" in lower:
            return CpuVendor.APPLE
        if "arm" in lower:
            return CpuVendor.ARM
        if "qualcomm" in lower:
            return CpuVendor.QUALCOMM
        if "nvidia" in lower:
            return CpuVendor.NVIDIA
        return CpuVendor.OTHER

    def _collect_memory(self) -> MemoryInfo:
        total_raw = self._sysctl("hw.memsize")
        total_bytes = 0
        if total_raw is not None:
            try:
                total_bytes = int(total_raw)
            except ValueError:
                pass
        # macOS doesn't expose available_bytes via sysctl directly; use vm_stat if available
        available_bytes = None
        usage_percent = None
        try:
            result = subprocess.run(["vm_stat"], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            result = None
        if result and result.returncode == 0:
            pages_free = pages_inactive = pages_speculative = None
            page_size = None
            for line in result.stdout.splitlines():
                page_match = re.search(r"page size of (\d+) bytes", line, re.IGNORECASE)
                if page_match:
                    page_size = int(page_match.group(1))
                if "Pages free:" in line:
                    try:
                        pages_free = int(line.split(":")[1].strip().rstrip("."))
                    except (IndexError, ValueError):
                        pass
                elif "Pages inactive:" in line:
                    try:
                        pages_inactive = int(line.split(":")[1].strip().rstrip("."))
                    except (IndexError, ValueError):
                        pass
                elif "Pages speculative:" in line:
                    try:
                        pages_speculative = int(line.split(":")[1].strip().rstrip("."))
                    except (IndexError, ValueError):
                        pass
            if pages_free is not None and page_size and page_size > 0:
                avail = pages_free
                if pages_inactive is not None:
                    avail += pages_inactive
                if pages_speculative is not None:
                    avail += pages_speculative
                available_bytes = avail * page_size
        if total_bytes > 0 and available_bytes is not None:
            usage_percent = round(((total_bytes - available_bytes) / total_bytes) * 100, 2)
        return MemoryInfo(
            total_bytes=total_bytes,
            available_bytes=available_bytes,
            usage_percent=usage_percent,
            availability=Availability.AVAILABLE if total_bytes > 0 else Availability.UNAVAILABLE,
        )

    def _collect_gpus(self):
        """Identify physical graphics adapters from system_profiler's GPU records."""
        devices = []
        seen = set()
        for root in self._system_profiler("SPDisplaysDataType"):
            candidates = root.get("_items", []) if isinstance(root, dict) else []
            if not candidates and isinstance(root, dict):
                candidates = [root]
            for item in candidates:
                if not isinstance(item, dict):
                    continue
                model = item.get("sppci_model") or item.get("_name") or item.get("spdisplays_device")
                if not isinstance(model, str) or not model.strip():
                    continue
                vendor_raw = " ".join(str(item.get(key, "")) for key in (
                    "sppci_vendor", "spdisplays_vendor", "spdisplays_device-id", "_name", "sppci_model"
                ))
                vendor = self._map_gpu_vendor(vendor_raw)
                identity = (vendor.value, model.casefold())
                if identity in seen:
                    continue
                seen.add(identity)
                vram = self._parse_vram(item.get("spdisplays_vram"))
                driver = item.get("spdisplays_driver")
                devices.append(GpuDevice(
                    vendor=vendor, model=model.strip(), vram_bytes=vram,
                    driver_version=driver if isinstance(driver, str) else None,
                    availability=Availability.AVAILABLE,
                ))
        return tuple(devices)

    @staticmethod
    def _map_gpu_vendor(raw: str) -> GpuVendor:
        value = raw.casefold()
        if "nvidia" in value or "10de" in value:
            return GpuVendor.NVIDIA
        if "amd" in value or "ati" in value or "1002" in value:
            return GpuVendor.AMD
        if "intel" in value or "8086" in value:
            return GpuVendor.INTEL
        if "apple" in value:
            return GpuVendor.APPLE
        if "qualcomm" in value or "5143" in value:
            return GpuVendor.QUALCOMM
        return GpuVendor.OTHER

    @staticmethod
    def _parse_vram(value) -> int | None:
        """Parse explicit system_profiler memory sizes without guessing units."""
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value) if value >= 0 else None
        if not isinstance(value, str):
            return None
        match = re.search(r"(\d+(?:\.\d+)?)\s*(bytes?|kb|kib|mb|mib|gb|gib|tb|tib)\b", value, re.IGNORECASE)
        if not match:
            return None
        amount = float(match.group(1))
        unit = match.group(2).casefold()
        multiplier = {
            "byte": 1, "bytes": 1, "kb": 1000, "kib": 1024,
            "mb": 1000**2, "mib": 1024**2, "gb": 1000**3,
            "gib": 1024**3, "tb": 1000**4, "tib": 1024**4,
        }[unit]
        return int(amount * multiplier)

    def _collect_power(self) -> PowerInfo:
        # Use pmset or ioreg for battery info
        ac_present = None
        battery = None
        try:
            result = subprocess.run(["pmset", "-g", "batt"], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            result = None
        if result and result.returncode == 0:
            output = result.stdout
            if "AC Power" in output:
                ac_present = True
            elif "Battery Power" in output:
                ac_present = False
            lower_output = output.casefold()
            if "no batteries available" in lower_output or "no battery" in lower_output:
                battery = BatteryInfo(
                    present=False,
                    availability=Availability.NOT_APPLICABLE,
                )
            else:
                pct_match = re.search(r"(\d+(?:\.\d+)?)%;", output)
                charge_pct = float(pct_match.group(1)) if pct_match else None
                charging = bool(re.search(r";\s*charging\b", lower_output))
                battery = BatteryInfo(
                    present=True,
                    charging=charging,
                    charge_percent=charge_pct,
                    availability=Availability.AVAILABLE,
                )
        source = PowerSource.AC if ac_present is True else (
            PowerSource.BATTERY if ac_present is False else PowerSource.UNKNOWN)
        return PowerInfo(
            source=source,
            ac_present=ac_present,
            battery=battery,
            availability=(
                Availability.AVAILABLE if result and result.returncode == 0
                else Availability.UNAVAILABLE
            ),
        )

    @staticmethod
    def _map_thermal_state(raw: int) -> ThermalState:
        """Map Apple's public NSProcessInfo thermal-state enum."""
        return {
            0: ThermalState.NOMINAL,
            1: ThermalState.FAIR,
            2: ThermalState.SERIOUS,
            3: ThermalState.CRITICAL,
        }.get(raw, ThermalState.UNKNOWN)

    def _collect_gpu_utilization(self) -> float | None:
        """No supported public unprivileged macOS system-wide GPU-load counter."""
        return None

    def _collect_thermal_state(self) -> ThermalState | None:
        """Read system thermal pressure through Foundation's public API.

        NSProcessInfo.thermalState is a system pressure classification, not a
        temperature sensor. It is available without administrator privileges.
        """
        try:
            foundation = ctypes.CDLL(
                "/System/Library/Frameworks/Foundation.framework/Foundation"
            )
            objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
            objc.objc_getClass.argtypes = [ctypes.c_char_p]
            objc.objc_getClass.restype = ctypes.c_void_p
            objc.sel_registerName.argtypes = [ctypes.c_char_p]
            objc.sel_registerName.restype = ctypes.c_void_p
            message_address = ctypes.cast(objc.objc_msgSend, ctypes.c_void_p).value
            if not message_address:
                return None
            send_object = ctypes.CFUNCTYPE(
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
            )(message_address)
            send_integer = ctypes.CFUNCTYPE(
                ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p
            )(message_address)
            process_info_class = objc.objc_getClass(b"NSProcessInfo")
            process_info_selector = objc.sel_registerName(b"processInfo")
            thermal_selector = objc.sel_registerName(b"thermalState")
            if not process_info_class or not process_info_selector or not thermal_selector:
                return None
            process_info = send_object(process_info_class, process_info_selector)
            if not process_info:
                return None
            raw_state = int(send_integer(process_info, thermal_selector))
            return self._map_thermal_state(raw_state)
        except (AttributeError, OSError, TypeError, ValueError):
            return None

    def _collect_thermal(self):
        """Return Apple's system thermal-pressure state, not a fabricated °C value."""
        state = self._collect_thermal_state()
        if state is None:
            return ()
        return (ThermalZone(
            id="system",
            temperature_celsius=None,
            critical_celsius=None,
            state=state,
            availability=Availability.AVAILABLE,
        ),)

    def _collect_storage(self):
        """Enumerate whole disks using diskutil's structured plist output."""
        try:
            listing = subprocess.run(
                ["diskutil", "list", "-plist"], capture_output=True, text=True, timeout=15,
            )
            if listing.returncode != 0:
                return ()
            data = plistlib.loads(listing.stdout.encode("utf-8"))
        except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException):
            return ()
        identifiers = data.get("WholeDisks", []) if isinstance(data, dict) else []
        devices = []
        for identifier in identifiers:
            if not isinstance(identifier, str) or not identifier:
                continue
            try:
                result = subprocess.run(
                    ["diskutil", "info", "-plist", identifier],
                    capture_output=True, text=True, timeout=10,
                )
                if result.returncode != 0:
                    continue
                info = plistlib.loads(result.stdout.encode("utf-8"))
            except (OSError, subprocess.SubprocessError, ValueError, plistlib.InvalidFileException):
                continue
            if not isinstance(info, dict):
                continue
            size = info.get("TotalSize", info.get("Size"))
            if not isinstance(size, int) or size < 0:
                size = 0
            model = info.get("MediaName") or info.get("DeviceModel") or info.get("IORegistryEntryName")
            protocol = str(info.get("BusProtocol") or info.get("DeviceProtocol") or "").casefold()
            solid_state = info.get("SolidState")
            if "usb" in protocol:
                storage_type = StorageType.USB
            elif "nvme" in protocol:
                storage_type = StorageType.NVME
            elif solid_state is True:
                storage_type = StorageType.SSD
            elif solid_state is False:
                storage_type = StorageType.HDD
            else:
                storage_type = StorageType.UNKNOWN
            devices.append(StorageDevice(
                device_id=str(info.get("DeviceIdentifier") or identifier),
                type=storage_type, size_bytes=size,
                model=str(model) if model else None,
                availability=Availability.AVAILABLE if size > 0 else Availability.UNAVAILABLE,
            ))
        return tuple(devices)

    def _collect_displays(self):
        """Identify active displays from nested system_profiler display records."""
        data = self._system_profiler("SPDisplaysDataType")
        displays = []
        seen = set()
        for root in data:
            if not isinstance(root, dict):
                continue
            gpu_items = root.get("_items", [])
            if not isinstance(gpu_items, list):
                gpu_items = []
            for gpu in gpu_items:
                if not isinstance(gpu, dict):
                    continue
                candidates = gpu.get("spdisplays_ndrvs") or gpu.get("spdisplays_displays") or []
                for item in candidates:
                    if not isinstance(item, dict):
                        continue
                    if str(item.get("spdisplays_online", "")).casefold() in ("spdisplays_no", "no", "false"):
                        continue
                    name = item.get("_name") or item.get("spdisplays_display_name")
                    resolution = str(item.get("spdisplays_pixels") or item.get("spdisplays_resolution") or "")
                    match = re.search(r"(\d+)\s*x\s*(\d+)", resolution, re.IGNORECASE)
                    width = int(match.group(1)) if match else None
                    height = int(match.group(2)) if match else None
                    if not name or not width or not height:
                        continue
                    identifier = str(item.get("spdisplays_displayID") or item.get("spdisplays_display_id") or name)
                    if identifier in seen:
                        continue
                    seen.add(identifier)
                    type_raw = " ".join(str(item.get(key, "")) for key in (
                        "spdisplays_display_type", "spdisplays_connection_type", "spdisplays_type"
                    )).casefold()
                    if "builtin" in type_raw or "internal" in type_raw:
                        display_type = DisplayType.BUILTIN
                    elif "projector" in type_raw or "projector" in str(name).casefold():
                        display_type = DisplayType.PROJECTOR
                    else:
                        display_type = DisplayType.EXTERNAL
                    refresh_raw = str(item.get("spdisplays_refresh_rate") or item.get("spdisplays_refreshrate") or "")
                    refresh_match = re.search(r"(\d+(?:\.\d+)?)", refresh_raw)
                    refresh = float(refresh_match.group(1)) if refresh_match else None
                    displays.append(DisplayInfo(
                        id=identifier, type=display_type, width_px=width, height_px=height,
                        refresh_rate_hz=refresh if refresh and refresh > 0 else None,
                        availability=Availability.AVAILABLE,
                    ))
        return tuple(displays)
