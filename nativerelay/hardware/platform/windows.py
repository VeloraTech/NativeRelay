"""Windows hardware adapter for the NativeRelay hardware contract.

Uses only the Python standard library (ctypes, platform, subprocess, winreg).
No third-party dependencies. Admin is not required for ordinary fields.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import subprocess
import re
import winreg
from ...metrics import (
    CpuUsageSampler, NetworkIoSampler, sum_windows_physical_disk_rates,
)
from ctypes import wintypes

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

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)
iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

pdh = ctypes.WinDLL("pdh", use_last_error=True)

PDH_FMT_DOUBLE = 0x00000200
PDH_CSTATUS_VALID_DATA = 0
PDH_CSTATUS_NEW_DATA = 1


class _PDH_VALUE_UNION(ctypes.Union):
    _fields_ = [
        ("long_value", ctypes.c_long),
        ("double_value", ctypes.c_double),
        ("large_value", ctypes.c_longlong),
        ("ansi_string", ctypes.c_char_p),
        ("wide_string", ctypes.c_wchar_p),
    ]


class _PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [
        ("CStatus", wintypes.DWORD),
        ("value", _PDH_VALUE_UNION),
    ]


class _PDH_COUNTER_INFO_HEADER_W(ctypes.Structure):
    """Prefix of PDH_COUNTER_INFO_W through its localized full counter path."""

    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwType", wintypes.DWORD),
        ("CVersion", wintypes.DWORD),
        ("CStatus", wintypes.DWORD),
        ("lScale", wintypes.LONG),
        ("lDefaultScale", wintypes.LONG),
        ("dwUserData", ctypes.c_size_t),
        ("dwQueryUserData", ctypes.c_size_t),
        ("szFullPath", wintypes.LPWSTR),
    ]


# Explicit signatures are important here: ctypes otherwise cannot convert
# Python strings to the wide-character PDH API parameters.
pdh.PdhOpenQueryW.argtypes = [
    wintypes.LPCWSTR, ctypes.c_size_t, ctypes.POINTER(wintypes.HANDLE)
]
pdh.PdhOpenQueryW.restype = wintypes.DWORD
pdh.PdhAddEnglishCounterW.argtypes = [
    wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_size_t,
    ctypes.POINTER(wintypes.HANDLE),
]
pdh.PdhAddEnglishCounterW.restype = wintypes.DWORD
pdh.PdhCollectQueryData.argtypes = [wintypes.HANDLE]
pdh.PdhCollectQueryData.restype = wintypes.DWORD
pdh.PdhGetFormattedCounterValue.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(_PDH_FMT_COUNTERVALUE),
]
pdh.PdhGetFormattedCounterValue.restype = wintypes.DWORD
pdh.PdhCloseQuery.argtypes = [wintypes.HANDLE]
pdh.PdhCloseQuery.restype = wintypes.DWORD

pdh.PdhAddCounterW.argtypes = [
    wintypes.HANDLE, wintypes.LPCWSTR, ctypes.c_size_t,
    ctypes.POINTER(wintypes.HANDLE),
]
pdh.PdhAddCounterW.restype = wintypes.DWORD
pdh.PdhGetCounterInfoW.argtypes = [
    wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(_PDH_COUNTER_INFO_HEADER_W),
]
pdh.PdhGetCounterInfoW.restype = wintypes.DWORD
pdh.PdhExpandWildCardPathW.argtypes = [
    wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD), wintypes.DWORD,
]
pdh.PdhExpandWildCardPathW.restype = wintypes.DWORD

PDH_MORE_DATA = 0x800007D2


class _WindowsDiskCounter:
    """Persistent native PDH query for host-wide filesystem byte rates."""

    _PATHS = (
        r"\FileSystem Disk Activity(_Total)\FileSystem Bytes Read",
        r"\FileSystem Disk Activity(_Total)\FileSystem Bytes Written",
    )

    def __init__(self):
        self._query = wintypes.HANDLE()
        self._counters = []
        self.available = False
        self._primed = False
        try:
            status = pdh.PdhOpenQueryW(None, 0, ctypes.byref(self._query))
            if status != 0:
                return
            for path in self._PATHS:
                counter = wintypes.HANDLE()
                status = pdh.PdhAddEnglishCounterW(
                    self._query, path, 0, ctypes.byref(counter)
                )
                if status != 0:
                    self.close()
                    return
                self._counters.append(counter)
            self.available = True
        except (AttributeError, OSError):
            self.close()

    @property
    def primed(self):
        return self._primed

    def sample(self):
        if not self.available:
            return None, None
        if pdh.PdhCollectQueryData(self._query) != 0:
            self.close()
            return None, None
        if not self._primed:
            # First collection is only a baseline; a rate needs two samples.
            self._primed = True
            return None, None

        rates = []
        for counter in self._counters:
            formatted = _PDH_FMT_COUNTERVALUE()
            status = pdh.PdhGetFormattedCounterValue(
                counter, PDH_FMT_DOUBLE, None, ctypes.byref(formatted)
            )
            if status != 0 or formatted.CStatus not in (
                PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA
            ):
                self.close()
                return None, None
            value = float(formatted.value.double_value)
            from math import isfinite
            if not isfinite(value) or value < 0:
                self.close()
                return None, None
            rates.append(round(value, 2))
        return rates[0], rates[1]

    def close(self):
        self.available = False
        if self._query:
            try:
                pdh.PdhCloseQuery(self._query)
            except (AttributeError, OSError):
                pass
            self._query = wintypes.HANDLE()
        self._counters.clear()

class _WindowsThermalCounter:
    """Read exposed Windows thermal zones through native PDH performance counters.

    This path does not require WMI. It can still return no zones when firmware,
    drivers, or Windows do not publish thermal-zone counters.
    """

    _PATH = r"\Thermal Zone Information(*)\Temperature"

    def __init__(self):
        self._query = wintypes.HANDLE()
        self._counters = []
        self.available = False
        try:
            status = pdh.PdhOpenQueryW(None, 0, ctypes.byref(self._query))
            if status != 0:
                return
            wildcard = wintypes.HANDLE()
            status = pdh.PdhAddEnglishCounterW(
                self._query, self._PATH, 0, ctypes.byref(wildcard)
            )
            if status != 0:
                self.close()
                return

            # PdhAddEnglishCounter localizes the path but does not expand
            # wildcard instances. Retrieve that localized path, expand it,
            # then register one concrete counter per exposed thermal zone.
            info_size = wintypes.DWORD(0)
            status = pdh.PdhGetCounterInfoW(
                wildcard, False, ctypes.byref(info_size), None
            )
            if status != PDH_MORE_DATA or info_size.value <= 0:
                self.close()
                return
            info_buffer = ctypes.create_string_buffer(info_size.value)
            info = ctypes.cast(
                info_buffer, ctypes.POINTER(_PDH_COUNTER_INFO_HEADER_W)
            )
            status = pdh.PdhGetCounterInfoW(
                wildcard, False, ctypes.byref(info_size), info
            )
            if status != 0 or not info.contents.szFullPath:
                self.close()
                return
            localized_path = ctypes.wstring_at(info.contents.szFullPath)

            path_size = wintypes.DWORD(0)
            status = pdh.PdhExpandWildCardPathW(
                None, localized_path, None, ctypes.byref(path_size), 0
            )
            if status != PDH_MORE_DATA or path_size.value <= 0:
                self.close()
                return
            paths_buffer = ctypes.create_unicode_buffer(path_size.value)
            status = pdh.PdhExpandWildCardPathW(
                None, localized_path, paths_buffer, ctypes.byref(path_size), 0
            )
            if status != 0:
                self.close()
                return

            paths = [path for path in paths_buffer[:path_size.value].split(chr(0)) if path]
            for path in paths:
                counter = wintypes.HANDLE()
                status = pdh.PdhAddCounterW(
                    self._query, path, 0, ctypes.byref(counter)
                )
                if status == 0:
                    instance = path.rsplit('(', 1)[-1].split(')', 1)[0]
                    self._counters.append((instance, counter))
            self.available = bool(self._counters)
            if not self.available:
                self.close()
        except (AttributeError, OSError, TypeError, ValueError):
            self.close()

    def sample(self):
        if not self.available:
            return ()
        try:
            if pdh.PdhCollectQueryData(self._query) != 0:
                return ()
            zones = []
            for name, counter in self._counters:
                formatted = _PDH_FMT_COUNTERVALUE()
                status = pdh.PdhGetFormattedCounterValue(
                    counter, PDH_FMT_DOUBLE, None, ctypes.byref(formatted)
                )
                if status != 0 or formatted.CStatus not in (
                    PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA
                ):
                    continue
                celsius = float(formatted.value.double_value) - 273.15
                if not (-40.0 <= celsius <= 150.0):
                    continue
                zones.append(ThermalZone(
                    id=name or f"thermal-{len(zones)}",
                    temperature_celsius=round(celsius, 2),
                    availability=Availability.AVAILABLE,
                ))
            return tuple(zones)
        except (AttributeError, OSError, TypeError, ValueError, OverflowError):
            return ()

    def close(self):
        self.available = False
        self._counters.clear()
        if self._query:
            try:
                pdh.PdhCloseQuery(self._query)
            except (AttributeError, OSError):
                pass
            self._query = wintypes.HANDLE()


class _WindowsGpuCounter:
    """Persistent PDH sampler for WDDM GPU Engine utilization counters."""

    _PATH = r"\GPU Engine(*)\Utilization Percentage"

    def __init__(self):
        self._query = wintypes.HANDLE()
        self._counters = []
        self.available = False
        self._primed = False
        try:
            if pdh.PdhOpenQueryW(None, 0, ctypes.byref(self._query)) != 0:
                return
            wildcard = wintypes.HANDLE()
            if pdh.PdhAddEnglishCounterW(
                self._query, self._PATH, 0, ctypes.byref(wildcard)
            ) != 0:
                self.close()
                return
            size = wintypes.DWORD(0)
            status = pdh.PdhGetCounterInfoW(wildcard, False, ctypes.byref(size), None)
            if status != PDH_MORE_DATA or size.value <= 0:
                self.close()
                return
            buffer = ctypes.create_string_buffer(size.value)
            info = ctypes.cast(buffer, ctypes.POINTER(_PDH_COUNTER_INFO_HEADER_W))
            if pdh.PdhGetCounterInfoW(wildcard, False, ctypes.byref(size), info) != 0:
                self.close()
                return
            localized = ctypes.wstring_at(info.contents.szFullPath)
            path_size = wintypes.DWORD(0)
            status = pdh.PdhExpandWildCardPathW(
                None, localized, None, ctypes.byref(path_size), 0)
            if status != PDH_MORE_DATA or path_size.value <= 0:
                self.close()
                return
            paths_buffer = ctypes.create_unicode_buffer(path_size.value)
            if pdh.PdhExpandWildCardPathW(
                None, localized, paths_buffer, ctypes.byref(path_size), 0) != 0:
                self.close()
                return
            paths = [p for p in paths_buffer[:path_size.value].split(chr(0)) if p]
            for path in paths:
                counter = wintypes.HANDLE()
                if pdh.PdhAddCounterW(
                    self._query, path, 0, ctypes.byref(counter)
                ) == 0:
                    match = re.search(
                        r"GPU Engine\((.+)\)\\Utilization Percentage$", path, re.IGNORECASE)
                    self._counters.append((match.group(1) if match else path, counter))
            self.available = bool(self._counters)
            if not self.available:
                self.close()
        except (AttributeError, OSError, TypeError, ValueError):
            self.close()

    @staticmethod
    def _aggregate(values):
        grouped = {}
        for instance, value in values:
            match = re.search(
                r"(luid_.+?_phys_\d+_eng_\d+)", instance, re.IGNORECASE)
            key = match.group(1).casefold() if match else instance.casefold()
            grouped[key] = grouped.get(key, 0.0) + value
        return round(min(100.0, max(grouped.values())), 2) if grouped else None

    def sample(self):
        if not self.available or pdh.PdhCollectQueryData(self._query) != 0:
            return None
        if not self._primed:
            self._primed = True
            return None
        values = []
        for instance, counter in self._counters:
            formatted = _PDH_FMT_COUNTERVALUE()
            status = pdh.PdhGetFormattedCounterValue(
                counter, PDH_FMT_DOUBLE, None, ctypes.byref(formatted))
            if status != 0 or formatted.CStatus not in (
                PDH_CSTATUS_VALID_DATA, PDH_CSTATUS_NEW_DATA):
                continue
            value = float(formatted.value.double_value)
            if 0 <= value <= 100:
                values.append((instance, value))
        return self._aggregate(values)

    def close(self):
        self.available = False
        self._counters.clear()
        if self._query:
            try:
                pdh.PdhCloseQuery(self._query)
            except (AttributeError, OSError):
                pass
            self._query = wintypes.HANDLE()




class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    def as_int(self):
        return (int(self.dwHighDateTime) << 32) | int(self.dwLowDateTime)


class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [
        ("ACLineStatus", wintypes.BYTE),
        ("BatteryFlag", wintypes.BYTE),
        ("BatteryLifePercent", wintypes.BYTE),
        ("Reserved1", wintypes.BYTE),
        ("BatteryLifeTime", wintypes.DWORD),
        ("BatteryFullLifeTime", wintypes.DWORD),
    ]


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


class _DISPLAY_DEVICEW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("DeviceName", wintypes.WCHAR * 32),
        ("DeviceString", wintypes.WCHAR * 128),
        ("StateFlags", wintypes.DWORD),
        ("DeviceID", wintypes.WCHAR * 128),
        ("DeviceKey", wintypes.WCHAR * 128),
    ]


class _MIB_IF_ROW2(ctypes.Structure):
    """Windows IP Helper interface row (MIB_IF_ROW2)."""

    _fields_ = [
        ("InterfaceLuid", ctypes.c_ulonglong),
        ("InterfaceIndex", wintypes.ULONG),
        ("InterfaceGuid", ctypes.c_byte * 16),
        ("Alias", wintypes.WCHAR * 257),
        ("Description", wintypes.WCHAR * 257),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("TunnelType", wintypes.ULONG),
        ("MediaType", wintypes.ULONG),
        ("PhysicalMediumType", wintypes.ULONG),
        ("AccessType", wintypes.ULONG),
        ("DirectionType", wintypes.ULONG),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", wintypes.ULONG),
        ("AdminStatus", wintypes.ULONG),
        ("MediaConnectState", wintypes.ULONG),
        ("NetworkGuid", ctypes.c_byte * 16),
        ("ConnectionType", wintypes.ULONG),
        ("XmitLinkSpeed", ctypes.c_ulonglong),
        ("ReceiveLinkSpeed", ctypes.c_ulonglong),
        ("InOctets", ctypes.c_ulonglong),
        ("InUcastPkts", ctypes.c_ulonglong),
        ("InNUcastPkts", ctypes.c_ulonglong),
        ("InDiscards", ctypes.c_ulonglong),
        ("InErrors", ctypes.c_ulonglong),
        ("InUnknownProtos", ctypes.c_ulonglong),
        ("InUcastOctets", ctypes.c_ulonglong),
        ("InMulticastOctets", ctypes.c_ulonglong),
        ("InBroadcastOctets", ctypes.c_ulonglong),
        ("OutOctets", ctypes.c_ulonglong),
        ("OutUcastPkts", ctypes.c_ulonglong),
        ("OutNUcastPkts", ctypes.c_ulonglong),
        ("OutDiscards", ctypes.c_ulonglong),
        ("OutErrors", ctypes.c_ulonglong),
        ("OutUcastOctets", ctypes.c_ulonglong),
        ("OutMulticastOctets", ctypes.c_ulonglong),
        ("OutBroadcastOctets", ctypes.c_ulonglong),
        ("OutQLen", ctypes.c_ulonglong),
    ]


class _MIB_IF_TABLE2(ctypes.Structure):
    _fields_ = [
        ("NumEntries", wintypes.ULONG),
        ("Table", _MIB_IF_ROW2 * 1),
    ]


iphlpapi.GetIfTable2.argtypes = [
    ctypes.POINTER(ctypes.POINTER(_MIB_IF_TABLE2))
]
iphlpapi.GetIfTable2.restype = wintypes.DWORD
iphlpapi.FreeMibTable.argtypes = [ctypes.c_void_p]
iphlpapi.FreeMibTable.restype = None


class WindowsHardwareAdapter(HardwareAdapter):
    platform = "windows"

    def __init__(self):
        self._cpu_sampler = CpuUsageSampler()
        self._network_sampler = NetworkIoSampler()
        self._disk_counter = _WindowsDiskCounter()
        self._thermal_counter = _WindowsThermalCounter()
        self._gpu_counter = _WindowsGpuCounter()
        self._thermal_cache = None
        self._thermal_cache_at = 0.0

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
        gpu_utilization = self._gpu_counter.sample()
        thermal = self._collect_thermal_cached()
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
                Availability.INITIALIZING if (self._disk_counter.available and self._disk_counter.primed) else
                Availability.UNAVAILABLE
            ),
            "disk_write_bytes_per_sec": (
                Availability.AVAILABLE if disk_write is not None else
                Availability.INITIALIZING if (self._disk_counter.available and self._disk_counter.primed) else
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
                Availability.INITIALIZING if self._gpu_counter.available and not self._gpu_counter._primed
                else Availability.UNAVAILABLE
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

    def _collect_disk_io(self):
        """Read filesystem byte rates through native PDH, then WMI if unavailable."""
        if self._disk_counter.available:
            # PDH maintains a persistent query and computes the formatted rate;
            # no PowerShell process or per-snapshot counter warm-up is needed.
            rates = self._disk_counter.sample()
            if self._disk_counter.available or any(value is not None for value in rates):
                return rates

        # Optional management-provider fallback for Windows installations
        # without the FileSystem Disk Activity performance counters.
        records = self._wmi(
            "SELECT Name, DiskReadBytesPersec, DiskWriteBytesPersec "
            "FROM Win32_PerfFormattedData_PerfDisk_PhysicalDisk"
        )
        return sum_windows_physical_disk_rates(records)

    def _collect_network_io(self):
        """Read aggregate active-interface byte counters through Windows IP Helper."""
        table = ctypes.POINTER(_MIB_IF_TABLE2)()
        try:
            result = iphlpapi.GetIfTable2(ctypes.byref(table))
        except (AttributeError, OSError):
            self._network_sampler.reset()
            return None, None
        if result != 0 or not table:
            self._network_sampler.reset()
            return None, None

        received = 0
        sent = 0
        found = False
        try:
            rows = ctypes.cast(
                ctypes.addressof(table.contents) + _MIB_IF_TABLE2.Table.offset,
                ctypes.POINTER(_MIB_IF_ROW2),
            )
            for index in range(int(table.contents.NumEntries)):
                row = rows[index]
                # OperStatus 1 is IfOperStatusUp; type 24 is software loopback.
                # Tunnel interfaces are excluded to avoid counting the same
                # traffic again at a virtual tunnel layer.
                if row.OperStatus != 1 or row.Type == 24 or row.TunnelType != 0:
                    continue
                received += int(row.InOctets)
                sent += int(row.OutOctets)
                found = True
        finally:
            try:
                iphlpapi.FreeMibTable(table)
            except (AttributeError, OSError):
                pass

        if not found:
            self._network_sampler.reset()
            return None, None
        return self._network_sampler.sample(received, sent)

    # -- internal helpers --

    def _collect_cpu_usage(self):
        """Return CPU busy percentage since the previous sample, if available."""
        idle = _FILETIME()
        kernel = _FILETIME()
        user = _FILETIME()
        try:
            ok = kernel32.GetSystemTimes(
                ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)
            )
        except (AttributeError, OSError):
            self._cpu_sampler.reset()
            return None
        if not ok:
            self._cpu_sampler.reset()
            return None
        idle_ticks = idle.as_int()
        kernel_ticks = kernel.as_int()
        user_ticks = user.as_int()
        # Windows kernel time includes idle time.
        return self._cpu_sampler.sample(kernel_ticks + user_ticks, idle_ticks)

    def _metadata(self):
        from ..models import CollectionMetadata
        return CollectionMetadata(platform=self.platform)

    def _wmi(self, query: str, namespace: str = "root\\cimv2"):
        """Run a WMI query via PowerShell and return parsed JSON records."""
        ps = (
            "$console = [Console]::OutputEncoding;"
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false);"
            f"Get-WmiObject -Namespace '{namespace}' -Query '{query}' | Select-Object * | ConvertTo-Json -Depth 3;"
            "[Console]::OutputEncoding = $console;"
        )
        try:
            result = subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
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
        if isinstance(data, dict):
            return [data]
        if isinstance(data, list):
            return data
        return []

    def _registry_value(self, hive, path, value_name):
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ) as key:
                value, _ = winreg.QueryValueEx(key, value_name)
                return value
        except OSError:
            return None

    def _collect_os(self) -> OsInfo:
        name = self._registry_value(winreg.HKEY_LOCAL_MACHINE,
                                    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                                    "ProductName") or platform.system()
        version = self._registry_value(winreg.HKEY_LOCAL_MACHINE,
                                       r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                                       "DisplayVersion") or platform.release()
        architecture = platform.machine().lower()
        if architecture in ("amd64", "x86_64"):
            architecture = "x86_64"
        elif architecture in ("i386", "i686", "x86"):
            architecture = "x86"
        elif architecture == "arm64":
            architecture = "arm64"
        else:
            architecture = "unknown"
        return OsInfo(name=name, version=version, architecture=architecture,
                      availability=Availability.AVAILABLE)

    def _physical_core_count(self) -> int | None:
        """Count processor-core topology through the native Windows API."""
        try:
            query = kernel32.GetLogicalProcessorInformationEx
            query.argtypes = [
                wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)
            ]
            query.restype = wintypes.BOOL
            required = wintypes.DWORD(0)
            query(0, None, ctypes.byref(required))  # RelationProcessorCore
            if ctypes.get_last_error() != 122 or required.value < 8:
                return None
            buffer = ctypes.create_string_buffer(required.value)
            if not query(0, buffer, ctypes.byref(required)):
                return None
        except (AttributeError, OSError):
            return None

        # Every SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX record begins with
        # Relationship (DWORD) and Size (DWORD). Counting core records avoids
        # depending on processor-group mask layout or logical CPU count.
        offset = 0
        count = 0
        total_size = required.value
        while offset + 8 <= total_size:
            relationship = int.from_bytes(buffer.raw[offset:offset + 4], "little")
            record_size = int.from_bytes(buffer.raw[offset + 4:offset + 8], "little")
            if record_size < 8 or offset + record_size > total_size:
                return None
            if relationship == 0:  # RelationProcessorCore
                count += 1
            offset += record_size
        return count or None

    def _collect_cpu(self) -> CpuInfo:
        """Read processor identity from the Windows system registry first.

        The registry values are populated by Windows itself and do not depend
        on the WMI provider being healthy. WMI is retained as a fallback for
        systems where the native registry identity is incomplete.
        """
        processor_key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        brand = self._registry_value(
            winreg.HKEY_LOCAL_MACHINE, processor_key, "ProcessorNameString"
        ) or platform.processor()
        vendor_raw = self._registry_value(
            winreg.HKEY_LOCAL_MACHINE, processor_key, "VendorIdentifier"
        ) or ""
        logical_count = os.cpu_count() or 1

        if brand:
            return CpuInfo(
                vendor=self._map_cpu_vendor(str(vendor_raw)),
                brand=str(brand).strip(),
                logical_count=logical_count,
                # Physical cores come from GetLogicalProcessorInformationEx;
                # do not infer them from the logical processor count.
                physical_count=self._physical_core_count(),
                max_frequency_mhz=None,
                availability=Availability.AVAILABLE,
            )

        # Optional OS management fallback for incomplete registry data.
        records = self._wmi(
            "SELECT Name, Manufacturer, NumberOfLogicalProcessors, NumberOfCores, MaxClockSpeed "
            "FROM Win32_Processor"
        )
        if records:
            rec = records[0]
            brand = rec.get("Name") or "unknown"
            vendor = self._map_cpu_vendor((rec.get("Manufacturer") or "").lower())
            logical = rec.get("NumberOfLogicalProcessors")
            physical = rec.get("NumberOfCores")
            max_frequency = rec.get("MaxClockSpeed")
            return CpuInfo(
                vendor=vendor,
                brand=brand,
                logical_count=int(logical) if isinstance(logical, (int, float)) else logical_count,
                physical_count=int(physical) if isinstance(physical, (int, float)) else None,
                max_frequency_mhz=float(max_frequency) if isinstance(max_frequency, (int, float)) else None,
                availability=Availability.AVAILABLE,
            )
        return CpuInfo(
            vendor=self._map_cpu_vendor(str(vendor_raw)),
            brand=str(brand or "unknown"),
            logical_count=logical_count,
            availability=Availability.UNAVAILABLE,
        )

    @staticmethod
    def _map_cpu_vendor(raw: str) -> CpuVendor:
        if "intel" in raw:
            return CpuVendor.INTEL
        if "amd" in raw:
            return CpuVendor.AMD
        if "arm" in raw:
            return CpuVendor.ARM
        if "apple" in raw:
            return CpuVendor.APPLE
        if "qualcomm" in raw:
            return CpuVendor.QUALCOMM
        if "nvidia" in raw:
            return CpuVendor.NVIDIA
        return CpuVendor.OTHER

    def _collect_memory(self) -> MemoryInfo:
        status = _MEMORYSTATUSEX()
        status.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return MemoryInfo(
                total_bytes=int(status.ullTotalPhys),
                available_bytes=int(status.ullAvailPhys),
                usage_percent=float(status.dwMemoryLoad),
                availability=Availability.AVAILABLE,
            )
        return MemoryInfo(total_bytes=0, availability=Availability.UNAVAILABLE)

    def _collect_gpus(self):
        """Enumerate display adapters with the native Windows display API first."""
        devices = []
        seen_adapters = set()
        index = 0
        while True:
            display = _DISPLAY_DEVICEW()
            display.cb = ctypes.sizeof(_DISPLAY_DEVICEW)
            try:
                found = user32.EnumDisplayDevicesW(
                    None, index, ctypes.byref(display), 0
                )
            except (AttributeError, OSError):
                break
            if not found:
                break
            model = str(display.DeviceString).strip()
            if model:
                device_id = str(display.DeviceID).upper()
                vendor_raw = (
                    "nvidia" if "VEN_10DE" in device_id
                    else "amd" if "VEN_1002" in device_id or "VEN_1022" in device_id
                    else "intel" if "VEN_8086" in device_id
                    else "qualcomm" if "VEN_5143" in device_id
                    else model.lower()
                )
                # EnumDisplayDevices can expose the same adapter more than
                # once (for example, through multiple display paths). Prefer
                # its Plug-and-Play identity so separate adapters with the
                # same marketing name are retained. Fall back to vendor/model
                # only when Windows provides no device identity.
                adapter_key = (
                    ("pnp", device_id) if device_id
                    else ("model", vendor_raw.casefold(), model.casefold())
                )
                if adapter_key in seen_adapters:
                    index += 1
                    continue
                seen_adapters.add(adapter_key)
                devices.append(GpuDevice(
                    vendor=self._map_gpu_vendor(vendor_raw),
                    model=model,
                    # EnumDisplayDevices identifies adapters but does not
                    # provide reliable dedicated/shared VRAM or driver data.
                    vram_bytes=None,
                    driver_version=None,
                    availability=Availability.AVAILABLE,
                ))
            index += 1

        if devices:
            return tuple(devices)

        # Optional OS management fallback supplies fields the display API
        # does not expose, when the provider is available.
        records = self._wmi(
            "SELECT Name, AdapterRAM, VideoProcessor, DriverVersion "
            "FROM Win32_VideoController"
        )
        for rec in records:
            model = rec.get("Name") or "unknown"
            vendor_raw = (rec.get("VideoProcessor") or "").lower()
            vram = rec.get("AdapterRAM")
            # Win32_VideoController.AdapterRAM is a 32-bit field; maxed values
            # cannot describe modern GPUs with more than 4 GiB of dedicated VRAM.
            vram_bytes = (int(vram) if isinstance(vram, (int, float))
                          and 0 < int(vram) < 0xFFFFFFFF else None)
            driver = rec.get("DriverVersion")
            devices.append(GpuDevice(
                vendor=self._map_gpu_vendor(vendor_raw),
                model=model,
                vram_bytes=vram_bytes,
                driver_version=driver if isinstance(driver, str) else None,
                availability=Availability.AVAILABLE,
            ))
        return tuple(devices)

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
        status = _SYSTEM_POWER_STATUS()
        if kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            ac_line = status.ACLineStatus
            battery_flag = status.BatteryFlag
            ac_present = True if ac_line == 1 else (False if ac_line == 0 else None)
            source = (
                PowerSource.AC if ac_present is True
                else PowerSource.BATTERY if ac_present is False and battery_flag != 128
                else PowerSource.UNKNOWN
            )
            # BatteryFlag 128 means no system battery; 255 means unknown.
            present = battery_flag not in (128, 255)
            charging = bool(battery_flag & 8) if present else None
            charge_pct = status.BatteryLifePercent
            if charge_pct == 255:
                charge_pct = None
            return PowerInfo(
                source=source,
                ac_present=ac_present,
                battery=BatteryInfo(
                    present=present,
                    charging=charging,
                    charge_percent=float(charge_pct) if charge_pct is not None else None,
                    availability=Availability.AVAILABLE,
                ),
                availability=Availability.AVAILABLE,
            )
        return PowerInfo(source=PowerSource.UNKNOWN, availability=Availability.UNAVAILABLE)

    def _collect_thermal_cached(self, refresh_seconds: float = 5.0):
        """Cache native PDH/WMI thermal sensor reads during watch mode."""
        from time import monotonic

        now = monotonic()
        if (self._thermal_cache is not None
                and now - self._thermal_cache_at < refresh_seconds):
            return self._thermal_cache
        self._thermal_cache = self._collect_thermal()
        self._thermal_cache_at = now
        return self._thermal_cache

    def _collect_thermal(self):
        # Prefer Windows' native Thermal Zone Information performance counters.
        # This path does not require WMI. ACPI WMI is an optional fallback only.
        zones = self._thermal_counter.sample()
        if zones:
            return zones

        records = self._wmi(
            "SELECT CurrentTemperature FROM MSAcpi_ThermalZoneTemperature",
            namespace="root\\wmi",
        )
        fallback_zones = []
        for i, rec in enumerate(records):
            temp = rec.get("CurrentTemperature")
            celsius = None
            if isinstance(temp, (int, float)):
                candidate = (float(temp) / 10.0) - 273.15
                if -40.0 <= candidate <= 150.0:
                    celsius = round(candidate, 2)
            fallback_zones.append(ThermalZone(
                id=f"acpi-thermal-{i}",
                temperature_celsius=celsius,
                availability=Availability.AVAILABLE if celsius is not None else Availability.UNAVAILABLE,
            ))
        return tuple(fallback_zones)

    def _collect_storage(self):
        records = self._wmi("SELECT Model, Size, MediaType FROM Win32_DiskDrive")
        devices = []
        for rec in records:
            model = rec.get("Model") or "unknown"
            size = rec.get("Size")
            media = (rec.get("MediaType") or "").lower()
            storage_type = self._map_storage_type(media)
            devices.append(StorageDevice(
                device_id=model,
                type=storage_type,
                size_bytes=int(size) if isinstance(size, (int, float)) else 0,
                model=model,
                availability=Availability.AVAILABLE,
            ))
        return tuple(devices)

    @staticmethod
    def _map_storage_type(raw: str) -> StorageType:
        if "ssd" in raw:
            return StorageType.SSD
        if "nvme" in raw:
            return StorageType.NVME
        if "hdd" in raw or "hard disk" in raw:
            return StorageType.HDD
        if "emmc" in raw:
            return StorageType.EMMC
        if "usb" in raw:
            return StorageType.USB
        return StorageType.UNKNOWN

    def _collect_displays(self):
        devices = []
        index = 0
        while True:
            dd = _DISPLAY_DEVICEW()
            dd.cb = ctypes.sizeof(_DISPLAY_DEVICEW)
            if not user32.EnumDisplayDevicesW(None, index, ctypes.byref(dd), 0):
                break
            if dd.StateFlags & 0x00000001:  # DISPLAY_DEVICE_ACTIVE
                dev_type = DisplayType.BUILTIN if dd.StateFlags & 0x00000008 else DisplayType.EXTERNAL
                # Get resolution via EnumDisplaySettings
                width, height, refresh = self._display_resolution(dd.DeviceName)
                devices.append(DisplayInfo(
                    id=dd.DeviceName,
                    type=dev_type,
                    width_px=width,
                    height_px=height,
                    refresh_rate_hz=refresh,
                    availability=Availability.AVAILABLE,
                ))
            index += 1
        return tuple(devices)

    def _display_resolution(self, device_name: str):
        try:
            from ctypes import wintypes as _w

            class _DEVMODEW(ctypes.Structure):
                _fields_ = [
                    ("dmDeviceName", _w.WCHAR * 32),
                    ("dmSpecVersion", _w.WORD),
                    ("dmDriverVersion", _w.WORD),
                    ("dmSize", _w.WORD),
                    ("dmDriverExtra", _w.WORD),
                    ("dmFields", _w.DWORD),
                    ("dmPosition", _w.POINTL),
                    ("dmDisplayOrientation", _w.DWORD),
                    ("dmDisplayFixedOutput", _w.DWORD),
                    ("dmColor", _w.SHORT),
                    ("dmDuplex", _w.SHORT),
                    ("dmYResolution", _w.SHORT),
                    ("dmTTOption", _w.SHORT),
                    ("dmCollate", _w.SHORT),
                    ("dmFormName", _w.WCHAR * 32),
                    ("dmLogPixels", _w.WORD),
                    ("dmBitsPerPel", _w.DWORD),
                    ("dmPelsWidth", _w.DWORD),
                    ("dmPelsHeight", _w.DWORD),
                    ("dmDisplayFlags", _w.DWORD),
                    ("dmDisplayFrequency", _w.DWORD),
                ]

            dm = _DEVMODEW()
            dm.dmSize = ctypes.sizeof(_DEVMODEW)
            if user32.EnumDisplaySettingsW(device_name, 0xFFFFFFFF, ctypes.byref(dm)):
                return int(dm.dmPelsWidth), int(dm.dmPelsHeight), float(dm.dmDisplayFrequency) or None
        except OSError:
            pass
        return 0, 0, None
