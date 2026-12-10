"""Small, dependency-free samplers shared by native resource adapters."""
from __future__ import annotations

from threading import Lock


class CpuUsageSampler:
    """Calculate CPU busy percentage from cumulative total and idle counters.

    The first sample establishes a baseline and returns None. Later samples
    return the percentage over the interval between calls.
    """

    def __init__(self):
        self._previous: tuple[int, int] | None = None
        self._lock = Lock()

    def sample(self, total: int, idle: int) -> float | None:
        if not isinstance(total, int) or not isinstance(idle, int):
            return None
        if total < 0 or idle < 0 or idle > total:
            return None
        with self._lock:
            previous = self._previous
            self._previous = (total, idle)
        if previous is None:
            return None
        total_delta = total - previous[0]
        idle_delta = idle - previous[1]
        if total_delta <= 0 or idle_delta < 0 or idle_delta > total_delta:
            return None
        return round(((total_delta - idle_delta) / total_delta) * 100.0, 2)


class DiskIoSampler:
    """Convert cumulative disk byte counters into interval throughput.

    The first valid sample establishes a baseline and returns (None, None).
    Counter resets or invalid intervals return unavailable values and reset
    the baseline. Rates are expressed in bytes per second.
    """

    def __init__(self):
        from time import monotonic
        self._clock = monotonic
        self._previous = None
        self._lock = Lock()

    def reset(self):
        """Discard the current baseline after a source becomes unavailable."""
        with self._lock:
            self._previous = None

    def sample(self, read_bytes: int | None, write_bytes: int | None, now: float | None = None):
        from math import isfinite
        if (not isinstance(read_bytes, int) or isinstance(read_bytes, bool)
                or not isinstance(write_bytes, int) or isinstance(write_bytes, bool)
                or read_bytes < 0 or write_bytes < 0):
            self.reset()
            return None, None
        timestamp = self._clock() if now is None else now
        if not isinstance(timestamp, (int, float)) or not isfinite(timestamp):
            self.reset()
            return None, None
        with self._lock:
            previous = self._previous
            self._previous = (read_bytes, write_bytes, float(timestamp))
        if previous is None:
            return None, None
        read_delta = read_bytes - previous[0]
        write_delta = write_bytes - previous[1]
        elapsed = float(timestamp) - previous[2]
        if elapsed <= 0 or read_delta < 0 or write_delta < 0:
            return None, None
        return round(read_delta / elapsed, 2), round(write_delta / elapsed, 2)



class NetworkIoSampler:
    """Convert cumulative network byte counters into interval throughput.

    The first sample establishes a baseline. Counter resets, invalid values,
    and unavailable sources return (None, None) and safely reset the baseline.
    Rates are expressed in bytes per second.
    """

    def __init__(self):
        from time import monotonic
        self._clock = monotonic
        self._previous = None
        self._lock = Lock()

    def reset(self):
        with self._lock:
            self._previous = None

    def sample(self, received_bytes: int | None, sent_bytes: int | None,
               now: float | None = None) -> tuple[float | None, float | None]:
        from math import isfinite

        if (not isinstance(received_bytes, int) or isinstance(received_bytes, bool)
                or not isinstance(sent_bytes, int) or isinstance(sent_bytes, bool)
                or received_bytes < 0 or sent_bytes < 0):
            self.reset()
            return None, None
        timestamp = self._clock() if now is None else now
        if not isinstance(timestamp, (int, float)) or not isfinite(timestamp):
            self.reset()
            return None, None
        with self._lock:
            previous = self._previous
            self._previous = (received_bytes, sent_bytes, float(timestamp))
        if previous is None:
            return None, None
        received_delta = received_bytes - previous[0]
        sent_delta = sent_bytes - previous[1]
        elapsed = float(timestamp) - previous[2]
        if elapsed <= 0 or received_delta < 0 or sent_delta < 0:
            return None, None
        return round(received_delta / elapsed, 2), round(sent_delta / elapsed, 2)


def parse_linux_network_dev(content: str) -> tuple[int | None, int | None]:
    """Return aggregate received/sent bytes from Linux /proc/net/dev.

    Loopback is excluded. Other interfaces are included because virtual,
    bridge, and tunnel interfaces are valid network endpoints; environments
    that expose layered interfaces may therefore count the same traffic at
    more than one layer.
    """
    received_total = 0
    sent_total = 0
    found = False
    for line in content.splitlines():
        if ":" not in line:
            continue
        name, counters = line.split(":", 1)
        if name.strip() == "lo":
            continue
        fields = counters.split()
        if len(fields) < 9:
            continue
        try:
            received = int(fields[0])
            sent = int(fields[8])
        except (ValueError, IndexError):
            continue
        if received < 0 or sent < 0:
            continue
        received_total += received
        sent_total += sent
        found = True
    return (received_total, sent_total) if found else (None, None)


def parse_linux_diskstats(content: str, partitions=()) -> tuple[int | None, int | None]:
    """Return whole-device read/write bytes from Linux /proc/diskstats.

    Linux reports sectors in 512-byte units. Known partitions and common
    virtual/stacked devices are excluded to reduce duplicate accounting.
    """
    partition_names = set(partitions)
    read_sectors = 0
    write_sectors = 0
    valid_devices = 0
    excluded_prefixes = ("loop", "ram", "dm-", "md", "zram", "fd", "sr")
    for line in content.splitlines():
        fields = line.split()
        if len(fields) < 10:
            continue
        name = fields[2]
        if name in partition_names or name.startswith(excluded_prefixes):
            continue
        try:
            read_sectors += int(fields[5])
            write_sectors += int(fields[9])
            valid_devices += 1
        except ValueError:
            continue
    if not valid_devices:
        return None, None
    return read_sectors * 512, write_sectors * 512


def sum_windows_physical_disk_rates(records) -> tuple[int | None, int | None]:
    """Sum per-device Windows formatted counters without double-counting _Total."""
    read_total = 0
    write_total = 0
    found = False
    for record in records:
        if str(record.get("Name", "")).strip().lower() == "_total":
            continue
        try:
            read_value = int(record.get("DiskReadBytesPersec"))
            write_value = int(record.get("DiskWriteBytesPersec"))
        except (TypeError, ValueError):
            continue
        if read_value < 0 or write_value < 0:
            continue
        read_total += read_value
        write_total += write_value
        found = True
    return (read_total, write_total) if found else (None, None)



def parse_windows_filesystem_disk_rates(records) -> tuple[float | None, float | None]:
    """Read already-formatted Windows FileSystem Disk Activity rates.

    Get-Counter exposes CookedValue in bytes per second for these rate
    counters. Only the _Total instance is requested by the adapter. Status 0
    is the Windows success status; invalid or missing samples remain None.
    """
    from math import isfinite

    read_rate = None
    write_rate = None
    for record in records:
        path = str(record.get("Path", "")).lower()
        try:
            status = int(record.get("Status"))
            value = float(record.get("CookedValue"))
        except (TypeError, ValueError, OverflowError):
            continue
        if status != 0 or not isfinite(value) or value < 0:
            continue
        if path.endswith("\\filesystem bytes read"):
            read_rate = round(value, 2)
        elif path.endswith("\\filesystem bytes written"):
            write_rate = round(value, 2)
    return read_rate, write_rate
