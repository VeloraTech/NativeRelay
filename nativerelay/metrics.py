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
