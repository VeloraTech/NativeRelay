"""Public hardware contract API (platform-neutral).

Operations:
  - get_hardware_profile() -> HardwareProfile
  - get_resource_snapshot() -> ResourceSnapshot
  - get_provider_info() -> ProviderInfo

Platform-specific collection lives behind adapters; this module imports no
platform-specific modules at import time. Platform adapters are lazily
registered with the default contract on first use.
"""
from __future__ import annotations

import platform as _platform
import time

from .models import (
    Availability,
    HardwareProfile,
    ProviderInfo,
    ResourceSnapshot,
)


class HardwareContract:
    """Facade over platform hardware adapters.

    Adapters are registered per platform and return platform-neutral models.
    Unknown platforms degrade gracefully with unsupported availability states.
    """

    def __init__(self, adapters: dict[str, "HardwareAdapter"] | None = None):
        self._adapters = dict(adapters or {})

    def register_adapter(self, platform: str, adapter: "HardwareAdapter") -> None:
        """Register a platform adapter (lowercase platform id)."""
        if not isinstance(platform, str) or not platform:
            raise ValueError("platform is required")
        self._adapters[platform.lower()] = adapter

    def get_provider_info(self) -> ProviderInfo:
        """Return provider and contract identification."""
        return ProviderInfo()

    def _ensure_adapter(self, target: str) -> None:
        """Lazily register the platform adapter for the running platform."""
        if target in self._adapters:
            return
        if target == "windows":
            try:
                from .platform.windows import WindowsHardwareAdapter
                self.register_adapter("windows", WindowsHardwareAdapter())
            except ImportError:
                pass
        elif target == "linux":
            try:
                from .platform.linux import LinuxHardwareAdapter
                self.register_adapter("linux", LinuxHardwareAdapter())
            except ImportError:
                pass
        elif target == "darwin":
            try:
                from .platform.darwin import DarwinHardwareAdapter
                self.register_adapter("darwin", DarwinHardwareAdapter())
            except ImportError:
                pass

    def get_hardware_profile(self, platform: str | None = None) -> HardwareProfile:
        """Collect the static hardware profile for the given platform.

        platform defaults to the running platform. Unknown platforms return a
        profile with all subsystems marked unsupported.
        """
        target = (platform or _platform.system().lower())
        self._ensure_adapter(target)
        adapter = self._adapters.get(target)
        if adapter is None:
            return _unsupported_profile(target)
        return adapter.get_hardware_profile()

    def get_resource_snapshot(
        self,
        platform: str | None = None,
        *,
        wait_until_ready: bool = True,
        timeout: float = 3.0,
        poll_interval: float = 0.2,
    ) -> ResourceSnapshot:
        """Collect a snapshot, waiting for initial rate baselines by default.

        Unavailable metrics have terminal availability states. Metrics still
        establishing their first valid sample are marked INITIALIZING. Set
        wait_until_ready=False to receive that immediate partial snapshot.
        """
        if not isinstance(wait_until_ready, bool):
            raise TypeError("wait_until_ready must be a bool")
        if timeout < 0:
            raise ValueError("timeout must be non-negative")
        if poll_interval <= 0:
            raise ValueError("poll_interval must be positive")
        target = (platform or _platform.system().lower())
        self._ensure_adapter(target)
        adapter = self._adapters.get(target)
        if adapter is None:
            return _unsupported_snapshot()
        snapshot = adapter.get_resource_snapshot()
        if not wait_until_ready or snapshot.is_ready:
            return snapshot

        deadline = time.monotonic() + timeout
        while not snapshot.is_ready:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                pending = [
                    name for name, status in snapshot.metric_availability.items()
                    if status.value == "initializing"
                ]
                raise TimeoutError(
                    "NativeRelay initial resource sampling timed out; "
                    f"still initializing: {', '.join(pending)}. "
                    "Use wait_until_ready=False to inspect the partial snapshot."
                )
            time.sleep(min(poll_interval, remaining))
            snapshot = adapter.get_resource_snapshot()
        return snapshot


def _unsupported_profile(platform: str) -> HardwareProfile:
    from .models import (
        CollectionMetadata,
        CpuInfo,
        CpuVendor,
        DisplayInfo,
        DisplayType,
        GpuDevice,
        GpuVendor,
        MemoryInfo,
        OsInfo,
        PowerInfo,
        PowerSource,
        StorageDevice,
        StorageType,
        ThermalZone,
    )

    return HardwareProfile(
        metadata=CollectionMetadata(platform=platform),
        os=OsInfo(name="unknown", version="unknown", architecture="unknown",
                  availability=Availability.UNSUPPORTED),
        cpu=CpuInfo(vendor=CpuVendor.UNKNOWN, brand="unknown", logical_count=0,
                    availability=Availability.UNSUPPORTED),
        memory=MemoryInfo(total_bytes=0, availability=Availability.UNSUPPORTED),
        gpus=(),
        power=PowerInfo(source=PowerSource.UNKNOWN, availability=Availability.UNSUPPORTED),
        thermal=(),
        storage=(),
        displays=(),
    )


def _unsupported_snapshot() -> ResourceSnapshot:
    return ResourceSnapshot(availability=Availability.UNSUPPORTED)


class HardwareAdapter:
    """Interface for platform hardware adapters.

    Implementations live in platform-specific modules and must not be imported
    by the neutral contract layer.
    """

    def get_hardware_profile(self) -> HardwareProfile:
        raise NotImplementedError

    def get_resource_snapshot(self) -> ResourceSnapshot:
        raise NotImplementedError


# Default contract instance for module-level convenience functions.
_default_contract = HardwareContract()


def get_hardware_profile(platform: str | None = None) -> HardwareProfile:
    """Collect the static hardware profile for the given platform."""
    return _default_contract.get_hardware_profile(platform)


def get_resource_snapshot(
    platform: str | None = None,
    *,
    wait_until_ready: bool = True,
    timeout: float = 3.0,
    poll_interval: float = 0.2,
) -> ResourceSnapshot:
    """Collect a ready resource snapshot unless explicitly asked not to wait."""
    return _default_contract.get_resource_snapshot(
        platform,
        wait_until_ready=wait_until_ready,
        timeout=timeout,
        poll_interval=poll_interval,
    )


def get_provider_info() -> ProviderInfo:
    """Return provider and contract identification."""
    return _default_contract.get_provider_info()
