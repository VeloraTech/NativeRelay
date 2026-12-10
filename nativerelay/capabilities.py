"""Unified capability reporting for event collectors and information providers.

This is an additive reporting layer. It deliberately does not change the v1 Event,
Capability, hardware-profile, resource-snapshot, or JSONL event contracts.
"""
from __future__ import annotations

import json
import platform
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class CapabilityKind(str, Enum):
    EVENT = "event"
    SNAPSHOT = "snapshot"
    STREAM = "stream"


_VALID_STATES = {
    "supported", "available", "degraded", "permission_denied",
    "unavailable", "unsupported", "not_applicable", "estimated", "error",
}


@dataclass(frozen=True)
class CapabilityDescriptor:
    """A normalized description of one observable or information capability."""

    name: str
    domain: str
    kind: CapabilityKind
    status: str
    reason: str
    scope: str = "host"
    source: str = "native"
    attribution: str = "not_applicable"

    def __post_init__(self):
        for name in ("name", "domain", "reason", "scope", "source", "attribution"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name):
                raise ValueError(f"{name} is required")
        if not isinstance(self.kind, CapabilityKind):
            object.__setattr__(self, "kind", CapabilityKind(self.kind))
        if self.status not in _VALID_STATES:
            raise ValueError(f"unsupported capability status: {self.status}")

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["kind"] = self.kind.value
        return value


@dataclass(frozen=True)
class CapabilityReport:
    """Point-in-time report covering available event and information providers."""

    platform: str
    capabilities: tuple[CapabilityDescriptor, ...]
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        if not isinstance(self.platform, str) or not self.platform:
            raise ValueError("platform is required")
        if not all(isinstance(item, CapabilityDescriptor) for item in self.capabilities):
            raise ValueError("capabilities must contain CapabilityDescriptor values")
        try:
            parsed = datetime.fromisoformat(self.generated_at.replace("Z", "+00:00"))
            if parsed.utcoffset() is None:
                raise ValueError("timezone required")
        except (ValueError, AttributeError) as exc:
            raise ValueError("generated_at must be timezone-aware ISO-8601") from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_type": "nativerelay.capabilities",
            "schema_version": 1,
            "platform": self.platform,
            "generated_at": self.generated_at,
            "capabilities": [item.to_dict() for item in self.capabilities],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=True, sort_keys=True)


def _availability(value) -> str:
    return getattr(value, "value", str(value))


def _static_descriptor(name: str, domain: str, value, source: str) -> CapabilityDescriptor:
    state = _availability(value.availability)
    return CapabilityDescriptor(
        name=name, domain=domain, kind=CapabilityKind.SNAPSHOT, status=state,
        reason=("Collected from the native platform adapter." if state == "available"
                else f"The platform adapter reported {state}."),
        source=source,
    )


def _dynamic_descriptor(name: str, domain: str, value, snapshot, source: str) -> CapabilityDescriptor:
    if value is not None:
        state = _availability(snapshot.availability)
        if state in ("unavailable", "unsupported", "permission_denied", "error"):
            state = "degraded"
        reason = "A value was returned by the resource provider."
    else:
        overall = _availability(snapshot.availability)
        state = overall if overall != "available" else "unavailable"
        reason = ("The current provider did not return this metric."
                  if state == "unavailable" else f"The provider reported {state}.")
    return CapabilityDescriptor(
        name=name, domain=domain, kind=CapabilityKind.SNAPSHOT, status=state,
        reason=reason, source=source,
    )


def build_capability_report(*, collector=None, hardware_profile=None,
                            resource_snapshot=None) -> CapabilityReport:
    """Build a unified report; supplied objects allow deterministic offline tests."""
    from .hardware import get_hardware_profile, get_resource_snapshot

    platform_name = platform.system().lower() or "unknown"
    descriptors: list[CapabilityDescriptor] = []

    if collector is not None:
        source = getattr(collector, "name", collector.__class__.__name__)
        for capability in collector.capabilities:
            event_type = capability.event_type.value
            domain = event_type.split(".", 1)[0]
            descriptors.append(CapabilityDescriptor(
                name=event_type, domain=domain, kind=CapabilityKind.EVENT,
                status=capability.status.value, reason=capability.reason,
                scope=capability.scope, source=source,
                attribution=capability.attribution,
            ))

    profile_error = False
    if hardware_profile is None:
        try:
            hardware_profile = get_hardware_profile()
        except Exception:
            profile_error = True
    snapshot_error = False
    if resource_snapshot is None:
        try:
            resource_snapshot = get_resource_snapshot()
        except Exception:
            snapshot_error = True

    if profile_error:
        descriptors.append(CapabilityDescriptor(
            name="hardware.profile", domain="hardware", kind=CapabilityKind.SNAPSHOT,
            status="error", reason="The native hardware provider failed during collection.",
        ))
    if snapshot_error:
        descriptors.append(CapabilityDescriptor(
            name="resources.snapshot", domain="resources", kind=CapabilityKind.SNAPSHOT,
            status="error", reason="The native resource provider failed during collection.",
        ))

    if hardware_profile is not None:
        platform_name = hardware_profile.metadata.platform or platform_name
        source = hardware_profile.metadata.collector or "native"
        descriptors.extend((
            _static_descriptor("hardware.os", "hardware", hardware_profile.os, source),
            _static_descriptor("hardware.cpu", "hardware", hardware_profile.cpu, source),
            _static_descriptor("hardware.memory", "hardware", hardware_profile.memory, source),
        ))
        gpu_state = "available" if hardware_profile.gpus else "unavailable"
        descriptors.append(CapabilityDescriptor(
            name="hardware.gpu", domain="hardware", kind=CapabilityKind.SNAPSHOT,
            status=gpu_state,
            reason=("GPU device information was collected." if hardware_profile.gpus
                    else "The adapter did not report a GPU device."),
            source=source,
        ))
        power = hardware_profile.power
        descriptors.append(CapabilityDescriptor(
            name="hardware.power", domain="hardware", kind=CapabilityKind.SNAPSHOT,
            status=_availability(power.availability) if power else "unavailable",
            reason="Power and battery information from the platform adapter.",
            source=source,
        ))
        battery = power.battery if power else None
        descriptors.append(CapabilityDescriptor(
            name="hardware.battery", domain="hardware", kind=CapabilityKind.SNAPSHOT,
            status=(_availability(battery.availability) if battery and battery.present else
                    ("not_applicable" if power and power.availability.value == "available" else "unavailable")),
            reason=("Battery information was collected." if battery
                    else "No battery information was reported."),
            source=source,
        ))
        for name, items in (("hardware.thermal", hardware_profile.thermal),
                            ("hardware.storage", hardware_profile.storage),
                            ("hardware.displays", hardware_profile.displays)):
            descriptors.append(CapabilityDescriptor(
                name=name, domain="hardware", kind=CapabilityKind.SNAPSHOT,
                status=("available" if items else "unavailable"),
                reason=("The adapter returned one or more records." if items
                        else "The adapter returned no records for this category."),
                source=source,
            ))

    if resource_snapshot is not None:
        source = "native-resource-provider"
        metrics = (
            ("resources.cpu_usage", "cpu_usage_percent"),
            ("resources.memory_usage", "memory_usage_percent"),
            ("resources.disk_read", "disk_read_bytes_per_sec"),
            ("resources.disk_write", "disk_write_bytes_per_sec"),
            ("resources.network_sent", "network_sent_bytes_per_sec"),
            ("resources.network_received", "network_recv_bytes_per_sec"),
            ("resources.battery_charge", "battery_charge_percent"),
            ("resources.battery_charging", "battery_charging"),
            ("resources.temperature", "temperature_celsius"),
        )
        for name, attribute in metrics:
            descriptors.append(_dynamic_descriptor(
                name, "resources", getattr(resource_snapshot, attribute), resource_snapshot, source
            ))

    return CapabilityReport(platform=platform_name, capabilities=tuple(descriptors))


def get_capability_report(*, collector=None) -> CapabilityReport:
    """Collect a point-in-time capability report for native providers.

    Pass a started event collector to include its live event capabilities.
    Hardware and resource-provider capabilities are collected automatically.
    """
    return build_capability_report(collector=collector)
