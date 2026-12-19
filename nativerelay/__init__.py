"""NativeRelay platform-neutral system telemetry API.

Existing event APIs remain stable; information-provider helpers are additive.
"""

__version__ = "0.5.2"
from .model import Capability, CollectorStatus, Event, EventType, Process, Resource
from .stream import EventStream, StreamClosed
from .hardware import get_hardware_profile, get_resource_snapshot, get_provider_info
from .capabilities import (
    CapabilityDescriptor,
    CapabilityKind,
    CapabilityReport,
    build_capability_report,
    get_capability_report,
)

__all__ = [
    "__version__",
    "Capability", "CollectorStatus", "Event", "EventType", "Process", "Resource",
    "EventStream", "StreamClosed",
    "get_hardware_profile", "get_resource_snapshot", "get_provider_info",
    "CapabilityDescriptor", "CapabilityKind", "CapabilityReport",
    "build_capability_report", "get_capability_report",
]
