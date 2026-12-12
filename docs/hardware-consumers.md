# Hardware API consumers

NativeRelay owns and maintains the hardware API. Applications consume it through the stable, platform-neutral `nativerelay.hardware` package; consumer-specific names do not appear in NativeRelay's contract IDs, models, schema or package API.

## Python interface

```python
from nativerelay.hardware import (
    get_hardware_profile,
    get_resource_snapshot,
)

hardware = get_hardware_profile()

# Waits for initial CPU/disk/network counter samples (3-second default timeout).
resources = get_resource_snapshot()

# Immediate mode is available when the consumer can handle per-metric states.
partial_resources = get_resource_snapshot(wait_until_ready=False)
```

The normal snapshot call does not expose the first counter-baseline nulls as if
they were completed readings. It waits until interval-based metrics have a
valid first sample, or raises `TimeoutError` if readiness cannot be reached.
Immediate mode returns `metric_availability` and `ready=False` for any metric
still initializing; consumers should inspect these fields before using null
values. Metrics that are unsupported or unavailable do not block readiness.

Consumers can use the typed Python models or serialize them with `.to_dict()` / `.to_json()`.

## Known consumer

**GLB Viewer** is one consumer of NativeRelay hardware and resource telemetry. It may use host facts as one input to its own graphics capability and adaptive-rendering decisions. Browser/WebGL capabilities and actual rendering performance remain the responsibility of the viewer, not NativeRelay.

Other developer tools and applications can use the same API without a GLB Viewer dependency.
