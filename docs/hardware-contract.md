# Hardware API

The hardware API gives an application a local snapshot of the machine and readings that can change over time. It is separate from process and file events. Collection is read-only and does not require Endpoint Security.

## Get started

\`\`\`python
from nativerelay.hardware import (
    get_hardware_profile,
    get_resource_snapshot,
)

profile = get_hardware_profile()
resources = get_resource_snapshot()
\`\`\`

The profile contains information such as the operating system, CPU, memory, graphics adapters, battery, storage and displays where available.

The resource snapshot contains changing readings such as CPU and memory use, disk and network throughput, battery state and temperature where the system exposes it.

## Readings and missing values

Some readings need more than one sample to calculate a rate. By default, \`get_resource_snapshot()\` waits up to three seconds for those readings. It raises \`TimeoutError\` if they do not become ready.

If your application can handle an initial or incomplete reading, use:

\`\`\`python
resources = get_resource_snapshot(wait_until_ready=False)
\`\`\`

Check \`metric_availability\` and \`ready\` before using values. A missing value is not the same as zero.

Temperature depends on what the operating system and device expose. NativeRelay does not guess CPU or GPU temperature from unrelated readings. On macOS, the public Foundation `NSProcessInfo.thermalState` API reports system thermal pressure (`nominal`, `fair`, `serious`, or `critical`); this is not a sensor temperature and is exposed separately as `thermal_state`. It requires no administrator privileges.

GPU identification and any explicitly reported VRAM remain part of the static hardware profile. macOS does not currently expose a stable, general-purpose public API for system-wide GPU utilization across Intel and Apple Silicon hardware. NativeRelay therefore reports `gpu_utilization_percent` as unsupported on macOS rather than reading undocumented IOKit properties, requiring privileged `powermetrics`, or inventing a value.

## CLI

\`\`\`sh
nativerelay hardware
nativerelay hardware --json
nativerelay hardware --watch
\`\`\`

The watch command prints repeated resource snapshots. Use \`--json\` for machine-readable output.

## Privacy and platform coverage

Hardware collection is local. The hardware profile does not include serial numbers, usernames, MAC addresses or raw IP addresses. Network identity is a separate opt-in API; raw disclosure requires its own approval.

Windows, Linux and macOS have hardware adapters. On macOS, CPU utilization is sampled through native Mach host processor counters; the first sample establishes a baseline and therefore has no CPU percentage yet. Memory availability uses the page size reported by `vm_stat` rather than assuming 4 KiB pages. Battery state is read through `pmset`, with battery-less Macs represented as not applicable. Disk throughput uses cumulative physical-device byte statistics from the I/O Registry, and network throughput uses BSD interface byte counters; both require a baseline sample before rates are available. Storage identification uses `diskutil` whole-disk metadata, and GPU/display identification uses structured `system_profiler` records. The adapter exposes system thermal pressure through the public Foundation API, but not an exact CPU/GPU temperature. GPU utilization remains unsupported because there is no stable, general-purpose public unprivileged API across supported Mac hardware. NativeRelay does not invoke private APIs or privileged `powermetrics`. The adapter has automated tests on GitHub-hosted macOS Intel and Apple Silicon runners, but hosted CI is not a substitute for a physical-device check across real Mac models. See [platform support](platform-support.md) for the current verification summary.


## GPU utilization

\`ResourceSnapshot.gpu_utilization_percent\` reports the busiest discovered GPU engine/device rather than summing percentages across independent engines.

- Windows: native PDH/WDDM GPU Engine counters, aggregating process-scoped instances by physical engine.
- Linux: AMD \`gpu_busy_percent\`, Intel DRM cumulative engine-busy counters, and an optional NVIDIA \`nvidia-smi\` query fallback. The first Intel sample establishes a baseline.
- macOS: explicitly unsupported. Public Metal APIs expose workload/device counters to participating applications, not a stable system-wide utilization metric. NativeRelay does not use private IOAccelerator properties or privileged \`powermetrics\`.
