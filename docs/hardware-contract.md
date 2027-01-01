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

Temperature depends on what the operating system and device expose. NativeRelay does not guess CPU or GPU temperature from unrelated readings.

## CLI

\`\`\`sh
nativerelay hardware
nativerelay hardware --json
nativerelay hardware --watch
\`\`\`

The watch command prints repeated resource snapshots. Use \`--json\` for machine-readable output.

## Privacy and platform coverage

Hardware collection is local. The hardware profile does not include serial numbers, usernames, MAC addresses or raw IP addresses. Network identity is a separate opt-in API; raw disclosure requires its own approval.

Windows, Linux and macOS have hardware adapters. On macOS, CPU utilization is sampled through native Mach host processor counters; the first sample establishes a baseline and therefore has no CPU percentage yet. Memory availability uses the page size reported by `vm_stat` rather than assuming 4 KiB pages. Battery state is read through `pmset`, with battery-less Macs represented as not applicable. Disk throughput uses cumulative physical-device byte statistics from the I/O Registry, and network throughput uses BSD interface byte counters; both require a baseline sample before rates are available. Storage identification uses `diskutil` whole-disk metadata, and GPU/display identification uses structured `system_profiler` records. The adapter does not currently expose GPU utilization or temperature: macOS does not provide a stable, general-purpose unprivileged public sensor interface for those readings across supported hardware, so NativeRelay reports temperature as unsupported rather than invoking private APIs or guessing. The adapter has automated tests on GitHub-hosted macOS Intel and Apple Silicon runners, but hosted CI is not a substitute for a physical-device check across real Mac models. See [platform support](platform-support.md) for the current verification summary.
