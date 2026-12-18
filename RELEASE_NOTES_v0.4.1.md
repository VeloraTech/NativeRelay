# NativeRelay v0.4.1 — Stable Release

NativeRelay v0.4.1 is a patch release focused on network-identity privacy, broker reliability, platform validation, and diagnostics across the existing Linux and Windows implementations.

## Highlights

- Adds the token-first network identity consumer API using pseudonymous identifiers.
- Keeps raw IP/MAC disclosure behind a separate `network.identity.read` permission and distinct OS authorization; token permission does not grant raw access.
- Integrates the Linux privacy broker runtime manager and fail-closed prerequisite checks.
- Hardens Windows consumer namespace handling and improves safe tokenization diagnostics.
- Adds a WSL-compatible Linux platform smoke suite and improves the direct Windows smoke-test script so it imports the checked-out package reliably.
- Adds regression coverage proving a token grant cannot authorize raw disclosure.
- Documents exactly which Linux and Windows checks passed, were skipped, or were blocked by host limitations.

## Platform validation

- **Windows:** Windows Server 2022 and 2025 CI passed. Native Windows interactive token and raw-disclosure smoke tests passed on the maintainer's Windows session.
- **Linux:** Ubuntu 22.04 and 24.04 CI passed. CN_PROC live process lifecycle integration passed on both. The CI fanotify integration did not receive the expected scoped event and is not claimed as verified.
- **WSL2:** four platform smoke checks passed; CN_PROC lifecycle and fanotify event delivery were blocked by the WSL/kernel environment. Interactive Polkit authorization was blocked because the tested WSL session had no active logind session or supported Polkit agent.
- **macOS:** broker and native authorization support remain unsupported.

See [Platform validation](docs/platform-validation.md) and [Linux support](docs/linux-support.md) for full evidence and limitations.

## Install

```bash
python -m pip install nativerelay==0.4.1
nativerelay --version
```

## Compatibility and dependencies

- Python 3.11 or newer.
- No new runtime dependencies.
- Existing Linux and Windows platform-specific capabilities and limitations remain in effect.

## Security boundary

Token reads return pseudonymous identifiers only. Raw network identity requires the distinct raw-disclosure grant and OS authorization. Do not treat tokens as anonymous data: they remain linkable within their consumer namespace and should be handled as sensitive metadata.
