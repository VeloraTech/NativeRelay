# NativeRelay v0.5.0 — Feature Release

NativeRelay v0.5.0 is the feature release following v0.4.0. Across the 82 commits since v0.4.0, the project adds a hardware/resource API, privacy-preserving network identity APIs, native broker integrations, and expanded platform validation. No breaking change is intended.

## Highlights

- Adds a normalized hardware profile contract and resource snapshot APIs, with Linux, Windows, and platform-dependent macOS adapter coverage.
- Adds token-first network identity consumer APIs that return pseudonymous identifiers.
- Keeps raw IP/MAC disclosure behind a distinct `network.identity.read` permission and separate OS authorization; token permission never grants raw access.
- Adds Linux and Windows native privacy brokers, protected grant state, OS-backed secret storage, and platform-specific consent flows.
- Adds Linux privacy runtime diagnostics and lifecycle management with fail-closed checks for required OS authorization prerequisites.
- Hardens Windows consumer namespaces and improves safe tokenization diagnostics.
- Adds WSL-compatible Linux platform smoke coverage and regression tests for token/raw permission separation.
- Documents actual test results and environment restrictions rather than treating skipped or blocked checks as passes.

## Platform validation

- **Windows:** Windows Server 2022 and 2025 CI passed. Native Windows interactive token and raw-disclosure smoke tests passed on the maintainer's Windows session.
- **Linux:** Ubuntu 22.04 and 24.04 CI passed. CN_PROC live process lifecycle integration passed on both. The CI fanotify integration did not receive the expected scoped event and is not claimed as verified.
- **WSL2:** four platform smoke checks passed; CN_PROC lifecycle and fanotify event delivery were blocked by the WSL/kernel environment. Interactive Polkit authorization was blocked because the tested WSL session had no active logind session or supported Polkit agent.
- **macOS:** the hardware adapter is present with platform-dependent field coverage, but the event collector and network-identity broker/authorization path remain unsupported.

See [Platform validation](docs/platform-validation.md), [Hardware validation](docs/hardware-validation.md), and [Linux support](docs/linux-support.md) for exact evidence and limitations.

## Install

```bash
python -m pip install nativerelay==0.5.0
nativerelay --version
```

## Compatibility and dependencies

- Python 3.11 or newer.
- No new runtime dependencies.
- Existing Linux and Windows event-collector capabilities and their documented limitations remain in effect.

## Security boundary

Token reads return pseudonymous identifiers only. Raw network identity requires the distinct raw-disclosure grant and OS authorization. Tokens remain linkable within their consumer namespace and must be handled as sensitive metadata. The hardware profile does not include raw network identity.
