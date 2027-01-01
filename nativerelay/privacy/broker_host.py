"""NativeRelay-owned local privacy broker host.

Run this as the dedicated per-user process via the nativerelay-broker entry
point. The process owns the listener, peer-identity provider construction,
consent presenter and the single-writer protected grant store.
"""
from __future__ import annotations

import platform
import signal
import socket
import os
import sys

from .platform_consent import create_platform_consent_presenter
from .protected_state import ProtectedGrantStateStore
from .secret_store import create_platform_secret_store
from .linux_ipc import LinuxUnixBrokerServer
from .windows_ipc import WindowsNamedPipeBrokerServer
from .macos_ipc import MacOSUnixBrokerServer


def _preflight_linux_peer_pidfd() -> None:
    """Require kernel peer-pidfd support before exposing the Linux listener."""
    if not hasattr(socket, "SO_PEERCRED"):
        raise OSError("Linux SO_PEERCRED support is unavailable")
    left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        pidfd = left.getsockopt(socket.SOL_SOCKET, 77)  # SO_PEERPIDFD, Linux 6.5+
        if isinstance(pidfd, bytes):
            import struct
            pidfd = struct.unpack("i", pidfd)[0]
        if not isinstance(pidfd, int) or pidfd < 0:
            raise OSError("kernel did not return a peer pidfd")
        try:
            if os.readlink(f"/proc/self/fd/{pidfd}") != "anon_inode:[pidfd]":
                raise OSError("kernel peer-pidfd result is not a pidfd")
        finally:
            os.close(pidfd)
    finally:
        left.close()
        right.close()


def _build_server():
    secret_store = create_platform_secret_store()
    state_store = ProtectedGrantStateStore(secret_store)
    # Validate vault availability and any restored payload before binding IPC.
    state_store.load()
    presenter = create_platform_consent_presenter()
    # Do not expose a listener if this session cannot display NativeRelay UI.
    presenter.preflight()
    system = platform.system()
    if system == "Linux":
        _preflight_linux_peer_pidfd()
        return LinuxUnixBrokerServer(presenter=presenter, state_store=state_store, secret_store=secret_store)
    if system == "Windows":
        return WindowsNamedPipeBrokerServer(presenter=presenter, state_store=state_store, secret_store=secret_store)
    if system == "Darwin":
        return MacOSUnixBrokerServer(presenter=presenter, state_store=state_store, secret_store=secret_store)
    raise OSError("the network-identity broker supports Linux, Windows, and macOS only")


def main() -> int:
    server = None

    def stop(_signum=None, _frame=None):
        if server is not None:
            server.close()

    try:
        server = _build_server()
        server.start()
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, stop)
        if hasattr(signal, "SIGINT"):
            signal.signal(signal.SIGINT, stop)
        print(
            "NativeRelay privacy broker listening; explicit desktop consent is required.",
            file=sys.stderr,
        )
        server.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        # Do not print request contents or peer identity data.
        print(
            f"nativerelay-broker: startup or runtime failure ({type(exc).__name__})",
            file=sys.stderr,
        )
        return 3
    finally:
        if server is not None:
            server.close()


if __name__ == "__main__":
    raise SystemExit(main())
