"""NativeRelay-owned local privacy broker host.

Run this as the dedicated per-user process via the nativerelay-broker entry
point. The process owns the listener, peer-identity provider construction,
consent presenter and the single-writer protected grant store.
"""
from __future__ import annotations

import platform
import sys
import threading

from .consent import TkConsentPresenter
from .protected_state import ProtectedGrantStateStore
from .secret_store import create_platform_secret_store
from .linux_ipc import LinuxUnixBrokerServer
from .windows_ipc import WindowsNamedPipeBrokerServer


def _build_server():
    secret_store = create_platform_secret_store()
    state_store = ProtectedGrantStateStore(secret_store)
    presenter = TkConsentPresenter()
    # Do not expose a listener if this session cannot display NativeRelay UI.
    presenter.preflight()
    system = platform.system()
    if system == "Linux":
        return LinuxUnixBrokerServer(presenter=presenter, state_store=state_store)
    if system == "Windows":
        return WindowsNamedPipeBrokerServer(presenter=presenter, state_store=state_store)
    raise OSError("the network-identity broker supports Linux and Windows only")


def main() -> int:
    server = None
    stopped = threading.Event()

    def stop(_signum=None, _frame=None):
        stopped.set()
        if server is not None:
            server.close()

    try:
        server = _build_server()
        server.start()
        if hasattr(signal_module := __import__("signal"), "SIGTERM"):
            signal_module.signal(signal_module.SIGTERM, stop)
        if hasattr(signal_module, "SIGINT"):
            signal_module.signal(signal_module.SIGINT, stop)
        print("NativeRelay privacy broker listening; consent is required for every grant.", file=sys.stderr)
        server.serve_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        # Do not print request contents or peer identity data.
        print(f"nativerelay-broker: startup or runtime failure ({type(exc).__name__})", file=sys.stderr)
        return 3
    finally:
        if server is not None:
            server.close()


if __name__ == "__main__":
    raise SystemExit(main())
