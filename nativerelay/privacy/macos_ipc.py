"""Private per-user macOS Unix-domain transport for network identity."""
from __future__ import annotations
import os, socket, stat, struct, sys, threading
from pathlib import Path
from .broker_protocol import MAX_MESSAGE_BYTES, BrokerProtocolError, encode_response
from .broker_service import process_request
from .macos_peer_identity import MacOSUnixIdentityProvider

def _read_exact(connection, count):
    result = bytearray()
    while len(result) < count:
        chunk = connection.recv(count - len(result))
        if not chunk:
            raise BrokerProtocolError("connection closed before frame completed")
        result.extend(chunk)
    return bytes(result)

def _read_frame(connection):
    size = struct.unpack("!I", _read_exact(connection, 4))[0]
    if size < 1 or size > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid frame length")
    return _read_exact(connection, size)

def _write_frame(connection, payload):
    if not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid response size")
    connection.sendall(struct.pack("!I", len(payload)) + payload)

def handle_connection(connection, *, presenter=None, state_store=None, secret_store=None):
    connection.settimeout(3.0)
    try:
        payload = _read_frame(connection)
        provider = MacOSUnixIdentityProvider(connection)
        response = process_request(payload, identity_provider=provider, presenter=presenter,
                                   state_store=state_store, secret_store=secret_store)
        _write_frame(connection, response)
    except (BrokerProtocolError, OSError, RuntimeError, ValueError, RecursionError):
        try:
            _write_frame(connection, encode_response(granted=False,
                                                     reason="invalid_or_unavailable_request"))
        except OSError:
            pass

class MacOSUnixBrokerServer:
    """Same-user broker with a private socket directory; never runs as root."""
    def __init__(self, *, runtime_dir=None, presenter=None, state_store=None, secret_store=None):
        if sys.platform != "darwin":
            raise OSError("macOS Unix broker is only available on macOS")
        self._uid = os.getuid()
        self._presenter, self._state_store, self._secret_store = presenter, state_store, secret_store
        self._runtime_dir = Path(runtime_dir) if runtime_dir else (
            Path.home() / "Library" / "Caches" / "NativeRelay")
        self._socket_path = self._runtime_dir / "broker.sock"
        self._listener = self._socket_identity = None
        self._stop = threading.Event()

    @property
    def socket_path(self):
        return self._socket_path

    def _prepare_runtime_dir(self):
        self._runtime_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        info = self._runtime_dir.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != self._uid or stat.S_IMODE(info.st_mode) & 0o077):
            raise PermissionError("broker directory must be private and user-owned")
        os.chmod(self._runtime_dir, 0o700)

    def start(self):
        if self._listener is not None:
            raise RuntimeError("broker already running")
        self._prepare_runtime_dir()
        if len(os.fsencode(self._socket_path)) >= 104:
            raise OSError("macOS AF_UNIX path limit exceeded")
        try:
            old = self._socket_path.lstat()
        except FileNotFoundError:
            old = None
        if old is not None:
            if not stat.S_ISSOCK(old.st_mode) or old.st_uid != self._uid:
                raise PermissionError("refusing to replace non-owned broker path")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.2)
                probe.connect(str(self._socket_path))
            except OSError:
                self._socket_path.unlink(missing_ok=True)
            else:
                raise RuntimeError("NativeRelay broker already listening")
            finally:
                probe.close()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound = False
        try:
            listener.bind(str(self._socket_path)); bound = True
            os.chmod(self._socket_path, 0o600)
            listener.listen(8); listener.settimeout(0.5)
            info = self._socket_path.lstat()
            self._socket_identity = (info.st_dev, info.st_ino)
        except Exception:
            listener.close()
            if bound:
                self._socket_path.unlink(missing_ok=True)
            raise
        self._listener = listener
        self._stop.clear()

    def serve_forever(self):
        if self._listener is None:
            raise RuntimeError("start() must be called first")
        while not self._stop.is_set():
            try:
                connection, _ = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                raise
            with connection:
                handle_connection(connection, presenter=self._presenter,
                                  state_store=self._state_store, secret_store=self._secret_store)

    def close(self):
        self._stop.set()
        listener, self._listener = self._listener, None
        if listener is not None:
            listener.close()
        try:
            info = self._socket_path.lstat()
            if (stat.S_ISSOCK(info.st_mode) and info.st_uid == self._uid
                    and (info.st_dev, info.st_ino) == self._socket_identity):
                self._socket_path.unlink()
        except FileNotFoundError:
            pass
        self._socket_identity = None
