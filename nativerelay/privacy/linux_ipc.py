"""Fail-closed Linux Unix-domain IPC transport for network-identity grants.

This transport is deliberately not an authorization boundary by itself. It
owns its listener and accepted sockets, derives peer identity from the kernel,
and currently has no consent presenter. Consequently every grant request is
denied until a NativeRelay-owned trusted UI is integrated.
"""
from __future__ import annotations

import json
import os
import socket
import stat
import struct
import sys
import threading
from pathlib import Path
from typing import Any

from .consent import TrustedLocalConsentBroker
from .grants import GrantManager, NetworkIdentityRequest
from .linux_peer_identity import LinuxPeerIdentityProvider

_PROTOCOL_VERSION = 1
_MAX_MESSAGE_BYTES = 4096
_SOCKET_TIMEOUT_SECONDS = 3.0
_ALLOWED_REQUEST_FIELDS = frozenset({
    "version", "operation", "permission", "kinds", "interfaces",
    "ttl_seconds", "one_time",
})


class BrokerProtocolError(ValueError):
    """A malformed or unsupported local broker message."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BrokerProtocolError("duplicate JSON key")
        result[key] = value
    return result


def decode_request(payload: bytes) -> NetworkIdentityRequest:
    """Decode one strict request frame; caller identity is never in the schema."""
    if not isinstance(payload, bytes) or not payload or len(payload) > _MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid message size")
    try:
        data = json.loads(payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerProtocolError("invalid JSON request") from exc
    if not isinstance(data, dict) or set(data) != _ALLOWED_REQUEST_FIELDS:
        raise BrokerProtocolError("request fields do not match protocol")
    if type(data["version"]) is not int or data["version"] != _PROTOCOL_VERSION:
        raise BrokerProtocolError("unsupported protocol version")
    if data["operation"] != "request_grant":
        raise BrokerProtocolError("unsupported operation")
    if not isinstance(data["permission"], str):
        raise BrokerProtocolError("permission must be a string")
    if not isinstance(data["kinds"], list) or not all(type(v) is str for v in data["kinds"]):
        raise BrokerProtocolError("kinds must be a list of strings")
    if not isinstance(data["interfaces"], list) or not all(type(v) is str for v in data["interfaces"]):
        raise BrokerProtocolError("interfaces must be a list of strings")
    if type(data["ttl_seconds"]) is not int:
        raise BrokerProtocolError("ttl_seconds must be an integer")
    if type(data["one_time"]) is not bool:
        raise BrokerProtocolError("one_time must be a boolean")
    try:
        return NetworkIdentityRequest(
            permission=data["permission"],
            kinds=frozenset(data["kinds"]),
            interfaces=frozenset(data["interfaces"]),
            ttl_seconds=data["ttl_seconds"],
            one_time=data["one_time"],
        )
    except (TypeError, ValueError) as exc:
        raise BrokerProtocolError("invalid grant scope") from exc


def encode_response(*, granted: bool, grant_id: str | None = None, reason: str) -> bytes:
    """Encode a metadata-only response; never include network identifiers."""
    body = json.dumps({
        "version": _PROTOCOL_VERSION,
        "granted": bool(granted),
        "grant_id": grant_id if granted else None,
        "reason": reason,
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return struct.pack("!I", len(body)) + body


def _read_exact(connection: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = connection.recv(count - len(chunks))
        if not chunk:
            raise BrokerProtocolError("connection closed before frame completed")
        chunks.extend(chunk)
    return bytes(chunks)


def read_frame(connection: socket.socket) -> bytes:
    header = _read_exact(connection, 4)
    size = struct.unpack("!I", header)[0]
    if size < 1 or size > _MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid frame length")
    return _read_exact(connection, size)


def write_frame(connection: socket.socket, payload: bytes) -> None:
    if not payload or len(payload) > _MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid response size")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def handle_connection(connection: socket.socket) -> None:
    """Handle exactly one request on a broker-owned accepted socket.

    There is intentionally no injectable presenter or identity provider here.
    A NativeRelay-owned consent UI must be integrated before grants can be
    issued. For now this endpoint derives peer identity and fails closed.
    """
    connection.settimeout(_SOCKET_TIMEOUT_SECONDS)
    try:
        request = decode_request(read_frame(connection))
        identity_provider = LinuxPeerIdentityProvider(connection)
        broker = TrustedLocalConsentBroker(
            identity_provider=identity_provider,
            presenter=None,
        )
        manager = GrantManager(
            broker=broker,
            identity_provider=identity_provider,
        )
        grant_id = manager.request_grant(request)
        if grant_id is None:
            response = encode_response(
                granted=False, reason="trusted_consent_unavailable",
            )
        else:
            # Defensive only: this branch is unreachable while presenter=None.
            response = encode_response(granted=True, grant_id=grant_id, reason="approved")
        write_frame(connection, response)
    except (BrokerProtocolError, OSError, RuntimeError, ValueError, RecursionError):
        try:
            write_frame(connection, encode_response(
                granted=False, reason="invalid_or_unavailable_request",
            ))
        except OSError:
            pass


class LinuxUnixBrokerServer:
    """Private per-user AF_UNIX listener; accepted sockets remain broker-owned."""

    def __init__(self, *, runtime_dir: str | os.PathLike | None = None) -> None:
        if not sys.platform.startswith("linux"):
            raise OSError("Linux Unix broker is only available on Linux")
        self._uid = os.getuid()
        if runtime_dir is None:
            runtime_value = os.environ.get("XDG_RUNTIME_DIR")
            if not runtime_value:
                raise OSError("XDG_RUNTIME_DIR is required")
            base = Path(runtime_value)
        else:
            base = Path(runtime_dir)
        self._runtime_dir = base / "nativerelay"
        self._socket_path = self._runtime_dir / "broker.sock"
        self._listener: socket.socket | None = None
        self._socket_identity: tuple[int, int] | None = None
        self._stop = threading.Event()

    @property
    def socket_path(self) -> Path:
        return self._socket_path

    def _prepare_runtime_dir(self) -> None:
        base_info = self._runtime_dir.parent.lstat()
        if not stat.S_ISDIR(base_info.st_mode) or base_info.st_uid != self._uid:
            raise PermissionError("runtime directory must be a user-owned directory")
        if stat.S_IMODE(base_info.st_mode) & 0o077:
            raise PermissionError("runtime directory must not be accessible by group or others")
        try:
            self._runtime_dir.mkdir(mode=0o700)
        except FileExistsError:
            pass
        info = self._runtime_dir.lstat()
        if (not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode)
                or info.st_uid != self._uid or stat.S_IMODE(info.st_mode) & 0o077):
            raise PermissionError("NativeRelay runtime directory is not private")
        os.chmod(self._runtime_dir, 0o700)

    def start(self) -> None:
        if self._listener is not None:
            raise RuntimeError("broker server is already running")
        self._prepare_runtime_dir()
        try:
            existing = self._socket_path.lstat()
        except FileNotFoundError:
            existing = None
        if len(os.fsencode(self._socket_path)) >= 108:
            raise OSError("broker socket path exceeds the AF_UNIX path limit")
        if existing is not None:
            if not stat.S_ISSOCK(existing.st_mode) or existing.st_uid != self._uid:
                raise PermissionError("refusing to replace a non-owned broker path")
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                probe.settimeout(0.2)
                probe.connect(str(self._socket_path))
            except OSError:
                # The parent directory is private and the stale socket is owned
                # by this UID; only this exact socket entry may be removed.
                try:
                    self._socket_path.unlink()
                except FileNotFoundError:
                    pass
            else:
                raise RuntimeError("NativeRelay broker is already listening")
            finally:
                probe.close()
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        bound = False
        try:
            listener.bind(str(self._socket_path))
            bound = True
            os.chmod(self._socket_path, 0o600)
            listener.listen(8)
            listener.settimeout(0.5)
            info = self._socket_path.lstat()
            self._socket_identity = (info.st_dev, info.st_ino)
        except Exception:
            listener.close()
            if bound:
                try:
                    self._socket_path.unlink()
                except OSError:
                    pass
            raise
        self._listener = listener
        self._stop.clear()

    def serve_forever(self) -> None:
        if self._listener is None:
            raise RuntimeError("start() must be called before serve_forever()")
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
                handle_connection(connection)

    def close(self) -> None:
        self._stop.set()
        listener, self._listener = self._listener, None
        if listener is not None:
            listener.close()
        try:
            info = self._socket_path.lstat()
            identity = (info.st_dev, info.st_ino)
            if (stat.S_ISSOCK(info.st_mode) and info.st_uid == self._uid
                    and identity == self._socket_identity):
                self._socket_path.unlink()
        except FileNotFoundError:
            pass
        self._socket_identity = None
