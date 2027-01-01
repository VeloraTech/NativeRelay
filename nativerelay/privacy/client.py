"""Client for the NativeRelay local privacy broker. Token access is preferred; raw values require a separate explicit permission."""
from __future__ import annotations

import json
import os
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

from .broker_protocol import MAX_MESSAGE_BYTES, frame
from .network_identity import NETWORK_IDENTITY_READ_PERMISSION, NETWORK_IDENTITY_TOKEN_READ_PERMISSION

_PIPE = r"\\.\pipe\NativeRelay.NetworkIdentity.v1"


class BrokerClientError(RuntimeError):
    """The local broker denied or could not complete the request."""


def _read_exact_socket(connection: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        chunk = connection.recv(size - len(chunks))
        if not chunk:
            raise BrokerClientError("broker closed the connection")
        chunks.extend(chunk)
    return bytes(chunks)


def _linux_socket_path() -> str:
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime:
        raise BrokerClientError("XDG_RUNTIME_DIR is unavailable")
    return os.path.join(runtime, "nativerelay", "broker.sock")


def _macos_socket_path() -> str:
    return str(Path.home() / "Library" / "Caches" / "NativeRelay" / "broker.sock")

def _macos_broker_reachable(path: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.25); probe.connect(path)
        return True
    except OSError:
        return False

def _start_macos_broker(path: str) -> None:
    log_dir = Path.home() / "Library" / "Logs" / "NativeRelay"
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / "privacy-broker.log"
    try:
        with log_path.open("a", encoding="utf-8") as log:
            subprocess.Popen([sys.executable, "-m", "nativerelay.privacy.broker_host"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                close_fds=True, start_new_session=True)
    except OSError as exc:
        raise BrokerClientError(f"could not auto-start macOS broker ({type(exc).__name__})") from exc
    for _ in range(80):
        if _macos_broker_reachable(path):
            return
        time.sleep(0.1)
    raise BrokerClientError(f"macOS broker did not become ready; inspect {log_path}")

def _exchange_macos(payload: bytes) -> bytes:
    path = _macos_socket_path()
    if not _macos_broker_reachable(path):
        _start_macos_broker(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(180)
        try:
            connection.connect(path)
        except (ConnectionRefusedError, FileNotFoundError):
            _start_macos_broker(path); connection.connect(path)
        connection.sendall(frame(payload))
        size = struct.unpack("!I", _read_exact_socket(connection, 4))[0]
        if size < 1 or size > MAX_MESSAGE_BYTES:
            raise BrokerClientError("macOS broker returned invalid frame")
        return _read_exact_socket(connection, size)


def _linux_broker_reachable(path: str) -> bool:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.25)
            probe.connect(path)
        return True
    except OSError:
        return False


def _start_linux_broker(path: str) -> None:
    """Start the per-user broker without requiring a manual service command."""
    unit = "nativerelay-broker.service"
    systemctl = None
    try:
        systemctl = subprocess.run(
            ["systemctl", "--user", "show", unit, "--property=LoadState", "--value"],
            check=False, capture_output=True, text=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        systemctl = None

    if systemctl is not None and systemctl.returncode == 0 and systemctl.stdout.strip() == "loaded":
        try:
            started = subprocess.run(
                ["systemctl", "--user", "start", unit],
                check=False, capture_output=True, text=True, timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise BrokerClientError(
                "could not start the NativeRelay user service automatically; "
                "inspect 'journalctl --user -u nativerelay-broker'"
            ) from exc
        if started.returncode != 0:
            detail = (started.stderr or started.stdout).strip()
            suffix = f": {detail}" if detail else ""
            raise BrokerClientError(
                "NativeRelay user service failed to start automatically"
                + suffix
                + "; inspect 'journalctl --user -u nativerelay-broker'"
            )
    else:
        # Portable fallback for environments where the optional user unit
        # has not been installed (for example, a development checkout).
        state_home = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
        log_dir = Path(state_home) / "nativerelay" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "privacy-broker.log"
        try:
            with log_path.open("a", encoding="utf-8") as broker_log:
                subprocess.Popen(
                    [sys.executable, "-m", "nativerelay.privacy.broker_host"],
                    stdin=subprocess.DEVNULL, stdout=broker_log, stderr=subprocess.STDOUT,
                    close_fds=True, start_new_session=True,
                )
        except OSError as exc:
            raise BrokerClientError(
                f"could not auto-start NativeRelay broker ({type(exc).__name__})"
            ) from exc

    # A socket pathname may survive an orderly stop. Only a successful
    # connect proves that a broker is actually listening.
    for _ in range(100):
        if _linux_broker_reachable(path):
            return
        time.sleep(0.1)
    raise BrokerClientError(
        "NativeRelay broker did not become ready; inspect "
        "'journalctl --user -u nativerelay-broker' or "
        "~/.local/state/nativerelay/logs/privacy-broker.log"
    )


def _exchange_linux(payload: bytes) -> bytes:
    path = _linux_socket_path()
    if not _linux_broker_reachable(path):
        _start_linux_broker(path)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(180)
        try:
            connection.connect(path)
        except (ConnectionRefusedError, FileNotFoundError):
            # Recover from a broker stopping between the readiness check and
            # the real request; do not mistake a stale socket for readiness.
            _start_linux_broker(path)
            connection.connect(path)
        connection.sendall(frame(payload))
        size = struct.unpack("!I", _read_exact_socket(connection, 4))[0]
        if size < 1 or size > MAX_MESSAGE_BYTES:
            raise BrokerClientError("broker returned an invalid frame")
        return _read_exact_socket(connection, size)


def _exchange_windows(payload: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    kernel.WaitNamedPipeW.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.WriteFile.argtypes = [
        wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
    ]
    kernel.WriteFile.restype = wintypes.BOOL
    kernel.ReadFile.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
    ]
    kernel.ReadFile.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL

    # Start the broker in this interpreter's interactive session when needed.
    if not kernel.WaitNamedPipeW(_PIPE, 250):
        local_app_data = os.environ.get("LOCALAPPDATA")
        if not local_app_data:
            raise BrokerClientError("LOCALAPPDATA is unavailable; cannot start the per-user broker")
        log_dir = Path(local_app_data) / "NativeRelay" / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        log_path = log_dir / "privacy-broker.log"
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        try:
            with log_path.open("a", encoding="utf-8") as broker_log:
                subprocess.Popen(
                    [sys.executable, "-m", "nativerelay.privacy.broker_host"],
                    stdin=subprocess.DEVNULL, stdout=broker_log, stderr=subprocess.STDOUT,
                    close_fds=True, creationflags=creation_flags,
                )
        except OSError as exc:
            raise BrokerClientError(f"could not auto-start NativeRelay broker: {type(exc).__name__}") from exc
        ready = False
        for _ in range(60):
            if kernel.WaitNamedPipeW(_PIPE, 250):
                ready = True
                break
            time.sleep(0.1)
        if not ready:
            raise BrokerClientError(
                "NativeRelay broker did not become ready; inspect "
                + str(log_path)
                + f" (Windows error {ctypes.get_last_error()})"
            )
    handle = kernel.CreateFileW(_PIPE, 0xC0000000, 0, None, 3, 0, None)
    invalid = wintypes.HANDLE(-1).value
    if handle == invalid:
        raise BrokerClientError(f"could not connect to NativeRelay (Windows error {ctypes.get_last_error()})")
    try:
        outgoing = frame(payload)
        offset = 0
        while offset < len(outgoing):
            written = wintypes.DWORD()
            chunk = ctypes.create_string_buffer(outgoing[offset:])
            if not kernel.WriteFile(
                handle, chunk, len(outgoing) - offset, ctypes.byref(written), None
            ) or written.value == 0:
                raise BrokerClientError("could not write request to NativeRelay")
            offset += written.value

        def read_exact(size: int) -> bytes:
            result = bytearray()
            while len(result) < size:
                chunk = ctypes.create_string_buffer(size - len(result))
                read = wintypes.DWORD()
                if not kernel.ReadFile(
                    handle, chunk, size - len(result), ctypes.byref(read), None
                ) or read.value == 0:
                    raise BrokerClientError("could not read NativeRelay response")
                result.extend(chunk.raw[:read.value])
            return bytes(result)

        size = int.from_bytes(read_exact(4), "big")
        if size < 1 or size > MAX_MESSAGE_BYTES:
            raise BrokerClientError("NativeRelay returned an invalid frame")
        return read_exact(size)
    finally:
        kernel.CloseHandle(handle)


def _exchange(payload: bytes) -> dict:
    if not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise ValueError("request exceeds broker protocol size")
    if sys.platform.startswith("linux"):
        response = _exchange_linux(payload)
    elif sys.platform == "win32":
        response = _exchange_windows(payload)
    elif sys.platform == "darwin":
        response = _exchange_macos(payload)
    else:
        raise BrokerClientError("NativeRelay broker client supports Linux, Windows, and macOS only")
    try:
        data = json.loads(response.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BrokerClientError("broker returned an invalid response") from exc
    if not isinstance(data, dict) or data.get("version") != 1:
        raise BrokerClientError("broker returned an unsupported response")
    return data


def _request_grant(permission, *, kinds=("ip", "mac"), interfaces=(), ttl_seconds: int = 900, one_time: bool = True) -> str:
    payload = json.dumps({
        "version": 1, "operation": "request_grant",
        "permission": permission,
        "kinds": list(kinds), "interfaces": list(interfaces),
        "ttl_seconds": ttl_seconds, "one_time": one_time,
    }, separators=(",", ":")).encode("utf-8")
    response = _exchange(payload)
    if response.get("granted") is not True or not isinstance(response.get("grant_id"), str):
        raise BrokerClientError(f"network identity permission denied: {response.get('reason', 'unknown')}")
    return response["grant_id"]


def request_network_identity_token_grant(*, kinds=("ip", "mac"), interfaces=(), ttl_seconds: int = 900, one_time: bool = True) -> str:
    """Request pseudonymous network identity access."""
    return _request_grant(NETWORK_IDENTITY_TOKEN_READ_PERMISSION, kinds=kinds, interfaces=interfaces, ttl_seconds=ttl_seconds, one_time=one_time)

def request_raw_network_identity_grant(*, kinds=("ip", "mac"), interfaces=(), ttl_seconds: int = 900, one_time: bool = True) -> str:
    """Request explicit permission to disclose raw network identifiers."""
    return _request_grant(NETWORK_IDENTITY_READ_PERMISSION, kinds=kinds, interfaces=interfaces, ttl_seconds=ttl_seconds, one_time=one_time)

def request_network_identity_grant(*, kinds=("ip", "mac"), interfaces=(), ttl_seconds: int = 900, one_time: bool = True) -> str:
    """Compatibility alias for the explicit raw identity grant."""
    return request_raw_network_identity_grant(kinds=kinds, interfaces=interfaces, ttl_seconds=ttl_seconds, one_time=one_time)

def _read(grant_id: str, operation: str, response_field: str, *, kinds=("ip", "mac"), interfaces=()) -> list[dict[str, object]]:
    payload = json.dumps({
        "version": 1, "operation": operation,
        "grant_id": grant_id, "kinds": list(kinds),
        "interfaces": list(interfaces),
    }, separators=(",", ":")).encode("utf-8")
    response = _exchange(payload)
    if response.get("granted") is not True or not isinstance(response.get(response_field), list):
        raise BrokerClientError(f"network identity read denied: {response.get('reason', 'unknown')}")
    return response[response_field]

def rotate_network_identity_tokens() -> None:
    """Rotate the authenticated consumer's protected HMAC key and invalidate old tokens."""
    payload = json.dumps({"version": 1, "operation": "rotate_identity_tokens"}, separators=(",", ":")).encode("utf-8")
    response = _exchange(payload)
    if response.get("granted") is not True:
        raise BrokerClientError(f"network identity token rotation denied: {response.get('reason', 'unknown')}")


def revoke_network_identity_grant(grant_id: str) -> None:
    """Revoke a grant belonging to the current OS-authenticated consumer."""
    payload = json.dumps({"version": 1, "operation": "revoke_grant", "grant_id": grant_id}, separators=(",", ":")).encode("utf-8")
    response = _exchange(payload)
    if response.get("granted") is not True:
        raise BrokerClientError(f"network identity grant revocation denied: {response.get('reason', 'unknown')}")


def read_network_identity_tokens(grant_id: str, *, kinds=("ip", "mac"), interfaces=()) -> list[dict[str, object]]:
    """Read pseudonymous tokens; raw identifiers are not returned."""
    return _read(grant_id, "read_identity_tokens", "identity_tokens", kinds=kinds, interfaces=interfaces)

def read_raw_network_identity(grant_id: str, *, kinds=("ip", "mac"), interfaces=()) -> list[dict[str, object]]:
    """Read raw values after explicit raw permission."""
    return _read(grant_id, "read_identity", "identities", kinds=kinds, interfaces=interfaces)

def read_network_identity(grant_id: str, *, kinds=("ip", "mac"), interfaces=()) -> list[dict[str, object]]:
    """Compatibility alias for the explicit raw identity read."""
    return read_raw_network_identity(grant_id, kinds=kinds, interfaces=interfaces)
