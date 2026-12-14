"""Windows named-pipe transport for the NativeRelay-owned privacy broker.

The pipe DACL is restricted to the current user and LocalSystem. Remote
clients are rejected by the kernel. The accepted server-side handle is the
only source of client identity; no PID or app identity is accepted on wire.
"""
from __future__ import annotations

import ctypes
import sys
import threading
import time
from ctypes import wintypes

from .broker_protocol import (
    MAX_MESSAGE_BYTES,
    BrokerProtocolError,
    encode_response,
    frame,
)
from .broker_service import process_request
from .windows_peer_identity import WindowsNamedPipeIdentityProvider

_PIPE_PREFIX = chr(92) * 2 + "." + chr(92) + "pipe" + chr(92)
_DEFAULT_PIPE_NAME = _PIPE_PREFIX + "NativeRelay.NetworkIdentity.v1"
_PIPE_ACCESS_DUPLEX = 0x00000003
_FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
_PIPE_TYPE_BYTE = 0x00000000
_PIPE_READMODE_BYTE = 0x00000000
_PIPE_WAIT = 0x00000000
_PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
_ERROR_PIPE_CONNECTED = 535
_ERROR_BROKEN_PIPE = 109
_ERROR_NO_DATA = 232
_ERROR_PIPE_NOT_CONNECTED = 233
_ERROR_INVALID_HANDLE = 6
_TOKEN_USER = 1
_SECURITY_DESCRIPTOR_REVISION = 1
_SOCKET_TIMEOUT_SECONDS = 3.0
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


class WindowsBrokerError(RuntimeError):
    """Raised when the Windows named-pipe broker cannot start safely."""


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", wintypes.LPVOID),
        ("bInheritHandle", wintypes.BOOL),
    ]


def _windows_api():
    if sys.platform != "win32":
        raise OSError("Windows named-pipe broker is only available on Windows")
    return (
        ctypes.WinDLL("kernel32", use_last_error=True),
        ctypes.WinDLL("advapi32", use_last_error=True),
    )


def _security_attributes(kernel32, advapi32):
    """Build a protected DACL for this logon user and LocalSystem only."""
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    kernel32.LocalFree.restype = wintypes.HLOCAL
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    advapi32.OpenProcessToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    advapi32.ConvertSidToStringSidW.argtypes = [
        wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)
    ]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID),
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    token = wintypes.HANDLE()
    sid_string = wintypes.LPWSTR()
    descriptor = wintypes.LPVOID()
    try:
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):
            raise WindowsBrokerError("could not open current process token")
        required = wintypes.DWORD()
        advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(required))
        if not required.value:
            raise WindowsBrokerError("could not determine current user SID")
        token_buffer = ctypes.create_string_buffer(required.value)
        if not advapi32.GetTokenInformation(
            token, _TOKEN_USER, token_buffer, required.value, ctypes.byref(required)
        ):
            raise WindowsBrokerError("could not read current user SID")
        # TOKEN_USER begins with SID_AND_ATTRIBUTES; SID is its first pointer.
        sid_pointer = ctypes.cast(token_buffer, ctypes.POINTER(ctypes.c_void_p))[0]
        if not advapi32.ConvertSidToStringSidW(sid_pointer, ctypes.byref(sid_string)):
            raise WindowsBrokerError("could not format current user SID")
        sddl = f"D:P(A;;GA;;;SY)(A;;GA;;;{sid_string.value})"
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SECURITY_DESCRIPTOR_REVISION, ctypes.byref(descriptor), None
        ):
            raise WindowsBrokerError("could not create protected named-pipe ACL")
        attributes = _SECURITY_ATTRIBUTES(
            ctypes.sizeof(_SECURITY_ATTRIBUTES), descriptor, False
        )
        return attributes, descriptor, sid_string
    except Exception:
        if descriptor.value:
            kernel32.LocalFree(descriptor)
        if sid_string.value:
            kernel32.LocalFree(ctypes.cast(sid_string, wintypes.HLOCAL))
        raise
    finally:
        if token.value:
            kernel32.CloseHandle(token)


def _read_exact(kernel32, handle: int, count: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) < count:
        if time.monotonic() >= deadline:
            raise TimeoutError("named-pipe request timed out")
        available = wintypes.DWORD()
        if not kernel32.PeekNamedPipe(
            wintypes.HANDLE(handle), None, 0, None, ctypes.byref(available), None
        ):
            error = ctypes.get_last_error()
            if error in (_ERROR_BROKEN_PIPE, _ERROR_NO_DATA, _ERROR_PIPE_NOT_CONNECTED):
                raise BrokerProtocolError("named-pipe client disconnected")
            raise OSError(error, "PeekNamedPipe failed")
        if available.value == 0:
            time.sleep(0.01)
            continue
        take = min(count - len(result), available.value)
        buffer = ctypes.create_string_buffer(take)
        read = wintypes.DWORD()
        if not kernel32.ReadFile(
            wintypes.HANDLE(handle), buffer, take, ctypes.byref(read), None
        ):
            raise OSError(ctypes.get_last_error(), "ReadFile failed")
        if read.value == 0:
            raise BrokerProtocolError("named-pipe client closed during frame")
        result.extend(buffer.raw[:read.value])
    return bytes(result)


def _read_frame(kernel32, handle: int) -> bytes:
    deadline = time.monotonic() + _SOCKET_TIMEOUT_SECONDS
    size = int.from_bytes(_read_exact(kernel32, handle, 4, deadline), "big")
    if size < 1 or size > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid frame length")
    return _read_exact(kernel32, handle, size, deadline)


def _write_frame(kernel32, handle: int, payload: bytes) -> None:
    data = frame(payload)
    offset = 0
    while offset < len(data):
        written = wintypes.DWORD()
        buffer = ctypes.create_string_buffer(data[offset:])
        if not kernel32.WriteFile(
            wintypes.HANDLE(handle), buffer, len(data) - offset,
            ctypes.byref(written), None
        ):
            raise OSError(ctypes.get_last_error(), "WriteFile failed")
        if written.value == 0:
            raise OSError("named-pipe write made no progress")
        offset += written.value


def _wait_for_client_disconnect(kernel32, handle: int) -> None:
    """Keep the pipe connected until the client has read and closed its handle.

    PeekNamedPipe on the server end reports client-to-server bytes, not
    unread server responses. Waiting for the peer to close avoids discarding
    a response before the client consumes it. The wait is bounded so a client
    that keeps the connection open cannot monopolize the single-instance
    broker.
    """
    deadline = time.monotonic() + _SOCKET_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        available = wintypes.DWORD()
        if not kernel32.PeekNamedPipe(
            wintypes.HANDLE(handle), None, 0, None, ctypes.byref(available), None
        ):
            error = ctypes.get_last_error()
            if error in (_ERROR_BROKEN_PIPE, _ERROR_NO_DATA, _ERROR_PIPE_NOT_CONNECTED, _ERROR_INVALID_HANDLE):
                return
            raise OSError(error, "PeekNamedPipe failed while awaiting client disconnect")
        time.sleep(0.01)


def _handle_connection(kernel32, handle: int, *, presenter=None, state_store=None, secret_store=None) -> None:
    try:
        payload = _read_frame(kernel32, handle)
        identity_provider = WindowsNamedPipeIdentityProvider(handle)
        response = process_request(
            payload, identity_provider=identity_provider,
            presenter=presenter, state_store=state_store, secret_store=secret_store,
        )
    except (BrokerProtocolError, OSError, RuntimeError, ValueError, TimeoutError, RecursionError):
        response = encode_response(
            granted=False, reason="invalid_or_unavailable_request"
        )
    try:
        _write_frame(kernel32, handle, response)
    except OSError:
        # Client disconnects are expected; do not log request contents.
        pass


class WindowsNamedPipeBrokerServer:
    """Single-instance, per-user Windows named-pipe broker listener."""

    def __init__(self, *, pipe_name: str = _DEFAULT_PIPE_NAME, presenter=None, state_store=None, secret_store=None) -> None:
        if sys.platform != "win32":
            raise OSError("Windows named-pipe broker is only available on Windows")
        if (not isinstance(pipe_name, str) or not pipe_name.startswith(_PIPE_PREFIX)
                or "/" in pipe_name or "\\" in pipe_name[len(_PIPE_PREFIX):]
                or ".." in pipe_name or len(pipe_name) > 240):
            raise ValueError("pipe_name must be a local Windows named-pipe path")
        self._pipe_name = pipe_name
        self._presenter = presenter
        self._state_store = state_store
        self._secret_store = secret_store
        self._handle: int | None = None
        self._active_handle: int | None = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._kernel32 = None
        self._advapi32 = None
        self._descriptor = None
        self._sid_string = None
        self._serve_thread_id: int | None = None

    @property
    def pipe_name(self) -> str:
        return self._pipe_name

    def start(self) -> None:
        with self._lock:
            if self._handle is not None:
                raise RuntimeError("broker server is already running")
            kernel32, advapi32 = _windows_api()
            kernel32.CreateNamedPipeW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
                ctypes.POINTER(_SECURITY_ATTRIBUTES),
            ]
            kernel32.CreateNamedPipeW.restype = wintypes.HANDLE
            kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
            kernel32.ConnectNamedPipe.restype = wintypes.BOOL
            kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
            kernel32.DisconnectNamedPipe.restype = wintypes.BOOL
            kernel32.PeekNamedPipe.argtypes = [
                wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
            ]
            kernel32.PeekNamedPipe.restype = wintypes.BOOL
            kernel32.ReadFile.argtypes = [
                wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
            ]
            kernel32.ReadFile.restype = wintypes.BOOL
            kernel32.WriteFile.argtypes = [
                wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
            ]
            kernel32.WriteFile.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            kernel32.GetCurrentThreadId.argtypes = []
            kernel32.GetCurrentThreadId.restype = wintypes.DWORD
            kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenThread.restype = wintypes.HANDLE
            kernel32.CancelSynchronousIo.argtypes = [wintypes.HANDLE]
            kernel32.CancelSynchronousIo.restype = wintypes.BOOL
            attributes, descriptor, sid_string = _security_attributes(kernel32, advapi32)
            mode = _PIPE_TYPE_BYTE | _PIPE_READMODE_BYTE | _PIPE_WAIT | _PIPE_REJECT_REMOTE_CLIENTS
            handle = kernel32.CreateNamedPipeW(
                self._pipe_name,
                _PIPE_ACCESS_DUPLEX | _FILE_FLAG_FIRST_PIPE_INSTANCE,
                mode, 1, MAX_MESSAGE_BYTES + 4, MAX_MESSAGE_BYTES + 4, 0,
                ctypes.byref(attributes),
            )
            if handle == _INVALID_HANDLE_VALUE or not handle:
                kernel32.LocalFree(descriptor)
                kernel32.LocalFree(ctypes.cast(sid_string, wintypes.HLOCAL))
                raise WindowsBrokerError(
                    f"CreateNamedPipeW failed (Windows error {ctypes.get_last_error()})"
                )
            self._kernel32, self._advapi32 = kernel32, advapi32
            self._handle = int(handle)
            self._descriptor = descriptor
            self._sid_string = sid_string
            self._stop.clear()

    def serve_forever(self) -> None:
        if self._handle is None or self._kernel32 is None:
            raise RuntimeError("start() must be called before serve_forever()")
        kernel32 = self._kernel32
        handle = self._handle
        self._serve_thread_id = int(kernel32.GetCurrentThreadId())
        try:
            while not self._stop.is_set():
                connected = kernel32.ConnectNamedPipe(wintypes.HANDLE(handle), None)
                if not connected and ctypes.get_last_error() != _ERROR_PIPE_CONNECTED:
                    if self._stop.is_set():
                        break
                    error = ctypes.get_last_error()
                    raise WindowsBrokerError(f"ConnectNamedPipe failed (Windows error {error})")
                with self._lock:
                    self._active_handle = handle
                try:
                    _handle_connection(kernel32, handle, presenter=self._presenter, state_store=self._state_store, secret_store=self._secret_store)
                finally:
                    with self._lock:
                        self._active_handle = None
                    if not self._stop.is_set():
                        _wait_for_client_disconnect(kernel32, handle)
                        if not self._stop.is_set():
                            kernel32.DisconnectNamedPipe(wintypes.HANDLE(handle))
        finally:
            self._serve_thread_id = None
            self.close()

    def close(self) -> None:
        with self._lock:
            self._stop.set()
            handle, self._handle = self._handle, None
            if handle is not None and self._kernel32 is not None:
                # ConnectNamedPipe is synchronous. Closing its handle from a
                # different thread does not reliably wake the blocked call;
                # cancel that thread's pending I/O before releasing the pipe.
                thread_id = self._serve_thread_id
                if thread_id is not None:
                    current_thread_id = int(self._kernel32.GetCurrentThreadId())
                    if thread_id != current_thread_id:
                        thread_handle = self._kernel32.OpenThread(
                            0x0001, False, thread_id  # THREAD_TERMINATE
                        )
                        if thread_handle:
                            self._kernel32.CancelSynchronousIo(thread_handle)
                            self._kernel32.CloseHandle(thread_handle)
                self._kernel32.CloseHandle(wintypes.HANDLE(handle))
            self._active_handle = None
            if self._descriptor is not None and self._kernel32 is not None:
                self._kernel32.LocalFree(self._descriptor)
                self._descriptor = None
            if self._sid_string is not None and self._kernel32 is not None:
                self._kernel32.LocalFree(ctypes.cast(self._sid_string, wintypes.HLOCAL))
                self._sid_string = None
