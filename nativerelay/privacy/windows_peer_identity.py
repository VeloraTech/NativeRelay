"""Windows named-pipe peer identity resolution for a trusted local broker.

The provider derives the client PID from the accepted server-side named-pipe
handle, then pins that process with an OS process handle while resolving its
executable hash, token SID, session, and creation time. No caller-supplied PID
or executable identity is accepted.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import sys
from ctypes import wintypes
from pathlib import Path

from .grants import ConsumerIdentity


class WindowsPeerIdentityError(RuntimeError):
    """Raised when Windows cannot establish a stable named-pipe peer identity."""


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", wintypes.LPVOID), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


class WindowsNamedPipeIdentityProvider:
    """Resolve the client process from an accepted server-side named-pipe handle."""

    def __init__(self, accepted_pipe_handle: int):
        if sys.platform != "win32":
            raise OSError("Windows named-pipe identity is only available on Windows")
        if not isinstance(accepted_pipe_handle, int) or accepted_pipe_handle in (0, -1):
            raise ValueError("a valid accepted named-pipe handle is required")
        self._pipe = wintypes.HANDLE(accepted_pipe_handle)

    def identify(self) -> ConsumerIdentity:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32.GetNamedPipeClientProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
        kernel32.GetNamedPipeClientProcessId.restype = wintypes.BOOL
        kernel32.GetNamedPipeClientSessionId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetNamedPipeClientSessionId.restype = wintypes.BOOL
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(_FILETIME)] * 4
        kernel32.GetProcessTimes.restype = wintypes.BOOL
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [wintypes.HANDLE]
        kernel32.LocalFree.restype = wintypes.HANDLE
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

        client_pid = wintypes.ULONG()
        if not kernel32.GetNamedPipeClientProcessId(self._pipe, ctypes.byref(client_pid)):
            raise self._error("GetNamedPipeClientProcessId")

        process = kernel32.OpenProcess(0x1400, False, client_pid.value)  # QUERY_INFORMATION | QUERY_LIMITED_INFORMATION
        if not process:
            raise self._error("OpenProcess")
        token = wintypes.HANDLE()
        sid_text_ptr = wintypes.LPWSTR()
        try:
            path_buffer = ctypes.create_unicode_buffer(32768)
            path_length = wintypes.DWORD(len(path_buffer))
            if not kernel32.QueryFullProcessImageNameW(
                process, 0, path_buffer, ctypes.byref(path_length)
            ):
                raise self._error("QueryFullProcessImageNameW")
            executable = path_buffer.value
            digest = hashlib.sha256()
            with Path(executable).open("rb") as binary:
                for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                    digest.update(chunk)
            executable_hash = digest.hexdigest()

            creation, exit_time, kernel_time, user_time = (_FILETIME() for _ in range(4))
            if not kernel32.GetProcessTimes(
                process, ctypes.byref(creation), ctypes.byref(exit_time),
                ctypes.byref(kernel_time), ctypes.byref(user_time)
            ):
                raise self._error("GetProcessTimes")
            creation_ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime

            if not advapi32.OpenProcessToken(process, 0x0008, ctypes.byref(token)):
                raise self._error("OpenProcessToken")
            required = wintypes.DWORD()
            advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))
            if not required.value:
                raise self._error("GetTokenInformation(size)")
            token_buffer = ctypes.create_string_buffer(required.value)
            if not advapi32.GetTokenInformation(
                token, 1, token_buffer, required.value, ctypes.byref(required)
            ):
                raise self._error("GetTokenInformation")
            token_user = ctypes.cast(token_buffer, ctypes.POINTER(_TOKEN_USER)).contents
            if not advapi32.ConvertSidToStringSidW(
                token_user.User.Sid, ctypes.byref(sid_text_ptr)
            ):
                raise self._error("ConvertSidToStringSidW")
            user_sid = ctypes.wstring_at(sid_text_ptr)

            session_id = wintypes.DWORD()
            if not kernel32.GetNamedPipeClientSessionId(self._pipe, ctypes.byref(session_id)):
                raise self._error("GetNamedPipeClientSessionId")

            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(process, ctypes.byref(exit_code)):
                raise self._error("GetExitCodeProcess")
            if exit_code.value != 259:  # STILL_ACTIVE
                raise WindowsPeerIdentityError("named-pipe client exited during identity resolution")

            return ConsumerIdentity(
                consumer_id=f"sha256:{executable_hash}",
                pid=client_pid.value,
                user_id=f"sid:{user_sid}/session:{session_id.value}",
                executable=executable,
                executable_sha256=executable_hash,
                process_instance=f"pid:{client_pid.value}/created:{creation_ticks}",
            )
        except OSError as exc:
            raise WindowsPeerIdentityError("could not establish named-pipe client identity") from exc
        finally:
            if sid_text_ptr.value:
                kernel32.LocalFree(ctypes.cast(sid_text_ptr, wintypes.HANDLE))
            if token.value:
                kernel32.CloseHandle(token)
            kernel32.CloseHandle(process)

    @staticmethod
    def _error(operation: str) -> WindowsPeerIdentityError:
        return WindowsPeerIdentityError(
            f"{operation} failed (Windows error {ctypes.get_last_error()})"
        )
