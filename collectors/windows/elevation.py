"""Optional, isolated UAC elevation for Windows WMI process tracing.

Only the short-lived PowerShell watcher is elevated. NativeRelay's Python
process, hardware collectors, and filesystem collector remain unelevated.
"""
from __future__ import annotations

import base64
import ctypes
import json
import os
import tempfile
import threading
from ctypes import wintypes
from pathlib import Path

ERROR_CANCELLED = 1223
SEE_MASK_NOCLOSEPROCESS = 0x00000040
SW_HIDE = 0


class _SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", wintypes.HKEY),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _watcher_script(output_path: str, stop_path: str, include_command: bool) -> str:
    output = _ps_quote(output_path)
    stop = _ps_quote(stop_path)
    include = "$true" if include_command else "$false"
    return f"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$outputPath = {output}
$stopPath = {stop}
$includeCommand = {include}
function Write-Record($record) {{
    $line = ConvertTo-Json -InputObject $record -Compress
    [System.IO.File]::AppendAllText($outputPath, $line + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
}}
try {{
    Register-WmiEvent -Class Win32_ProcessStartTrace -SourceIdentifier NativeRelay.Start | Out-Null
    Register-WmiEvent -Class Win32_ProcessStopTrace -SourceIdentifier NativeRelay.Stop | Out-Null
    Write-Record @{{ kind = 'ready' }}
    while (-not ((Test-Path -LiteralPath $stopPath) -and (Get-Item -LiteralPath $stopPath).Length -gt 0)) {{
        $event = Wait-Event -Timeout 1
        if ($null -eq $event) {{ continue }}
        $native = $event.SourceEventArgs.NewEvent
        $kind = if ($event.SourceIdentifier -eq 'NativeRelay.Start') {{ 'start' }} else {{ 'stop' }}
        $record = @{{
            kind = $kind
            pid = [int]$native.ProcessID
            parent_pid = [int]$native.ParentProcessID
            process_name = [string]$native.ProcessName
            session_id = [int]$native.SessionID
            exit_status = [uint32]$native.ExitStatus
        }}
        if ($includeCommand -and $kind -eq 'start') {{
            $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $($record.pid)" -ErrorAction SilentlyContinue
            if ($process) {{ $record.command_line = [string]$process.CommandLine }}
        }}
        Write-Record $record
        Remove-Event -EventIdentifier $event.EventIdentifier
    }}
}} catch {{
    try {{ Write-Record @{{ kind = 'error'; message = [string]$_.Exception.Message }} }} catch {{}}
    exit 5
}} finally {{
    Unregister-Event -SourceIdentifier NativeRelay.Start -ErrorAction SilentlyContinue
    Unregister-Event -SourceIdentifier NativeRelay.Stop -ErrorAction SilentlyContinue
}}
"""


class ElevatedWmiWatcher:
    """Elevated PowerShell WMI watcher communicating through a private temp file."""

    def __init__(self, process_handle, output_path: str, stop_path: str):
        self.process_handle = process_handle
        self.output_path = Path(output_path)
        self.stop_path = Path(stop_path)
        self._offset = 0
        self._buffer = ""
        self._stopped = False
        self._stop_lock = threading.Lock()

    @classmethod
    def launch(cls, include_command: bool = False):
        if os.name != "nt":
            raise OSError("UAC process tracing is available only on Windows")
        output_fd, output_path = tempfile.mkstemp(prefix="nativerelay-wmi-", suffix=".jsonl")
        stop_fd, stop_path = tempfile.mkstemp(prefix="nativerelay-wmi-", suffix=".stop")
        os.close(output_fd)
        os.close(stop_fd)
        # The random, user-owned temp files are created before elevation. The
        # elevated helper runs as the same user and only appends event records.
        script = _watcher_script(output_path, stop_path, include_command)
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        executable = os.environ.get("NATIVERELAY_POWERSHELL") or str(
            Path(os.environ.get("SystemRoot", r"C:\Windows"))
            / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        )
        if not Path(executable).is_absolute():
            for path in (output_path, stop_path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise OSError("NATIVERELAY_POWERSHELL must be an absolute executable path")
        parameters = f'-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {encoded}'
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
        shell32.ShellExecuteExW.restype = wintypes.BOOL
        info = _SHELLEXECUTEINFOW()
        info.cbSize = ctypes.sizeof(info)
        info.fMask = SEE_MASK_NOCLOSEPROCESS
        info.lpVerb = "runas"
        info.lpFile = executable
        info.lpParameters = parameters
        info.nShow = SW_HIDE
        if not shell32.ShellExecuteExW(ctypes.byref(info)):
            error = ctypes.get_last_error()
            for path in (output_path, stop_path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
            if error == ERROR_CANCELLED:
                return None
            raise ctypes.WinError(error)
        if not info.hProcess:
            for path in (output_path, stop_path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
            raise OSError("UAC helper started without a process handle")
        return cls(info.hProcess, output_path, stop_path)

    def read_records(self):
        try:
            with self.output_path.open("r", encoding="utf-8-sig", errors="replace") as stream:
                stream.seek(self._offset)
                chunk = stream.read()
                self._offset = stream.tell()
        except FileNotFoundError:
            return []
        self._buffer += chunk
        lines = self._buffer.splitlines(keepends=True)
        self._buffer = ""
        records = []
        for line in lines:
            if not line.endswith(("\n", "\r")):
                self._buffer = line
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records

    def poll(self):
        if self._stopped:
            return True
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.WaitForSingleObject.restype = wintypes.DWORD
        result = kernel32.WaitForSingleObject(self.process_handle, 0)
        return result == 0

    def stop(self, timeout: float = 4.0):
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True
            try:
                self.stop_path.write_text("stop", encoding="ascii")
            except OSError:
                pass
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
            kernel32.WaitForSingleObject.restype = wintypes.DWORD
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
            kernel32.TerminateProcess.restype = wintypes.BOOL
            result = kernel32.WaitForSingleObject(self.process_handle, int(timeout * 1000))
            if result == 258:  # WAIT_TIMEOUT: do not leave an orphaned elevated watcher.
                kernel32.TerminateProcess(self.process_handle, 1)
                kernel32.WaitForSingleObject(self.process_handle, 1000)
            kernel32.CloseHandle(self.process_handle)
            for path in (self.output_path, self.stop_path):
                try:
                    path.unlink()
                except OSError:
                    pass
