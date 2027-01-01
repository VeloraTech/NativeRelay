"""Kernel-derived macOS local-socket peer identity."""
from __future__ import annotations
import ctypes, hashlib, os, sys
from pathlib import Path
from .grants import ConsumerIdentity


class MacOSPeerIdentityError(RuntimeError):
    """The kernel could not establish a stable same-user socket peer."""


class _PROC_BSDINFO(ctypes.Structure):
    _fields_ = [
        ("pbi_flags", ctypes.c_uint32), ("pbi_status", ctypes.c_uint32),
        ("pbi_xstatus", ctypes.c_uint32), ("pbi_pid", ctypes.c_uint32),
        ("pbi_ppid", ctypes.c_uint32), ("pbi_uid", ctypes.c_uint32),
        ("pbi_gid", ctypes.c_uint32), ("pbi_ruid", ctypes.c_uint32),
        ("pbi_rgid", ctypes.c_uint32), ("pbi_svuid", ctypes.c_uint32),
        ("pbi_svgid", ctypes.c_uint32), ("rfu_1", ctypes.c_uint32),
        ("pbi_comm", ctypes.c_char * 16), ("pbi_name", ctypes.c_char * 32),
        ("pbi_nfiles", ctypes.c_uint32), ("pbi_pgid", ctypes.c_uint32),
        ("pbi_pjobc", ctypes.c_uint32), ("e_tdev", ctypes.c_uint32),
        ("e_tpgid", ctypes.c_uint32), ("pbi_nice", ctypes.c_int32),
        ("pbi_start_tvsec", ctypes.c_uint64), ("pbi_start_tvusec", ctypes.c_uint64),
    ]


class MacOSUnixIdentityProvider:
    """Resolve UID/PID from accepted socket; bind identity to kernel process start time."""
    SOL_LOCAL, LOCAL_PEERPID, PROC_PIDTBSDINFO = 0, 2, 3

    def __init__(self, accepted_socket):
        if sys.platform != "darwin":
            raise OSError("macOS peer identity is only available on macOS")
        self._socket = accepted_socket

    @staticmethod
    def _libraries():
        try:
            libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
            proc = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True)
            libc.getpeereid.argtypes = [ctypes.c_int, ctypes.POINTER(ctypes.c_uint32),
                                        ctypes.POINTER(ctypes.c_uint32)]
            libc.getpeereid.restype = ctypes.c_int
            libc.getsockopt.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                        ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
            libc.getsockopt.restype = ctypes.c_int
            proc.proc_pidinfo.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint64,
                                          ctypes.c_void_p, ctypes.c_int]
            proc.proc_pidinfo.restype = ctypes.c_int
            proc.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
            proc.proc_pidpath.restype = ctypes.c_int
            return libc, proc
        except (AttributeError, OSError) as exc:
            raise MacOSPeerIdentityError("macOS process identity APIs unavailable") from exc

    def identify(self) -> ConsumerIdentity:
        libc, proc = self._libraries()
        uid, gid = ctypes.c_uint32(), ctypes.c_uint32()
        if libc.getpeereid(self._socket.fileno(), ctypes.byref(uid), ctypes.byref(gid)) != 0:
            raise MacOSPeerIdentityError("kernel peer credentials unavailable")
        if uid.value != os.getuid():
            raise MacOSPeerIdentityError("only same-user clients may access the broker")
        pid, length = ctypes.c_int32(), ctypes.c_uint32(ctypes.sizeof(ctypes.c_int32))
        if libc.getsockopt(self._socket.fileno(), self.SOL_LOCAL, self.LOCAL_PEERPID,
                           ctypes.byref(pid), ctypes.byref(length)) != 0 or pid.value <= 0:
            raise MacOSPeerIdentityError("kernel peer PID unavailable")
        info = _PROC_BSDINFO()
        size = proc.proc_pidinfo(pid.value, self.PROC_PIDTBSDINFO, 0,
                                 ctypes.byref(info), ctypes.sizeof(info))
        if size != ctypes.sizeof(info) or info.pbi_pid != pid.value or info.pbi_uid != uid.value:
            raise MacOSPeerIdentityError("peer process exited or identity changed")
        pathbuf = ctypes.create_string_buffer(4096)
        if proc.proc_pidpath(pid.value, pathbuf, len(pathbuf)) <= 0:
            raise MacOSPeerIdentityError("peer executable path unavailable")
        executable = os.fsdecode(pathbuf.value)
        digest = hashlib.sha256()
        try:
            with Path(executable).open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
        except OSError as exc:
            raise MacOSPeerIdentityError("peer executable cannot be hashed") from exc
        hexdigest = digest.hexdigest()
        instance = f"macos:pid:{pid.value}:start:{info.pbi_start_tvsec}.{info.pbi_start_tvusec:06d}"
        return ConsumerIdentity("sha256:" + hexdigest, pid.value, f"uid:{uid.value}",
                                executable, hexdigest, instance)
