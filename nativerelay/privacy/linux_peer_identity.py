"""Linux peer identity resolution for a trusted local IPC broker.

The resolver obtains PID/UID from kernel-supplied Unix-socket peer credentials.
It deliberately accepts an already-accepted server-side socket and never a
caller-supplied PID. Only the broker process should own this socket.
"""
from __future__ import annotations

import hashlib
import os
import select
import socket
import struct
import sys
from pathlib import Path

from .grants import ConsumerIdentity


class PeerIdentityError(RuntimeError):
    """Raised when the OS cannot establish a stable peer process identity."""


class LinuxPeerIdentityProvider:
    """Resolve the process on the other end of an accepted AF_UNIX connection."""

    def __init__(self, accepted_socket: socket.socket, *, proc_root: str | os.PathLike = "/proc"):
        if not sys.platform.startswith("linux"):
            raise OSError("Linux peer credentials are only available on Linux")
        if not hasattr(socket, "SO_PEERCRED"):
            raise OSError("SO_PEERCRED is unavailable on this platform")
        self._socket = accepted_socket
        self._proc_root = Path(proc_root)

    def identify(self) -> ConsumerIdentity:
        pidfd = None
        try:
            raw = self._socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", raw)
            # SO_PEERPIDFD (Linux 6.5+) pins the exact peer process.
            pidfd = self._socket.getsockopt(socket.SOL_SOCKET, 77)
            if isinstance(pidfd, bytes):
                pidfd = struct.unpack("i", pidfd)[0]
            if not isinstance(pidfd, int) or pidfd < 0:
                raise PeerIdentityError("kernel did not provide a peer pidfd")
        except (OSError, struct.error) as exc:
            raise PeerIdentityError("kernel peer credentials and pidfd are required") from exc
        if pid <= 0 or uid < 0:
            os.close(pidfd)
            raise PeerIdentityError("kernel returned invalid peer credentials")
        try:
            fdinfo = (Path("/proc/self/fdinfo") / str(pidfd)).read_text(encoding="ascii")
            pinned_pid = next(int(line.split(":", 1)[1].strip()) for line in fdinfo.splitlines() if line.startswith("Pid:"))
            if pinned_pid != pid:
                raise PeerIdentityError("peer pidfd does not match peer credentials")
            proc = self._proc_root / str(pid)
            executable = os.readlink(proc / "exe")
            digest = hashlib.sha256()
            with Path(executable).open("rb") as binary:
                for chunk in iter(lambda: binary.read(1024 * 1024), b""):
                    digest.update(chunk)
            executable_hash = digest.hexdigest()
            stat_text = (proc / "stat").read_text(encoding="utf-8")
            stat_tail = stat_text[stat_text.rfind(")") + 2:].split()
            start_ticks = stat_tail[19]
            boot_id = (self._proc_root / "sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            poller = select.poll()
            poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
            if poller.poll(0):
                raise PeerIdentityError("peer process exited during identity resolution")
            if not boot_id or not start_ticks.isdigit():
                raise PeerIdentityError("peer process instance metadata is invalid")
            return ConsumerIdentity(
                consumer_id=f"sha256:{executable_hash}", pid=pid, user_id=f"uid:{uid}",
                executable=executable, executable_sha256=executable_hash,
                process_instance=f"boot:{boot_id}/pid:{pid}/start:{start_ticks}",
            )
        except (OSError, IndexError, ValueError, StopIteration) as exc:
            if isinstance(exc, PeerIdentityError):
                raise
            raise PeerIdentityError("could not establish peer executable/process instance") from exc
        finally:
            os.close(pidfd)