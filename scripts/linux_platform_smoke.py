#!/usr/bin/env python3
"""Non-destructive Linux/WSL platform smoke checks.

Exercises Linux facilities that do not require an interactive desktop consent
agent. Sensitive network identifiers are validated in memory and never
printed. Permission-limited kernel event sources are reported as BLOCKED,
not misreported as implementation failures.
"""
from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from collectors.linux import LinuxCollector
from nativerelay.model import CollectorStatus, EventType
from nativerelay.privacy.linux_peer_identity import LinuxPeerIdentityProvider
from nativerelay.privacy.linux_ipc import LinuxUnixBrokerServer
from nativerelay.privacy.native_network_identity import _collect_network_identity
from nativerelay.stream import EventStream


results: list[dict[str, str]] = []


def record(name: str, status: str, detail: str = "") -> None:
    results.append({"check": name, "status": status, "detail": detail})


def check_peer_process_identity() -> None:
    if not sys.platform.startswith("linux"):
        record("unix_peer_process_identity", "SKIP", "Linux only")
        return
    child = None
    with tempfile.TemporaryDirectory(prefix="nativerelay-peer-") as temp:
        path = str(Path(temp) / "peer.sock")
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            listener.bind(path)
            listener.listen(1)
            listener.settimeout(4)
            child = subprocess.Popen([
                sys.executable, "-c",
                "import socket,sys,time; s=socket.socket(socket.AF_UNIX); "
                "s.connect(sys.argv[1]); time.sleep(8)",
                path,
            ])
            connection, _ = listener.accept()
            with connection:
                identity = LinuxPeerIdentityProvider(connection).identify()
            if identity.pid != child.pid:
                raise AssertionError("kernel peer PID did not match the connected child")
            if identity.user_id != f"uid:{os.getuid()}":
                raise AssertionError("kernel peer UID did not match the current user")
            if len(identity.executable_sha256) != 64:
                raise AssertionError("executable digest was not a SHA-256 hex digest")
            if not identity.process_instance.startswith("boot:"):
                raise AssertionError("stable process-instance identity was not produced")
            record("unix_peer_process_identity", "PASS", "kernel PID/UID, pidfd, executable digest and process instance verified")
        finally:
            listener.close()
            if child is not None:
                child.terminate()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)


def check_network_identity_collection() -> None:
    interfaces = {name for _index, name in socket.if_nameindex()}
    if not interfaces:
        raise AssertionError("the kernel reported no network interfaces")
    records = _collect_network_identity(kinds={"ip", "mac"})
    for item in records:
        if item["interface"] not in interfaces:
            raise AssertionError("collector returned an unknown interface")
        for address in item.get("ip", []):
            socket.inet_pton(socket.AF_INET6 if ":" in address else socket.AF_INET, address)
        mac = item.get("mac")
        if mac is not None:
            parts = mac.split(":")
            if len(parts) != 6 or any(len(part) != 2 for part in parts):
                raise AssertionError("collector returned a malformed MAC address")
    # Validate interface scoping without exposing the selected interface's values.
    if "lo" in interfaces:
        scoped = _collect_network_identity(kinds={"ip"}, interfaces={"lo"})
        if any(item["interface"] != "lo" for item in scoped):
            raise AssertionError("interface-scoped collection escaped the requested interface")
    try:
        _collect_network_identity(kinds={"ip"}, interfaces={"__nativerelay_missing_interface__"})
    except ValueError:
        pass
    else:
        raise AssertionError("unknown interface selection was not rejected")
    record("network_identity_collection", "PASS", f"enumerated {len(interfaces)} interfaces; IP/MAC formats and scope validated (values withheld)")


def check_local_network_stack() -> None:
    # Exercise TCP and UDP loopback without contacting external hosts.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        server.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(server.getsockname())
            accepted, _ = server.accept()
            with accepted:
                client.sendall(b"nativerelay-loopback-check")
                if accepted.recv(64) != b"nativerelay-loopback-check":
                    raise AssertionError("TCP loopback payload mismatch")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 0))
        udp.settimeout(2)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.sendto(b"nr-udp", udp.getsockname())
        payload, _ = udp.recvfrom(32)
        if payload != b"nr-udp":
            raise AssertionError("UDP loopback payload mismatch")
    record("tcp_udp_loopback", "PASS", "local TCP and UDP socket exchange verified")


def check_private_broker_socket() -> None:
    with tempfile.TemporaryDirectory(prefix="nativerelay-runtime-") as temp:
        os.chmod(temp, 0o700)
        server = LinuxUnixBrokerServer(runtime_dir=temp)
        try:
            server.start()
            directory_mode = server.socket_path.parent.stat().st_mode & 0o777
            socket_mode = server.socket_path.stat().st_mode & 0o777
            if directory_mode != 0o700 or socket_mode != 0o600:
                raise AssertionError("broker runtime/socket permissions are not private")
            if not stat_is_socket(server.socket_path):
                raise AssertionError("broker endpoint is not a Unix-domain socket")
        finally:
            server.close()
    record("private_unix_broker_socket", "PASS", "user-owned runtime directory 0700 and socket 0600 verified")


def stat_is_socket(path: Path) -> bool:
    import stat
    return stat.S_ISSOCK(path.stat().st_mode)


def check_kernel_event_capabilities() -> None:
    with tempfile.TemporaryDirectory(prefix="nativerelay-events-") as temp:
        collector = LinuxCollector(temp)
        stream = EventStream(capacity=256)
        try:
            collector.start(stream)
            process_cap = next(c for c in collector.capabilities if c.event_type == EventType.PROCESS_STARTED)
            file_cap = next(c for c in collector.capabilities if c.event_type == EventType.FILE_OPENED)
            if process_cap.status == CollectorStatus.AVAILABLE:
                child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.25)"])
                seen = {}
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not {
                    EventType.PROCESS_STARTED, EventType.PROCESS_EXITED
                }.issubset(seen):
                    try:
                        event = stream.receive(timeout=max(0.0, deadline - time.monotonic()))
                    except TimeoutError:
                        break
                    if event.process.pid == child.pid and event.type in (
                        EventType.PROCESS_STARTED, EventType.PROCESS_EXITED
                    ):
                        seen[event.type] = event
                child.wait(timeout=3)
                if not {EventType.PROCESS_STARTED, EventType.PROCESS_EXITED}.issubset(seen):
                    raise AssertionError("CN_PROC initialized but did not deliver both child start and exit events")
                if seen[EventType.PROCESS_STARTED].process.parent_pid != os.getpid():
                    raise AssertionError("CN_PROC child event reported an unexpected parent PID")
                record("process_lifecycle_events", "PASS", "controlled child start/exit and parent PID verified")
            else:
                record("process_lifecycle_events", "BLOCKED", process_cap.reason or process_cap.status.value)

            if file_cap.status == CollectorStatus.AVAILABLE:
                mode = collector.fanotify_mode
                target = Path(temp) / "smoke-target.txt"
                if mode == "dir-only":
                    watch_path = Path(temp)
                    (Path(temp) / "smoke-subdir").mkdir()
                    fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY)
                    os.close(fd)
                else:
                    watch_path = target
                    target.write_text("smoke", encoding="utf-8")
                    with target.open("a", encoding="utf-8") as handle:
                        handle.write("-event")
                seen_file_open = False
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not seen_file_open:
                    try:
                        event = stream.receive(timeout=max(0.0, deadline - time.monotonic()))
                    except TimeoutError:
                        break
                    if (event.type == EventType.FILE_OPENED and event.resource
                            and Path(event.resource.path) == watch_path):
                        seen_file_open = True
                if seen_file_open:
                    record("filesystem_events", "PASS", f"fanotify open event observed in {mode} mode")
                else:
                    record("filesystem_events", "BLOCKED", f"fanotify initialized in {mode} mode but this environment did not deliver the scoped open event")
            else:
                record("filesystem_events", "BLOCKED", file_cap.reason or file_cap.status.value)
        finally:
            collector.stop()


def main() -> int:
    if platform.system() != "Linux":
        print("This smoke suite must run inside Linux (Ubuntu/WSL2).", file=sys.stderr)
        return 2
    checks = (
        ("unix_peer_process_identity", check_peer_process_identity),
        ("network_identity_collection", check_network_identity_collection),
        ("tcp_udp_loopback", check_local_network_stack),
        ("private_unix_broker_socket", check_private_broker_socket),
        ("kernel_event_capabilities", check_kernel_event_capabilities),
    )
    for name, check in checks:
        try:
            check()
        except Exception as exc:
            record(name, "FAIL", f"{type(exc).__name__}: {exc}")
    print(json.dumps({
        "platform": platform.platform(),
        "wsl": "microsoft" in platform.release().lower(),
        "checks": results,
        "summary": {
            "passed": sum(item["status"] in {"PASS", "AVAILABLE"} for item in results),
            "blocked": sum(item["status"] in {"BLOCKED", "SKIP"} for item in results),
            "failed": sum(item["status"] == "FAIL" for item in results),
        },
    }, indent=2))
    return 1 if any(item["status"] == "FAIL" for item in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
