"""Transactional Linux privacy runtime orchestration.

This module coordinates prerequisites but never manufactures user consent.
A Linux desktop authorization session and a registered Polkit agent remain
requirements; WSL without a logind session is diagnosed as unsupported rather
than silently falling back to an application-owned prompt.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

EXIT_OK = 0
EXIT_UNAVAILABLE = 3
AGENT_NAMES = (
    "lxpolkit",
    "polkit-gnome-authentication-agent-1",
    "polkit-kde-authentication-agent-1",
    "polkit-mate-authentication-agent-1",
)


def _run(argv: list[str], *, timeout: float = 4.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, timeout=timeout, check=False,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(argv, 127, "", "")


def _wsl() -> bool:
    try:
        release = Path("/proc/sys/kernel/osrelease").read_text(encoding="utf-8").lower()
    except OSError:
        return False
    return "microsoft" in release or "wsl" in release


def _active_logind_session() -> tuple[bool, str]:
    loginctl = shutil.which("loginctl")
    if not loginctl:
        return False, "loginctl is unavailable"
    listed = _run([loginctl, "list-sessions", "--no-legend"])
    if listed.returncode != 0:
        return False, "systemd-logind could not enumerate sessions"
    uid = str(os.getuid())
    for line in listed.stdout.splitlines():
        fields = line.split()
        if not fields:
            continue
        details = _run([
            loginctl, "show-session", fields[0], "-p", "User", "-p", "Active",
            "-p", "State", "-p", "Type", "--value",
        ])
        values = details.stdout.splitlines()
        if details.returncode == 0 and len(values) >= 4:
            user, active, state, _session_type = values[:4]
            if user == uid and active == "yes" and state == "active":
                return True, "active logind session is available"
    return False, "no active logind session exists for this user"


def _agent_process() -> tuple[bool, str]:
    pgrep = shutil.which("pgrep")
    if not pgrep:
        return False, "pgrep is unavailable; cannot verify a desktop agent process"
    for name in AGENT_NAMES:
        result = _run([pgrep, "-u", str(os.getuid()), "-x", name])
        if result.returncode == 0 and result.stdout.strip():
            return True, f"{name} process detected (registration still depends on the desktop session)"
    return False, "no supported Polkit agent process detected"


def _check_runtime_dir() -> tuple[bool, str]:
    value = os.environ.get("XDG_RUNTIME_DIR")
    if not value:
        return False, "XDG_RUNTIME_DIR is unset"
    try:
        path = Path(value)
        info = path.stat()
        if not path.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
            return False, "XDG_RUNTIME_DIR must be a private, user-owned directory"
        return True, str(path)
    except OSError:
        return False, "XDG_RUNTIME_DIR does not exist or cannot be inspected"


def _activate_dbus_service(bus: str, name: str, object_path: str) -> None:
    """Trigger D-Bus activation without accessing service data."""
    busctl = shutil.which("busctl")
    if not busctl:
        return
    _run([busctl, "--" + bus, "call", name, object_path,
          "org.freedesktop.DBus.Peer", "Ping"], timeout=5)


def _start_agent_if_possible() -> None:
    """Start an installed Polkit agent only inside an existing GUI logind session."""
    session_ok, _ = _active_logind_session()
    if not session_ok or not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return
    present, _ = _agent_process()
    if present:
        return
    for name in AGENT_NAMES:
        executable = shutil.which(name)
        if not executable:
            continue
        try:
            subprocess.Popen([executable], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             start_new_session=True, env=os.environ.copy())
        except OSError:
            continue
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            present, _ = _agent_process()
            if present:
                return
            time.sleep(0.1)
        return

def _checks() -> list[dict[str, object]]:
    runtime_ok, runtime_detail = _check_runtime_dir()
    session_ok, session_detail = _active_logind_session()
    agent_ok, agent_detail = _agent_process()
    user_bus_ok = bool(os.environ.get("DBUS_SESSION_BUS_ADDRESS")) or (
        Path(os.environ.get("XDG_RUNTIME_DIR", "/nonexistent")) / "bus"
    ).exists()
    polkit_ok = _run(["systemctl", "is-active", "--quiet", "polkit.service"]).returncode == 0
    user_systemd_ok = _run(["systemctl", "--user", "show-environment"]).returncode == 0
    secret_ok = _run(["busctl", "--user", "status", "org.freedesktop.secrets"]).returncode == 0
    wsl = _wsl()
    return [
        {"name": "platform", "ok": sys.platform.startswith("linux"),
         "detail": f"{platform.platform()}" + (" (WSL detected)" if wsl else "")},
        {"name": "runtime_directory", "ok": runtime_ok, "detail": runtime_detail},
        {"name": "user_bus", "ok": user_bus_ok, "detail": "user D-Bus address/socket detected" if user_bus_ok else "user D-Bus is unavailable"},
        {"name": "user_systemd", "ok": user_systemd_ok, "detail": "systemd user manager responds" if user_systemd_ok else "systemd --user is unavailable"},
        {"name": "secret_service", "ok": secret_ok, "detail": "Secret Service responds on the user bus" if secret_ok else "Secret Service is unavailable or locked/unreachable"},
        {"name": "polkit", "ok": polkit_ok, "detail": "system Polkit daemon is active" if polkit_ok else "system Polkit daemon is not active"},
        {"name": "logind_session", "ok": session_ok, "detail": session_detail},
        {"name": "polkit_agent_process", "ok": agent_ok, "detail": agent_detail},
    ]


def _print_checks(checks: list[dict[str, object]]) -> bool:
    print("NativeRelay Linux privacy runtime")
    for item in checks:
        print(f"[{'OK' if item['ok'] else 'BLOCKED'}] {item['name']}: {item['detail']}")
    ready = all(bool(item["ok"]) for item in checks)
    if not ready and _wsl():
        print("\nWSL note: this environment currently has no active logind desktop session. "
              "Starting polkitd or lxpolkit alone cannot create one. NativeRelay will not "
              "replace OS authentication with an application prompt.")
    return ready


def _broker_socket() -> Path:
    return Path(os.environ["XDG_RUNTIME_DIR"]) / "nativerelay" / "broker.sock"


def _wait_for_broker(timeout: float = 8.0) -> bool:
    path = _broker_socket()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.25)
            probe.connect(str(path))
            return True
        except OSError:
            time.sleep(0.2)
        finally:
            probe.close()
    return False


def start_runtime() -> int:
    # D-Bus activation starts installed services when the session bus permits it.
    # These calls never read vault data or approve an authorization request.
    _activate_dbus_service("user", "org.freedesktop.secrets", "/org/freedesktop/secrets")
    _activate_dbus_service("system", "org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1")
    _start_agent_if_possible()
    checks = _checks()
    if not _print_checks(checks):
        print("\nNot starting the broker: required OS authorization prerequisites are missing.", file=sys.stderr)
        return EXIT_UNAVAILABLE
    started = _run(["systemctl", "--user", "start", "nativerelay-broker.service"], timeout=10)
    if started.returncode != 0 or not _wait_for_broker():
        print("NativeRelay broker did not become ready. Inspect: journalctl --user -u nativerelay-broker.service",
              file=sys.stderr)
        return EXIT_UNAVAILABLE
    print("NativeRelay privacy broker is ready.")
    return EXIT_OK


def token_test() -> int:
    if start_runtime() != EXIT_OK:
        return EXIT_UNAVAILABLE
    from .client import (
        read_network_identity_tokens,
        request_network_identity_token_grant,
    )
    try:
        grant = request_network_identity_token_grant(
            kinds=("ip", "mac"), interfaces=(), ttl_seconds=120, one_time=True,
        )
        tokens = read_network_identity_tokens(grant, kinds=("ip", "mac"), interfaces=())
    except Exception as exc:  # Do not expose request payloads or credentials.
        print(f"NativeRelay token test failed ({type(exc).__name__}): {exc}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    print(json.dumps({
        "authorized": True,
        "permission": "network.identity.token.read",
        "identity_tokens": tokens,
    }, indent=2))
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nativerelay-privacy",
        description="Diagnose and orchestrate NativeRelay's Linux OS-consent runtime.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("doctor", help="inspect prerequisites without changing system state")
    commands.add_parser("start", help="start the broker only when OS-consent prerequisites are ready")
    test = commands.add_parser("test", help="start runtime and perform a token-only consent test")
    test.add_argument("--mode", choices=("token",), default="token")
    args = parser.parse_args(argv)
    if not sys.platform.startswith("linux"):
        print("NativeRelay Linux privacy runtime is available only on Linux.", file=sys.stderr)
        return EXIT_UNAVAILABLE
    if args.command == "doctor":
        return EXIT_OK if _print_checks(_checks()) else EXIT_UNAVAILABLE
    if args.command == "start":
        return start_runtime()
    return token_test()


if __name__ == "__main__":
    raise SystemExit(main())
