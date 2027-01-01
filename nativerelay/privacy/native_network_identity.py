"""Native OS network-identity collection.

Raw values are returned only to the trusted broker process. IPC callers must
pass GrantManager.authorize_collection before this module is invoked.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import sys
import shutil
import subprocess
from pathlib import Path
from typing import Iterable


class NetworkIdentityCollectionError(RuntimeError):
    """The native OS collector could not safely enumerate network interfaces."""


def _collect_network_identity(
    *, kinds: Iterable[str], interfaces: Iterable[str] = ()
) -> list[dict[str, object]]:
    requested_kinds = frozenset(kinds)
    selected = frozenset(interfaces)
    if not requested_kinds or not requested_kinds.issubset({"ip", "mac"}):
        raise ValueError("kinds must contain ip and/or mac")
    if any(not isinstance(name, str) or not name or len(name) > 128 for name in selected):
        raise ValueError("invalid interface selection")
    if sys.platform.startswith("linux"):
        return _collect_linux(requested_kinds, selected)
    if sys.platform == "win32":
        return _collect_windows(requested_kinds, selected)
    if sys.platform == "darwin":
        return _collect_macos(requested_kinds, selected)
    raise NetworkIdentityCollectionError("native raw network identity is unsupported on this OS")


def _collect_linux(kinds: frozenset[str], selected: frozenset[str]) -> list[dict[str, object]]:
    import fcntl
    import struct

    interfaces = socket.if_nameindex()
    known = {name for _index, name in interfaces}
    if selected and not selected.issubset(known):
        raise ValueError("requested interface does not exist")
    ipv6_by_interface: dict[str, list[str]] = {}
    if "ip" in kinds:
        try:
            for line in Path("/proc/net/if_inet6").read_text(encoding="ascii").splitlines():
                address_hex, _index, _prefix, _scope, flags, name = line.split()
                flag_value = int(flags, 16)
                if flag_value & (0x40 | 0x08):  # tentative or DAD-failed
                    continue
                address = str(ipaddress.IPv6Address(bytes.fromhex(address_hex)))
                ipv6_by_interface.setdefault(name, []).append(address)
        except FileNotFoundError:
            pass

    result = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ioctl_socket:
        for _index, name in interfaces:
            if selected and name not in selected:
                continue
            record: dict[str, object] = {"interface": name}
            if "mac" in kinds:
                try:
                    mac = (Path("/sys/class/net") / name / "address").read_text(encoding="ascii").strip().lower()
                    if len(mac) == 17 and mac.count(":") == 5:
                        record["mac"] = mac
                except OSError:
                    pass
            if "ip" in kinds:
                addresses = list(ipv6_by_interface.get(name, ()))
                if len(os.fsencode(name)) <= 15:
                    request = struct.pack("256s", os.fsencode(name))
                    try:
                        response = fcntl.ioctl(ioctl_socket.fileno(), 0x8915, request)
                        ipv4 = socket.inet_ntoa(response[20:24])
                        if not ipaddress.ip_address(ipv4).is_unspecified:
                            addresses.insert(0, ipv4)
                    except OSError:
                        pass
                if addresses:
                    record["ip"] = sorted(set(addresses))
            if ("mac" in record) or ("ip" in record):
                result.append(record)
    return result


class _SOCKET_ADDRESS(__import__("ctypes").Structure):
    _fields_ = [("lpSockaddr", __import__("ctypes").c_void_p), ("iSockaddrLength", __import__("ctypes").c_int)]


def _collect_windows(kinds: frozenset[str], selected: frozenset[str]) -> list[dict[str, object]]:
    import ctypes
    from ctypes import wintypes

    class UNICAST(ctypes.Structure):
        pass

    class ADAPTER(ctypes.Structure):
        pass

    PUNICAST = ctypes.POINTER(UNICAST)
    PADAPTER = ctypes.POINTER(ADAPTER)
    UNICAST._fields_ = [
        ("Length", wintypes.ULONG), ("Flags", wintypes.DWORD),
        ("Next", PUNICAST), ("Address", _SOCKET_ADDRESS),
        ("PrefixOrigin", ctypes.c_int), ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int), ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG), ("LeaseLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
    ]
    ADAPTER._fields_ = [
        ("Length", wintypes.ULONG), ("IfIndex", wintypes.DWORD),
        ("Next", PADAPTER), ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", PUNICAST), ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p), ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", wintypes.LPWSTR), ("Description", wintypes.LPWSTR),
        ("FriendlyName", wintypes.LPWSTR), ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.DWORD), ("Flags", wintypes.DWORD),
        ("Mtu", wintypes.DWORD), ("IfType", wintypes.DWORD),
        ("OperStatus", wintypes.DWORD), ("Ipv6IfIndex", wintypes.DWORD),
        ("ZoneIndices", wintypes.DWORD * 16), ("FirstPrefix", ctypes.c_void_p),
    ]

    iphlpapi = ctypes.WinDLL("iphlpapi.dll", use_last_error=True)
    get_adapters = iphlpapi.GetAdaptersAddresses
    get_adapters.argtypes = [
        wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
        PADAPTER, ctypes.POINTER(wintypes.ULONG),
    ]
    get_adapters.restype = wintypes.ULONG
    size = wintypes.ULONG(15000)
    buffer = ctypes.create_string_buffer(size.value)
    status = get_adapters(0, 0, None, ctypes.cast(buffer, PADAPTER), ctypes.byref(size))
    if status == 111:  # ERROR_BUFFER_OVERFLOW
        buffer = ctypes.create_string_buffer(size.value)
        status = get_adapters(0, 0, None, ctypes.cast(buffer, PADAPTER), ctypes.byref(size))
    if status != 0:
        raise NetworkIdentityCollectionError(f"GetAdaptersAddresses failed ({status})")

    output = []
    adapter = ctypes.cast(buffer, PADAPTER)
    while adapter:
        item = adapter.contents
        name = item.FriendlyName or item.AdapterName.decode("ascii", "replace")
        # Operationally down and loopback interfaces are not useful identities.
        if item.OperStatus == 1 and item.IfType != 24 and (not selected or name in selected):
            record: dict[str, object] = {"interface": name}
            if "mac" in kinds and item.PhysicalAddressLength == 6:
                raw_mac = bytes(item.PhysicalAddress[:item.PhysicalAddressLength])
                if len(raw_mac) >= 6:
                    record["mac"] = ":".join(f"{part:02x}" for part in raw_mac[:6])
            if "ip" in kinds:
                addresses = []
                unicast = item.FirstUnicastAddress
                while unicast:
                    sockaddr = unicast.contents.Address.lpSockaddr
                    if sockaddr and unicast.contents.DadState in (3, 4):
                        family = ctypes.cast(sockaddr, ctypes.POINTER(ctypes.c_ushort)).contents.value
                        if family == socket.AF_INET:
                            raw = ctypes.string_at(sockaddr + 4, 4)
                            address = socket.inet_ntop(socket.AF_INET, raw)
                        elif family == 23:  # Windows AF_INET6
                            raw = ctypes.string_at(sockaddr + 8, 16)
                            address = socket.inet_ntop(socket.AF_INET6, raw)
                        else:
                            address = None
                        if address and not ipaddress.ip_address(address).is_unspecified:
                            addresses.append(address)
                    unicast = unicast.contents.Next
                if addresses:
                    record["ip"] = sorted(set(addresses))
            if "mac" in record or "ip" in record:
                output.append(record)
        adapter = item.Next
    if selected and not output:
        raise ValueError("no selected active interface was found")
    return output



def _collect_macos(kinds: frozenset[str], selected: frozenset[str]) -> list[dict[str, object]]:
    """Read macOS interface identities with a fixed-argument, shell-free ifconfig call."""
    known = {name for _index, name in socket.if_nameindex()}
    if selected and not selected.issubset(known):
        raise ValueError("requested interface does not exist")
    executable = "/sbin/ifconfig"
    if not os.path.exists(executable):
        executable = shutil.which("ifconfig") or ""
    if not executable:
        raise NetworkIdentityCollectionError("macOS ifconfig is unavailable")
    try:
        result = subprocess.run([executable, "-a"], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=10, check=False,
            env={"PATH": "/sbin:/usr/sbin:/bin:/usr/bin", "LC_ALL": "C"})
    except (OSError, subprocess.SubprocessError) as exc:
        raise NetworkIdentityCollectionError("macOS interface enumeration failed") from exc
    if result.returncode != 0:
        raise NetworkIdentityCollectionError("macOS interface enumeration failed")
    output, current = {}, None
    for line in result.stdout.splitlines():
        if line and not line[0].isspace() and ":" in line:
            name = line.split(":", 1)[0].strip()
            current = name if name in known and (not selected or name in selected) else None
            if current:
                output.setdefault(current, {"interface": current})
            continue
        if current is None:
            continue
        value = line.strip()
        if "mac" in kinds and value.startswith("ether "):
            candidate = value.split()[1].lower()
            if len(candidate) == 17 and candidate.count(":") == 5:
                output[current]["mac"] = candidate
        if "ip" not in kinds:
            continue
        address = None
        if value.startswith("inet "):
            parts = value.split(); address = parts[1] if len(parts) > 1 else None
        elif value.startswith("inet6 "):
            parts = value.split(); address = parts[1].split("%", 1)[0] if len(parts) > 1 else None
        if not address or any(flag in value.casefold() for flag in
                              ("tentative", "duplicated", "detached", "unspecified")):
            continue
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError:
            continue
        if not parsed.is_unspecified and not parsed.is_multicast:
            output[current].setdefault("ip", []).append(str(parsed))
    records = []
    for name in sorted(output):
        record = output[name]
        if "ip" in record:
            record["ip"] = sorted(set(record["ip"]))
        if any(kind in record for kind in kinds):
            records.append(record)
    if selected and not records:
        raise ValueError("no selected interface with requested identity data was found")
    return records
