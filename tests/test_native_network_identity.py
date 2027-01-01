"""Native network identity collector tests; values stay inside test process."""
import ipaddress
import re
import socket
import sys
import unittest

from nativerelay.privacy.native_network_identity import (
    _collect_network_identity,
    NetworkIdentityCollectionError,
)


class NativeNetworkIdentityTests(unittest.TestCase):
    def test_native_collector_returns_only_requested_fields(self):
        records = _collect_network_identity(kinds={"ip"}, interfaces=())
        self.assertIsInstance(records, list)
        for record in records:
            self.assertEqual(set(record), {"interface", "ip"})
            self.assertIsInstance(record["interface"], str)
            for address in record["ip"]:
                ipaddress.ip_address(address)

    def test_mac_values_are_canonical(self):
        records = _collect_network_identity(kinds={"mac"}, interfaces=())
        self.assertIsInstance(records, list)
        for record in records:
            self.assertEqual(set(record), {"interface", "mac"})
            self.assertRegex(record["mac"], r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

    def test_unknown_interface_is_rejected(self):
        with self.assertRaises((ValueError, NetworkIdentityCollectionError)):
            _collect_network_identity(kinds={"ip"}, interfaces={"__nativerelay_missing__"})

    def test_invalid_kinds_are_rejected_before_os_access(self):
        with self.assertRaises(ValueError):
            _collect_network_identity(kinds={"hostname"})

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux-specific interface selection")
    def test_linux_loopback_selection_is_scoped(self):
        names = {name for _index, name in socket.if_nameindex()}
        if "lo" not in names:
            self.skipTest("loopback interface is unavailable")
        records = _collect_network_identity(kinds={"ip"}, interfaces={"lo"})
        self.assertTrue(all(item["interface"] == "lo" for item in records))


if __name__ == "__main__":
    unittest.main()



    @unittest.skipUnless(sys.platform == "darwin", "macOS-specific ifconfig parser")
    def test_macos_collector_parses_addresses_and_mac(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        from nativerelay.privacy import native_network_identity as native
        sample = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
        ether aa:bb:cc:dd:ee:ff
        inet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
        inet6 2001:db8::10 prefixlen 64
        inet6 fe80::1%en0 prefixlen 64 tentative
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
        inet 127.0.0.1 netmask 0xff000000
"""
        with patch.object(native.socket, "if_nameindex", return_value=[(1, "en0"), (2, "lo0")]), \
             patch.object(native.os.path, "exists", return_value=True), \
             patch.object(native.subprocess, "run", return_value=SimpleNamespace(
                 returncode=0, stdout=sample)):
            result = native._collect_macos(frozenset({"ip", "mac"}), frozenset())
        self.assertEqual(result[0]["interface"], "en0")
        self.assertEqual(result[0]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(result[0]["ip"], ["192.0.2.10", "2001:db8::10"])
