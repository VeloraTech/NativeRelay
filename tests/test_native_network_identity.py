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
    @unittest.skipIf(sys.platform == "darwin", "raw network identity collection is not implemented on macOS yet")
    def test_native_collector_returns_only_requested_fields(self):
        records = _collect_network_identity(kinds={"ip"}, interfaces=())
        self.assertIsInstance(records, list)
        for record in records:
            self.assertEqual(set(record), {"interface", "ip"})
            self.assertIsInstance(record["interface"], str)
            for address in record["ip"]:
                ipaddress.ip_address(address)

    @unittest.skipIf(sys.platform == "darwin", "raw network identity collection is not implemented on macOS yet")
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
