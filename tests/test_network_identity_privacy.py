"""Tests for privacy-preserving network identity primitives."""
from __future__ import annotations

import threading
import unittest

from nativerelay.privacy import (
    NETWORK_IDENTITY_READ_PERMISSION,
    NetworkIdentityVault,
)


class TestSecretStore:
    """Thread-safe test-only store; never use this as production persistence."""

    def __init__(self):
        self.values = {}
        self.lock = threading.Lock()

    def get_secret(self, name):
        with self.lock:
            return self.values.get(name)

    def get_or_create_secret(self, name, factory):
        with self.lock:
            if name not in self.values:
                self.values[name] = factory()
            return self.values[name]

    def set_secret(self, name, value):
        with self.lock:
            self.values[name] = value


class NetworkIdentityVaultTests(unittest.TestCase):
    def setUp(self):
        self.store = TestSecretStore()
        self.vault = NetworkIdentityVault(self.store)

    def test_permission_name_is_stable_and_separate(self):
        self.assertEqual(NETWORK_IDENTITY_READ_PERMISSION, "network.identity.read")

    def test_ip_addresses_are_canonicalized(self):
        a = self.vault.pseudonymize("com.example.app", "ip", "2001:0db8:0:0::1")
        b = self.vault.pseudonymize("com.example.app", "ip", "2001:db8::1")
        self.assertEqual(a, b)

    def test_mac_addresses_are_canonicalized(self):
        a = self.vault.pseudonymize("com.example.app", "mac", "AA-BB-CC-DD-EE-FF")
        b = self.vault.pseudonymize("com.example.app", "mac", "aa:bb:cc:dd:ee:ff")
        self.assertEqual(a, b)

    def test_same_consumer_gets_stable_token(self):
        first = self.vault.pseudonymize("com.example.app", "ip", "192.0.2.10")
        second = self.vault.pseudonymize("com.example.app", "ip", "192.0.2.10")
        self.assertEqual(first.token, second.token)
        self.assertTrue(first.token.startswith("nrid:v1:"))

    def test_different_consumers_get_unlinkable_tokens(self):
        first = self.vault.pseudonymize("app.one", "mac", "00:11:22:33:44:55")
        second = self.vault.pseudonymize("app.two", "mac", "00:11:22:33:44:55")
        self.assertNotEqual(first.token, second.token)

    def test_token_does_not_contain_raw_identifier(self):
        raw = "203.0.113.42"
        result = self.vault.pseudonymize("com.example.app", "ip", raw)
        self.assertNotIn(raw, result.token)
        self.assertEqual(result.kind, "ip")
        self.assertEqual(result.scheme, "hmac-sha256")

    def test_invalid_ip_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "valid IP"):
            self.vault.pseudonymize("app", "ip", "999.999.999.999")

    def test_invalid_mac_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "valid MAC"):
            self.vault.pseudonymize("app", "mac", "not-a-mac")

    def test_unknown_identifier_kind_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "kind"):
            self.vault.pseudonymize("app", "hostname", "host.local")

    def test_invalid_app_id_is_rejected(self):
        with self.assertRaises(ValueError):
            self.vault.pseudonymize(" ", "ip", "192.0.2.1")

    def test_rotation_changes_tokens(self):
        first = self.vault.pseudonymize("app", "ip", "192.0.2.1").token
        self.vault.rotate("app")
        second = self.vault.pseudonymize("app", "ip", "192.0.2.1").token
        self.assertNotEqual(first, second)

    def test_secret_store_is_required(self):
        with self.assertRaises(TypeError):
            NetworkIdentityVault(object())


if __name__ == "__main__":
    unittest.main()
