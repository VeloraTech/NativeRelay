"""Tests for OS-protected broker state storage."""
from __future__ import annotations

import unittest

from nativerelay.privacy.protected_state import ProtectedGrantStateStore
from nativerelay.privacy.secret_store import SecretStoreUnavailable


class MemoryVault:
    def __init__(self):
        self.values = {}

    def get_secret(self, name):
        return self.values.get(name)

    def set_secret(self, name, value):
        self.values[name] = value


class FailingVault(MemoryVault):
    def set_secret(self, name, value):
        raise OSError("vault unavailable")


class ProtectedGrantStateStoreTests(unittest.TestCase):
    def setUp(self):
        self.vault = MemoryVault()
        self.store = ProtectedGrantStateStore(self.vault)

    def test_load_empty_store(self):
        self.assertIsNone(self.store.load())

    def test_round_trip_uses_secret_store(self):
        payload = b'{"version":1,"grants":[],"audit":[]}'
        self.store.save(payload)
        self.assertEqual(self.store.load(), payload)

    def test_rejects_unknown_schema(self):
        with self.assertRaises(ValueError):
            self.store.save(b'{"version":1,"grants":[],"other":[]}')

    def test_rejects_duplicate_keys(self):
        with self.assertRaises(ValueError):
            self.store.save(b'{"version":1,"version":1,"grants":[],"audit":[]}')

    def test_rejects_oversized_payload(self):
        with self.assertRaises(ValueError):
            self.store.save(b"x" * (1024 * 1024 + 1))

    def test_vault_failure_fails_closed(self):
        store = ProtectedGrantStateStore(FailingVault())
        with self.assertRaises(SecretStoreUnavailable):
            store.save(b'{"version":1,"grants":[],"audit":[]}')

    def test_refuses_unverified_write(self):
        class MismatchVault(MemoryVault):
            def get_secret(self, name):
                return b"different"
        store = ProtectedGrantStateStore(MismatchVault())
        with self.assertRaises(SecretStoreUnavailable):
            store.save(b'{"version":1,"grants":[],"audit":[]}')

    def test_requires_secret_store_contract(self):
        with self.assertRaises(TypeError):
            ProtectedGrantStateStore(object())


if __name__ == "__main__":
    unittest.main()
