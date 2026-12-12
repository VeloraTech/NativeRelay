"""Tests for OS-backed secret-store selection and atomic storage behavior."""
from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from nativerelay.privacy.secret_store import (
    _BaseSecretStore,
    SecretStoreUnavailable,
    create_platform_secret_store,
)


class MemoryTestStore(_BaseSecretStore):
    """Test double only; deliberately not a production backend."""

    def __init__(self, root):
        super().__init__()
        self.values = {}
        self._lock_path = Path(root) / "lock" / "secret-store.lock"

    def get_secret(self, name):
        return self.values.get(name)

    def set_secret(self, name, value):
        self.values[name] = value


class SecretStoreTests(unittest.TestCase):
    def test_get_or_create_persists_and_reuses_secret(self):
        with tempfile.TemporaryDirectory() as root:
            store = MemoryTestStore(root)
            first = store.get_or_create_secret("consumer-a", lambda: b"secret-one")
            second = store.get_or_create_secret("consumer-a", lambda: b"secret-two")
            self.assertEqual(first, b"secret-one")
            self.assertEqual(second, first)

    def test_get_or_create_is_serialized_between_threads(self):
        with tempfile.TemporaryDirectory() as root:
            store = MemoryTestStore(root)
            results = []
            barrier = threading.Barrier(8)

            def worker():
                barrier.wait()
                results.append(store.get_or_create_secret("shared", lambda: b"one-key"))

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=5)
            self.assertEqual(len(results), 8)
            self.assertEqual(set(results), {b"one-key"})

    def test_factory_must_return_nonempty_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            store = MemoryTestStore(root)
            with self.assertRaises(ValueError):
                store.get_or_create_secret("bad", lambda: "not-bytes")

    def test_invalid_secret_name_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            store = MemoryTestStore(root)
            with self.assertRaises(ValueError):
                store.get_or_create_secret("bad\nname", lambda: b"x")

    def test_platform_factory_fails_closed_on_unknown_platform(self):
        with patch("nativerelay.privacy.secret_store.platform.system", return_value="Plan9"):
            with self.assertRaises(SecretStoreUnavailable):
                create_platform_secret_store()


if __name__ == "__main__":
    unittest.main()
