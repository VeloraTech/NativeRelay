"""Persistence tests for the network-identity grant manager."""
from __future__ import annotations

import unittest

from nativerelay.privacy.grants import (
    ConsumerIdentity, ConsentDecision, GrantManager, NetworkIdentityRequest,
)


IDENTITY = ConsumerIdentity(
    consumer_id="org.example.viewer", pid=451, user_id="uid:1000",
    executable="/usr/bin/example", executable_sha256="a" * 64,
    process_instance="boot:test/process:451/start:99",
)


class IdentityProvider:
    def identify(self):
        return IDENTITY


class ApprovingBroker:
    def request_consent(self, identity, request):
        return ConsentDecision(True, identity, request)


class MemoryStateStore:
    def __init__(self, payload=None):
        self.payload = payload

    def load(self):
        return self.payload

    def save(self, payload):
        self.payload = payload


class FailingStateStore(MemoryStateStore):
    def save(self, payload):
        raise OSError("protected vault unavailable")


class PersistentGrantManagerTests(unittest.TestCase):
    def setUp(self):
        self.now = 5000.0
        self.store = MemoryStateStore()
        self.provider = IdentityProvider()

    def manager(self, store=None):
        return GrantManager(
            broker=ApprovingBroker(), identity_provider=self.provider,
            clock=lambda: self.now, state_store=store or self.store,
        )

    def test_grant_survives_manager_restart(self):
        first = self.manager()
        request = NetworkIdentityRequest(kinds=frozenset({"ip"}), one_time=False)
        grant = first.request_grant(request)
        self.assertIsNotNone(grant)
        restarted = self.manager()
        self.assertTrue(restarted.authorize(
            grant, permission="network.identity.read", kind="ip"
        ))

    def test_one_time_consumption_survives_restart(self):
        first = self.manager()
        request = NetworkIdentityRequest(kinds=frozenset({"mac"}), one_time=True)
        grant = first.request_grant(request)
        self.assertTrue(first.authorize(
            grant, permission="network.identity.read", kind="mac"
        ))
        restarted = self.manager()
        self.assertFalse(restarted.authorize(
            grant, permission="network.identity.read", kind="mac"
        ))

    def test_revocation_survives_restart(self):
        first = self.manager()
        grant = first.request_grant(NetworkIdentityRequest(kinds=frozenset({"ip"})))
        self.assertTrue(first.revoke(grant))
        restarted = self.manager()
        self.assertFalse(restarted.authorize(
            grant, permission="network.identity.read", kind="ip"
        ))

    def test_expired_grant_remains_expired_after_restart(self):
        first = self.manager()
        grant = first.request_grant(
            NetworkIdentityRequest(kinds=frozenset({"ip"}), ttl_seconds=5)
        )
        self.now += 6
        restarted = self.manager()
        self.assertFalse(restarted.authorize(
            grant, permission="network.identity.read", kind="ip"
        ))

    def test_persistence_failure_prevents_grant_issuance(self):
        manager = self.manager(FailingStateStore())
        grant = manager.request_grant(NetworkIdentityRequest(kinds=frozenset({"ip"})))
        self.assertIsNone(grant)

    def test_corrupt_state_fails_closed_on_startup(self):
        store = MemoryStateStore(b'{"version":1,"version":1,"grants":[],"audit":[]}')
        with self.assertRaises(ValueError):
            self.manager(store)

    def test_persisted_state_contains_no_raw_network_values(self):
        manager = self.manager()
        manager.request_grant(NetworkIdentityRequest(kinds=frozenset({"ip", "mac"})))
        self.assertNotIn(b"192.0.2.1", self.store.payload)
        self.assertNotIn(b"00:11:22:33:44:55", self.store.payload)

    def test_audit_is_restored(self):
        manager = self.manager()
        manager.request_grant(NetworkIdentityRequest(kinds=frozenset({"ip"})))
        restarted = self.manager()
        self.assertEqual(restarted.audit_records()[0].event, "granted")


if __name__ == "__main__":
    unittest.main()
