"""Tests for the fail-closed network identity grant policy."""
from __future__ import annotations

import unittest

from nativerelay.privacy.grants import (
    ConsumerIdentity,
    ConsentDecision,
    GrantManager,
    NetworkIdentityRequest,
)
from nativerelay.privacy.network_identity import (
    NETWORK_IDENTITY_READ_PERMISSION,
    NETWORK_IDENTITY_TOKEN_READ_PERMISSION,
)


IDENTITY = ConsumerIdentity(
    consumer_id="com.example.consumer",
    pid=321,
    user_id="uid:1000",
    executable="/opt/example/consumer",
    executable_sha256="a" * 64,
    process_instance="boot:abc/process:321/start:12345",
)


class IdentityProvider:
    def __init__(self, identity=IDENTITY):
        self.identity = identity

    def identify(self):
        return self.identity


class Broker:
    def __init__(self, approved=True, identity=IDENTITY, request=None):
        self.approved = approved
        self.identity = identity
        self.request = request

    def request_consent(self, identity, request):
        return ConsentDecision(self.approved, self.identity, self.request or request)


class GrantManagerTests(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.identity = IdentityProvider()
        self.request = NetworkIdentityRequest(
            kinds=frozenset({"ip"}),
            interfaces=frozenset({"wlan0"}),
            ttl_seconds=30,
        )
        self.manager = GrantManager(
            broker=Broker(), identity_provider=self.identity,
            clock=lambda: self.now,
        )

    def test_denies_when_trusted_broker_is_missing(self):
        manager = GrantManager(identity_provider=self.identity, clock=lambda: self.now)
        self.assertIsNone(manager.request_grant(self.request))
        self.assertEqual(manager.audit_records()[-1].reason, "trusted_consent_unavailable")

    def test_denies_when_identity_provider_is_missing(self):
        manager = GrantManager(broker=Broker(), clock=lambda: self.now)
        self.assertIsNone(manager.request_grant(self.request))

    def test_denies_user_rejection(self):
        manager = GrantManager(
            broker=Broker(approved=False), identity_provider=self.identity,
            clock=lambda: self.now,
        )
        self.assertIsNone(manager.request_grant(self.request))

    def test_denies_decision_bound_to_another_identity(self):
        other = ConsumerIdentity(
            consumer_id="other", pid=322, user_id="uid:1000",
            executable="/opt/other", executable_sha256="b" * 64,
            process_instance="boot:abc/process:322/start:12346",
        )
        manager = GrantManager(
            broker=Broker(identity=other), identity_provider=self.identity,
            clock=lambda: self.now,
        )
        self.assertIsNone(manager.request_grant(self.request))

    def test_authorizes_only_matching_consumer_permission_kind_and_interface(self):
        grant = self.manager.request_grant(self.request)
        self.assertTrue(self.manager.authorize(
            grant, permission="network.identity.read", kind="ip", interface="wlan0"
        ))
        self.assertFalse(self.manager.authorize(
            grant, permission="other.permission", kind="ip", interface="wlan0"
        ))
        self.assertFalse(self.manager.authorize(
            grant, permission="network.identity.read", kind="mac", interface="wlan0"
        ))
        self.assertFalse(self.manager.authorize(
            grant, permission="network.identity.read", kind="ip", interface="eth0"
        ))

    def test_token_grant_never_authorizes_raw_disclosure(self):
        request = NetworkIdentityRequest(
            permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION,
            kinds=frozenset({"ip", "mac"}),
            interfaces=frozenset({"wlan0"}),
            ttl_seconds=30,
        )
        manager = GrantManager(
            broker=Broker(request=request),
            identity_provider=self.identity,
            clock=lambda: self.now,
        )
        grant = manager.request_grant(request)

        self.assertIsNotNone(grant)
        self.assertTrue(manager.authorize_collection(
            grant,
            permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION,
            kinds=frozenset({"ip", "mac"}),
            interfaces=frozenset({"wlan0"}),
        ))
        self.assertFalse(manager.authorize_collection(
            grant,
            permission=NETWORK_IDENTITY_READ_PERMISSION,
            kinds=frozenset({"ip", "mac"}),
            interfaces=frozenset({"wlan0"}),
        ))
        self.assertEqual(manager.audit_records()[-1].reason, "permission_mismatch")

    def test_wrong_process_identity_is_denied(self):
        grant = self.manager.request_grant(self.request)
        self.identity.identity = ConsumerIdentity(
            consumer_id=IDENTITY.consumer_id, pid=999, user_id=IDENTITY.user_id,
            executable=IDENTITY.executable, executable_sha256=IDENTITY.executable_sha256,
            process_instance="different-instance",
        )
        self.assertFalse(self.manager.authorize(
            grant, permission="network.identity.read", kind="ip", interface="wlan0"
        ))

    def test_expired_grant_is_denied(self):
        grant = self.manager.request_grant(self.request)
        self.now += 31
        self.assertFalse(self.manager.authorize(
            grant, permission="network.identity.read", kind="ip", interface="wlan0"
        ))
        self.assertEqual(self.manager.audit_records()[-1].reason, "grant_expired")

    def test_revocation_is_immediate(self):
        grant = self.manager.request_grant(self.request)
        self.assertTrue(self.manager.revoke(grant))
        self.assertFalse(self.manager.authorize(
            grant, permission="network.identity.read", kind="ip", interface="wlan0"
        ))

    def test_one_time_grant_cannot_be_reused(self):
        request = NetworkIdentityRequest(kinds=frozenset({"mac"}), one_time=True)
        grant = self.manager.request_grant(request)
        self.assertTrue(self.manager.authorize(
            grant, permission="network.identity.read", kind="mac"
        ))
        self.assertFalse(self.manager.authorize(
            grant, permission="network.identity.read", kind="mac"
        ))

    def test_audit_contains_no_network_identifier(self):
        grant = self.manager.request_grant(self.request)
        self.manager.authorize(
            grant, permission="network.identity.read", kind="ip", interface="wlan0"
        )
        rendered = repr(self.manager.audit_records())
        self.assertNotIn("192.0.2.1", rendered)
        self.assertNotIn("00:11:22:33:44:55", rendered)

    def test_invalid_scope_and_expiry_are_rejected(self):
        with self.assertRaises(ValueError):
            NetworkIdentityRequest(kinds=frozenset({"hostname"}))
        with self.assertRaises(ValueError):
            NetworkIdentityRequest(ttl_seconds=0)
        with self.assertRaises(ValueError):
            NetworkIdentityRequest(ttl_seconds=1.5)
        with self.assertRaises(ValueError):
            NetworkIdentityRequest(kinds="ip")
        with self.assertRaises(ValueError):
            NetworkIdentityRequest(interfaces="wlan0")


if __name__ == "__main__":
    unittest.main()
