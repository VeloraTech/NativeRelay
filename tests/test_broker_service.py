"""End-to-end authorization tests for raw network identity collection."""
import json
import unittest

from nativerelay.privacy.broker_service import _consumer_namespace, process_request
from nativerelay.privacy.grants import ConsumerIdentity
from nativerelay.privacy.network_identity import NETWORK_IDENTITY_TOKEN_READ_PERMISSION


IDENTITY = ConsumerIdentity(
    consumer_id="sha256:" + "a" * 64,
    pid=123,
    user_id="uid:1000",
    executable="/usr/bin/native-relay-test-consumer",
    executable_sha256="a" * 64,
    process_instance="boot:test/pid:123/start:9",
)


class IdentityProvider:
    def identify(self):
        return IDENTITY


class Consent:
    def present(self, identity, request):
        return identity == IDENTITY and request.permission in {"network.identity.read", NETWORK_IDENTITY_TOKEN_READ_PERMISSION}


class MemorySecrets:
    def __init__(self):
        self.values = {}
    def get_secret(self, name):
        return self.values.get(name)
    def get_or_create_secret(self, name, factory):
        if name not in self.values:
            self.values[name] = factory()
        return self.values[name]

    def set_secret(self, name, value):
        self.values[name] = value


class MemoryState:
    def __init__(self):
        self.payload = None

    def load(self):
        return self.payload

    def save(self, payload):
        self.payload = payload


def grant_request(*, permission="network.identity.read", kinds=("ip", "mac"), interfaces=(), one_time=True):
    return json.dumps({
        "version": 1, "operation": "request_grant",
        "permission": permission,
        "kinds": list(kinds), "interfaces": list(interfaces),
        "ttl_seconds": 300, "one_time": one_time,
    }).encode()


def read_request(grant_id, *, operation="read_identity", kinds=("ip", "mac"), interfaces=()):
    return json.dumps({
        "version": 1, "operation": operation,
        "grant_id": grant_id, "kinds": list(kinds),
        "interfaces": list(interfaces),
    }).encode()


class BrokerCollectionBoundaryTests(unittest.TestCase):
    def test_windows_sid_session_identity_fits_vault_namespace_limit(self):
        windows_identity = ConsumerIdentity(
            consumer_id="sha256:" + "a" * 64,
            pid=123,
            user_id="sid:S-1-5-21-" + "1234567890-" * 3 + "1001/session:1",
            executable=r"C:\\Python311\\python.exe",
            executable_sha256="b" * 64,
            process_instance="pid:123/created:133000000000000000",
        )
        namespace = _consumer_namespace(windows_identity)
        self.assertLessEqual(len(namespace), 200)
        self.assertTrue(namespace.startswith("consumer:v1:"))
        self.assertEqual(namespace, _consumer_namespace(windows_identity))

    def setUp(self):
        self.provider = IdentityProvider()
        self.presenter = Consent()
        self.store = MemoryState()
        self.secrets = MemorySecrets()
        self.calls = []

    def collector(self, *, kinds, interfaces):
        self.calls.append((kinds, interfaces))
        result = {"interface": "wlan0"}
        if "ip" in kinds:
            result["ip"] = ["192.0.2.10"]
        if "mac" in kinds:
            result["mac"] = "02:00:00:00:00:01"
        return [result]

    def issue(self, **kwargs):
        response = process_request(
            grant_request(**kwargs),
            identity_provider=self.provider, presenter=self.presenter,
            state_store=self.store, secret_store=self.secrets, collector=self.collector,
        )
        data = json.loads(response)
        self.assertTrue(data["granted"])
        self.assertRegex(data["grant_id"], r"^[0-9a-f]{32}$")
        return data["grant_id"]

    def read(self, grant_id, **kwargs):
        return json.loads(process_request(
            read_request(grant_id, **kwargs),
            identity_provider=self.provider, presenter=self.presenter,
            state_store=self.store, secret_store=self.secrets, collector=self.collector,
        ))

    def test_token_read_returns_only_pseudonyms_and_never_raw_values(self):
        grant_id = self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION)
        response = self.read(grant_id, operation="read_identity_tokens")
        self.assertTrue(response["granted"])
        encoded = json.dumps(response)
        self.assertNotIn("192.0.2.10", encoded)
        self.assertNotIn("02:00:00:00:00:01", encoded)
        record = response["identity_tokens"][0]
        self.assertTrue(record["ip"][0].startswith("nrid:v1:"))
        self.assertTrue(record["mac"].startswith("nrid:v1:"))

    def test_token_is_stable_across_grants_for_same_os_consumer(self):
        first = self.read(self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION), operation="read_identity_tokens")
        second = self.read(self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION), operation="read_identity_tokens")
        self.assertEqual(first["identity_tokens"], second["identity_tokens"])

    def test_token_key_rotation_changes_subsequent_tokens(self):
        first = self.read(self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION), operation="read_identity_tokens")["identity_tokens"]
        namespace = _consumer_namespace(IDENTITY)
        from nativerelay.privacy.network_identity import NetworkIdentityVault
        NetworkIdentityVault(self.secrets).rotate(namespace)
        second = self.read(self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION), operation="read_identity_tokens")["identity_tokens"]
        self.assertNotEqual(first, second)

    def test_grant_revocation_is_bound_to_current_consumer(self):
        grant_id = self.issue(one_time=False)
        payload = json.dumps({"version": 1, "operation": "revoke_grant", "grant_id": grant_id}).encode()
        result = json.loads(process_request(payload, identity_provider=self.provider, presenter=self.presenter, state_store=self.store, secret_store=self.secrets, collector=self.collector))
        self.assertTrue(result["granted"])
        self.assertFalse(self.read(grant_id)["granted"])

    def test_token_grant_cannot_authorize_raw_read(self):
        grant_id = self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION)
        self.assertFalse(self.read(grant_id, operation="read_identity")["granted"])
        self.assertEqual(self.calls, [])

    def test_raw_grant_cannot_authorize_token_read(self):
        grant_id = self.issue(permission="network.identity.read")
        denied = self.read(grant_id, operation="read_identity_tokens")
        self.assertFalse(denied["granted"])
        self.assertEqual(self.calls, [])

    def test_broker_token_rotation_changes_only_current_consumers_namespace(self):
        first = self.read(
            self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION),
            operation="read_identity_tokens",
        )["identity_tokens"]
        rotate = json.dumps({
            "version": 1, "operation": "rotate_identity_tokens",
        }).encode()
        rotated = json.loads(process_request(
            rotate, identity_provider=self.provider, presenter=self.presenter,
            state_store=self.store, secret_store=self.secrets, collector=self.collector,
        ))
        self.assertTrue(rotated["granted"])
        second = self.read(
            self.issue(permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION),
            operation="read_identity_tokens",
        )["identity_tokens"]
        self.assertNotEqual(first, second)

    def test_token_rotation_fails_closed_without_protected_secret_store(self):
        rotate = json.dumps({
            "version": 1, "operation": "rotate_identity_tokens",
        }).encode()
        response = json.loads(process_request(
            rotate, identity_provider=self.provider, presenter=self.presenter,
            state_store=self.store, secret_store=None, collector=self.collector,
        ))
        self.assertFalse(response["granted"])
        self.assertEqual(response["reason"], "protected_secret_store_unavailable")

    def test_raw_values_are_not_collected_before_a_valid_grant(self):
        response = self.read("0" * 32)
        self.assertFalse(response["granted"])
        self.assertEqual(self.calls, [])

    def test_valid_grant_allows_one_raw_collection(self):
        grant_id = self.issue()
        response = self.read(grant_id)
        self.assertTrue(response["granted"])
        self.assertEqual(response["identities"][0]["ip"], ["192.0.2.10"])
        self.assertEqual(response["identities"][0]["mac"], "02:00:00:00:00:01")
        self.assertEqual(len(self.calls), 1)

    def test_one_time_grant_is_consumed_once_for_both_ip_and_mac(self):
        grant_id = self.issue(kinds=("ip", "mac"), one_time=True)
        first = self.read(grant_id)
        second = self.read(grant_id)
        self.assertTrue(first["granted"])
        self.assertFalse(second["granted"])
        self.assertEqual(len(self.calls), 1)

    def test_interface_scope_is_enforced_before_collection(self):
        grant_id = self.issue(kinds=("ip",), interfaces=("wlan0",))
        denied = self.read(grant_id, kinds=("ip",), interfaces=("eth0",))
        self.assertFalse(denied["granted"])
        self.assertEqual(self.calls, [])
        allowed = self.read(grant_id, kinds=("ip",), interfaces=("wlan0",))
        self.assertTrue(allowed["granted"])
        self.assertEqual(self.calls, [(frozenset({"ip"}), frozenset({"wlan0"}))])


    def test_changed_process_identity_denies_before_collector(self):
        grant_id = self.issue()
        self.provider.identify = lambda: ConsumerIdentity(
            consumer_id=IDENTITY.consumer_id, pid=999,
            user_id=IDENTITY.user_id, executable=IDENTITY.executable,
            executable_sha256=IDENTITY.executable_sha256,
            process_instance="different-process-instance",
        )
        denied = self.read(grant_id)
        self.assertFalse(denied["granted"])
        self.assertEqual(self.calls, [])

    def test_missing_protected_state_never_issues_grant(self):
        response = json.loads(process_request(
            grant_request(), identity_provider=self.provider,
            presenter=self.presenter, state_store=None, collector=self.collector,
        ))
        self.assertFalse(response["granted"])
        self.assertEqual(self.calls, [])

    def test_kind_scope_is_enforced_before_collection(self):
        grant_id = self.issue(kinds=("ip",))
        denied = self.read(grant_id, kinds=("mac",))
        self.assertFalse(denied["granted"])
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
