"""End-to-end authorization tests for raw network identity collection."""
import json
import unittest

from nativerelay.privacy.broker_service import process_request
from nativerelay.privacy.grants import ConsumerIdentity
from nativerelay.privacy.broker_protocol import frame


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
        return identity == IDENTITY and request.permission == "network.identity.read"


class MemoryState:
    def __init__(self):
        self.payload = None

    def load(self):
        return self.payload

    def save(self, payload):
        self.payload = payload


def grant_request(*, kinds=("ip", "mac"), interfaces=(), one_time=True):
    return json.dumps({
        "version": 1, "operation": "request_grant",
        "permission": "network.identity.read",
        "kinds": list(kinds), "interfaces": list(interfaces),
        "ttl_seconds": 300, "one_time": one_time,
    }).encode()


def read_request(grant_id, *, kinds=("ip", "mac"), interfaces=()):
    return json.dumps({
        "version": 1, "operation": "read_identity",
        "grant_id": grant_id, "kinds": list(kinds),
        "interfaces": list(interfaces),
    }).encode()


class BrokerCollectionBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.provider = IdentityProvider()
        self.presenter = Consent()
        self.store = MemoryState()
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
            state_store=self.store, collector=self.collector,
        )
        data = json.loads(response)
        self.assertTrue(data["granted"])
        self.assertRegex(data["grant_id"], r"^[0-9a-f]{32}$")
        return data["grant_id"]

    def read(self, grant_id, **kwargs):
        return json.loads(process_request(
            read_request(grant_id, **kwargs),
            identity_provider=self.provider, presenter=self.presenter,
            state_store=self.store, collector=self.collector,
        ))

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
