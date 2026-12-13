"""Tests for the public local broker client helpers."""
import json
import unittest
from unittest.mock import patch

from nativerelay.privacy import client


class BrokerClientTests(unittest.TestCase):
    @patch("nativerelay.privacy.client._exchange")
    def test_token_grant_uses_separate_permission(self, exchange):
        exchange.return_value = {"version": 1, "granted": True, "grant_id": "d" * 32}
        self.assertEqual(client.request_network_identity_token_grant(kinds=("ip",), ttl_seconds=60), "d" * 32)
        self.assertEqual(json.loads(exchange.call_args.args[0])["permission"], "network.identity.token.read")

    @patch("nativerelay.privacy.client._exchange")
    def test_grant_request_requires_broker_approval(self, exchange):
        exchange.return_value = {"version": 1, "granted": True, "grant_id": "a" * 32}
        grant = client.request_network_identity_grant(kinds=("ip",), ttl_seconds=60)
        self.assertEqual(grant, "a" * 32)
        request = json.loads(exchange.call_args.args[0])
        self.assertEqual(request["operation"], "request_grant")
        self.assertTrue(request["one_time"])

    @patch("nativerelay.privacy.client._exchange")
    def test_token_rotation_uses_broker_operation(self, exchange):
        exchange.return_value = {"version": 1, "granted": True, "reason": "token_key_rotated"}
        client.rotate_network_identity_tokens()
        self.assertEqual(json.loads(exchange.call_args.args[0])["operation"], "rotate_identity_tokens")

    @patch("nativerelay.privacy.client._exchange")
    def test_grant_revocation_uses_broker_operation(self, exchange):
        exchange.return_value = {"version": 1, "granted": True, "reason": "grant_revoked"}
        client.revoke_network_identity_grant("f" * 32)
        request = json.loads(exchange.call_args.args[0])
        self.assertEqual(request["operation"], "revoke_grant")
        self.assertEqual(request["grant_id"], "f" * 32)

    @patch("nativerelay.privacy.client._exchange")
    def test_token_client_uses_token_operation_and_response_field(self, exchange):
        exchange.return_value = {"version": 1, "granted": True, "identity_tokens": [{"interface": "wlan0", "ip": ["nrid:v1:abc"]}]}
        self.assertEqual(client.read_network_identity_tokens("e" * 32, kinds=("ip",))[0]["ip"], ["nrid:v1:abc"])
        self.assertEqual(json.loads(exchange.call_args.args[0])["operation"], "read_identity_tokens")

    @patch("nativerelay.privacy.client._exchange")
    def test_raw_identity_client_returns_only_successful_broker_response(self, exchange):
        exchange.return_value = {
            "version": 1, "granted": True,
            "identities": [{"interface": "wlan0", "ip": ["192.0.2.8"]}],
        }
        result = client.read_network_identity("b" * 32, kinds=("ip",))
        self.assertEqual(result[0]["ip"], ["192.0.2.8"])
        request = json.loads(exchange.call_args.args[0])
        self.assertEqual(request["operation"], "read_identity")

    @patch("nativerelay.privacy.client._exchange")
    def test_denial_never_returns_raw_identity(self, exchange):
        exchange.return_value = {"version": 1, "granted": False, "reason": "grant_authorization_denied"}
        with self.assertRaises(client.BrokerClientError):
            client.read_network_identity("c" * 32)
    
    @patch("nativerelay.privacy.client._exchange")
    def test_grant_denial_does_not_return_identifier(self, exchange):
        exchange.return_value = {"version": 1, "granted": False, "reason": "consent_or_storage_denied"}
        with self.assertRaises(client.BrokerClientError):
            client.request_network_identity_grant()


if __name__ == "__main__":
    unittest.main()
