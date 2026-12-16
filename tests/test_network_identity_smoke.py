"""Tests for the combined token-first and raw-disclosure smoke workflow."""
import json
import unittest
from unittest.mock import patch

from scripts import network_identity_smoke


class NetworkIdentitySmokeTests(unittest.TestCase):
    @patch("scripts.network_identity_smoke.read_raw_network_identity")
    @patch("scripts.network_identity_smoke.request_raw_network_identity_grant")
    @patch("scripts.network_identity_smoke.read_network_identity_tokens")
    @patch("scripts.network_identity_smoke.request_network_identity_token_grant")
    def test_default_mode_runs_token_flow_before_separate_raw_flow(
        self, token_grant, token_read, raw_grant, raw_read
    ):
        token_grant.return_value = "a" * 32
        token_read.return_value = [{"interface": "eth0", "ip": ["nrid:v1:token"]}]
        raw_grant.return_value = "b" * 32
        raw_read.return_value = [{"interface": "eth0", "ip": ["192.0.2.10"]}]

        with patch("builtins.print") as output:
            result = network_identity_smoke.main(["--kinds", "ip", "--interfaces", "eth0"])

        self.assertEqual(result, 0)
        self.assertEqual(
            [call[0] for call in (
                token_grant.call_args, token_read.call_args,
                raw_grant.call_args, raw_read.call_args,
            )],
            [
                (), ("a" * 32,), (), ("b" * 32,),
            ],
        )
        token_grant.assert_called_once_with(
            kinds=("ip",), interfaces=("eth0",), ttl_seconds=120, one_time=True,
        )
        raw_grant.assert_called_once_with(
            kinds=("ip",), interfaces=("eth0",), ttl_seconds=120, one_time=True,
        )
        payload = json.loads(output.call_args.args[0])
        self.assertEqual(payload["token_access"]["identity_tokens"][0]["ip"], ["nrid:v1:token"])
        self.assertEqual(payload["raw_disclosure"]["identities"][0]["ip"], ["192.0.2.10"])

    @patch("scripts.network_identity_smoke.read_raw_network_identity")
    @patch("scripts.network_identity_smoke.request_raw_network_identity_grant")
    @patch("scripts.network_identity_smoke.read_network_identity_tokens")
    @patch("scripts.network_identity_smoke.request_network_identity_token_grant")
    def test_token_mode_never_requests_raw_disclosure(
        self, token_grant, token_read, raw_grant, raw_read
    ):
        token_grant.return_value = "a" * 32
        token_read.return_value = [{"interface": "eth0", "mac": "nrid:v1:token"}]
        self.assertEqual(network_identity_smoke.main(["--mode", "token", "--kinds", "mac"]), 0)
        token_grant.assert_called_once()
        token_read.assert_called_once()
        raw_grant.assert_not_called()
        raw_read.assert_not_called()

    @patch("scripts.network_identity_smoke.read_raw_network_identity")
    @patch("scripts.network_identity_smoke.request_raw_network_identity_grant")
    @patch("scripts.network_identity_smoke.read_network_identity_tokens")
    @patch("scripts.network_identity_smoke.request_network_identity_token_grant")
    def test_token_denial_stops_before_raw_disclosure(
        self, token_grant, token_read, raw_grant, raw_read
    ):
        from nativerelay.privacy.client import BrokerClientError
        token_grant.side_effect = BrokerClientError("token consent denied")
        with patch("sys.stderr"):
            self.assertEqual(network_identity_smoke.main(["--mode", "both"]), 2)
        raw_grant.assert_not_called()
        raw_read.assert_not_called()


if __name__ == "__main__":
    unittest.main()
