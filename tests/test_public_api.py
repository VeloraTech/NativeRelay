"""Guard the intentionally narrow, consumer-facing package API."""

import unittest

import nativerelay
import nativerelay.hardware as hardware
import nativerelay.privacy as privacy


class PublicApiTests(unittest.TestCase):
    def test_root_exports_event_and_hardware_convenience_api(self):
        self.assertTrue(callable(nativerelay.get_hardware_profile))
        self.assertTrue(callable(nativerelay.get_resource_snapshot))
        self.assertTrue(callable(nativerelay.get_provider_info))
        self.assertTrue(hasattr(nativerelay, "EventStream"))

    def test_hardware_package_owns_typed_hardware_api(self):
        self.assertTrue(callable(hardware.get_hardware_profile))
        self.assertTrue(hasattr(hardware, "HardwareProfile"))
        self.assertTrue(hasattr(hardware, "ResourceSnapshot"))

    def test_privacy_package_exports_only_consumer_facing_operations(self):
        expected = {
            "NETWORK_IDENTITY_TOKEN_READ_PERMISSION",
            "NETWORK_IDENTITY_READ_PERMISSION",
            "NetworkIdentityToken",
            "NetworkIdentityVault",
            "SecretStore",
            "BrokerClientError",
            "request_network_identity_token_grant",
            "read_network_identity_tokens",
            "request_raw_network_identity_grant",
            "read_raw_network_identity",
            "revoke_network_identity_grant",
            "rotate_network_identity_tokens",
            "request_network_identity_grant",
            "read_network_identity",
        }
        self.assertEqual(set(privacy.__all__), expected)
        for name in expected:
            self.assertTrue(hasattr(privacy, name), name)

        internal_names = {
            "GrantManager",
            "LinuxUnixBrokerServer",
            "WindowsNamedPipeBrokerServer",
            "PolkitConsentPresenter",
            "WindowsSecureCredentialPresenter",
            "ProtectedGrantStateStore",
        }
        for name in internal_names:
            self.assertFalse(hasattr(privacy, name), name)


if __name__ == "__main__":
    unittest.main()
