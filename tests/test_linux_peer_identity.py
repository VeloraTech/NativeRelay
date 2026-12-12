"""Linux IPC peer identity resolver tests."""
import inspect
import sys
import unittest
from unittest.mock import Mock

from nativerelay.privacy.linux_peer_identity import (
    LinuxPeerIdentityProvider,
    PeerIdentityError,
)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux peer credentials only")
class LinuxPeerIdentityProviderTests(unittest.TestCase):
    def test_fails_closed_when_kernel_peer_pidfd_is_unavailable(self):
        peer = Mock()
        peer.getsockopt.side_effect = [
            __import__("struct").pack("3i", 123, 1000, 1000),
            OSError("SO_PEERPIDFD unsupported"),
        ]
        provider = LinuxPeerIdentityProvider(peer)
        with self.assertRaises(PeerIdentityError):
            provider.identify()

    def test_never_accepts_a_caller_supplied_pid(self):
        self.assertEqual(
            tuple(inspect.signature(LinuxPeerIdentityProvider.identify).parameters),
            ("self",),
        )

    def test_malformed_kernel_credentials_fail_closed(self):
        peer = Mock()
        peer.getsockopt.return_value = b""
        provider = LinuxPeerIdentityProvider(peer)
        with self.assertRaises(PeerIdentityError):
            provider.identify()


if __name__ == "__main__":
    unittest.main()
