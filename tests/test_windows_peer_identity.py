"""Windows named-pipe identity provider tests."""
import sys
import unittest

from nativerelay.privacy.windows_peer_identity import (
    WindowsNamedPipeIdentityProvider,
    WindowsPeerIdentityError,
)


@unittest.skipUnless(sys.platform == "win32", "Windows named-pipe APIs only")
class WindowsNamedPipeIdentityProviderTests(unittest.TestCase):
    def test_invalid_pipe_handle_fails_closed(self):
        provider = WindowsNamedPipeIdentityProvider(1)
        with self.assertRaises(WindowsPeerIdentityError):
            provider.identify()

    def test_rejects_zero_handle(self):
        with self.assertRaises(ValueError):
            WindowsNamedPipeIdentityProvider(0)


if __name__ == "__main__":
    unittest.main()
