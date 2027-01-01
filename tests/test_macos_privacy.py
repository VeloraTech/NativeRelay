"""macOS network identity broker tests; no real credentials or dialogs are used."""
import os
import stat
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from nativerelay.privacy.macos_ipc import MacOSUnixBrokerServer
from nativerelay.privacy.macos_peer_identity import MacOSUnixIdentityProvider
from nativerelay.privacy.platform_consent import (
    MacOSAuthorizationConsentPresenter, _PROC_BSDINFO,
)
from nativerelay.privacy.grants import ConsumerIdentity, NetworkIdentityRequest
from nativerelay.privacy.network_identity import NETWORK_IDENTITY_READ_PERMISSION


@unittest.skipUnless(sys.platform == "darwin", "macOS broker integration")
class MacOSPrivacyTests(unittest.TestCase):
    def test_broker_socket_and_directory_are_private(self):
        with tempfile.TemporaryDirectory() as root:
            server = MacOSUnixBrokerServer(runtime_dir=os.path.join(root, "broker"))
            try:
                server.start()
                self.assertEqual(stat.S_IMODE(server.socket_path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(server.socket_path.parent.stat().st_mode), 0o700)
                self.assertEqual(server.socket_path.stat().st_uid, os.getuid())
            finally:
                server.close()
            self.assertFalse(server.socket_path.exists())

    def test_peer_identity_uses_kernel_credentials_and_process_start_time(self):
        class FakeSocket:
            def fileno(self):
                return 42

        libc, proc = Mock(), Mock()
        def peer_credentials(_fd, uid, gid):
            uid._obj.value, gid._obj.value = os.getuid(), os.getgid()
            return 0
        def peer_pid(_fd, _level, _option, pid, length):
            pid._obj.value = os.getpid()
            length._obj.value = 4
            return 0
        def process_info(pid, _flavor, _ext, out, size):
            import ctypes
            info = ctypes.cast(out, ctypes.POINTER(_PROC_BSDINFO)).contents
            info.pbi_pid = pid
            info.pbi_uid = os.getuid()
            info.pbi_start_tvsec = 123
            info.pbi_start_tvusec = 456
            return size
        def process_path(_pid, buffer, _size):
            import ctypes
            value = b"/bin/sh\0"
            ctypes.memmove(buffer, value, len(value))
            return len(value) - 1
        libc.getpeereid.side_effect = peer_credentials
        libc.getsockopt.side_effect = peer_pid
        proc.proc_pidinfo.side_effect = process_info
        proc.proc_pidpath.side_effect = process_path
        provider = MacOSUnixIdentityProvider(FakeSocket())
        with patch.object(provider, "_libraries", return_value=(libc, proc)):
            identity = provider.identify()
        self.assertEqual(identity.pid, os.getpid())
        self.assertEqual(identity.user_id, f"uid:{os.getuid()}")
        self.assertIn("start:123.000456", identity.process_instance)
        self.assertEqual(len(identity.executable_sha256), 64)

    def test_authorization_uses_security_agent_and_never_accepts_password_input(self):
        identity = ConsumerIdentity(
            consumer_id="sha256:" + "a" * 64, pid=os.getpid(),
            user_id=f"uid:{os.getuid()}", executable="/Applications/Test.app",
            executable_sha256="a" * 64, process_instance="macos:pid:1:start:1.0")
        request = NetworkIdentityRequest(
            permission=NETWORK_IDENTITY_READ_PERMISSION, kinds=frozenset({"ip"}))
        class FakeSecurity:
            def AuthorizationCreate(self, _a, _b, _flags, out):
                out._obj.value = 123
                return 0
            def AuthorizationCopyRights(self, _auth, rights, environment, flags, _out):
                self.right = rights._obj.items[0].name
                self.prompt = environment._obj.items[0].value
                self.flags = flags
                return 0
            def AuthorizationFree(self, _auth, _flags):
                return 0
        fake = FakeSecurity()
        presenter = MacOSAuthorizationConsentPresenter()
        presenter._security = fake
        self.assertTrue(presenter.present(identity, request))
        self.assertEqual(fake.right, b"system.privilege.admin")
        import ctypes
        self.assertIn(b"raw IP/MAC", ctypes.string_at(fake.prompt))
        self.assertEqual(fake.flags & 0x1, 0x1)


if __name__ == "__main__":
    unittest.main()
