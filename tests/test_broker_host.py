"""NativeRelay broker-host composition tests."""
import unittest
import tempfile
from zipfile import ZipFile
from unittest.mock import patch

from nativerelay.privacy import broker_host


class MemoryVault:
    def get_secret(self, name):
        return None

    def set_secret(self, name, value):
        raise AssertionError("the host must not write state during startup")


class FakePresenter:
    def __init__(self):
        self.preflight_called = False

    def preflight(self):
        self.preflight_called = True


class BrokerHostTests(unittest.TestCase):
    def test_linux_host_owns_presenter_and_protected_state_store(self):
        presenter = FakePresenter()
        with patch.object(broker_host, "create_platform_secret_store", return_value=MemoryVault()):
            with patch.object(broker_host, "create_platform_consent_presenter", return_value=presenter):
                with patch.object(broker_host.platform, "system", return_value="Linux"):
                    with patch.object(broker_host, "_preflight_linux_peer_pidfd"):
                        with patch.object(broker_host, "LinuxUnixBrokerServer") as server:
                            broker_host._build_server()
        self.assertTrue(presenter.preflight_called)
        kwargs = server.call_args.kwargs
        self.assertIs(kwargs["presenter"], presenter)
        self.assertIsInstance(kwargs["state_store"], broker_host.ProtectedGrantStateStore)


    def test_offline_wheel_exposes_broker_console_entrypoint(self):
        from nativerelay.build import build_wheel

        with tempfile.TemporaryDirectory() as root:
            wheel_name = build_wheel(root)
            from nativerelay.build import NAME, VERSION
            with ZipFile(root + "/" + wheel_name) as wheel:
                entrypoints = wheel.read(f"{NAME}-{VERSION}.dist-info/entry_points.txt")
        self.assertIn(b"nativerelay-broker = nativerelay.privacy.broker_host:main", entrypoints)
        self.assertIn(b"nativerelay-privacy = nativerelay.privacy.runtime_cli:main", entrypoints)

    def test_windows_host_owns_presenter_and_protected_state_store(self):
        presenter = FakePresenter()
        with patch.object(broker_host, "create_platform_secret_store", return_value=MemoryVault()):
            with patch.object(broker_host, "create_platform_consent_presenter", return_value=presenter):
                with patch.object(broker_host.platform, "system", return_value="Windows"):
                    with patch.object(broker_host, "WindowsNamedPipeBrokerServer") as server:
                        broker_host._build_server()
        self.assertTrue(presenter.preflight_called)
        kwargs = server.call_args.kwargs
        self.assertIs(kwargs["presenter"], presenter)
        self.assertIsInstance(kwargs["state_store"], broker_host.ProtectedGrantStateStore)


if __name__ == "__main__":
    unittest.main()
