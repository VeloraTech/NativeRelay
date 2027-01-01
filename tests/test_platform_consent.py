"""Tests for OS-authenticated consent adapter selection and invocation."""
import sys
import os
import tempfile
import unittest
from unittest.mock import patch, Mock

from nativerelay.privacy.platform_consent import (
    POLKIT_ACTION_ID,
    POLKIT_TOKEN_ACTION_ID,
    PolkitConsentPresenter,
    WindowsSecureCredentialPresenter,
    create_platform_consent_presenter,
)
from nativerelay.privacy.grants import ConsumerIdentity, NetworkIdentityRequest
from nativerelay.privacy.network_identity import NETWORK_IDENTITY_TOKEN_READ_PERMISSION


IDENTITY = ConsumerIdentity(
    consumer_id="sha256:" + "c" * 64, pid=4321,
    user_id=f"uid:{os.getuid()}" if hasattr(os, "getuid") else "uid:1000", executable="/usr/bin/consumer",
    executable_sha256="c" * 64, process_instance="boot:x/pid:4321/start:1",
)
REQUEST = NetworkIdentityRequest(kinds=frozenset({"ip"}), interfaces=frozenset({"wlan0"}))


class PlatformConsentTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Polkit is Linux-only")
    @patch("nativerelay.privacy.platform_consent.subprocess.run")
    def test_polkit_uses_os_agent_and_kernel_process_subject(self, run):
        run.return_value = Mock(returncode=0)
        presenter = object.__new__(PolkitConsentPresenter)
        presenter.timeout_seconds = 120
        presenter.pkcheck_path = "/usr/bin/pkcheck"
        self.assertTrue(presenter.present(IDENTITY, REQUEST))
        args, kwargs = run.call_args
        self.assertEqual(args[0][0], "/usr/bin/pkcheck")
        self.assertIn(POLKIT_ACTION_ID, args[0])
        self.assertIn("--allow-user-interaction", args[0])
        self.assertIn("4321", args[0])
        self.assertIn("application=/usr/bin/consumer", args[0])
        self.assertIn("interfaces=wlan0", args[0])
        self.assertEqual(kwargs["stdin"], -3)  # DEVNULL
        self.assertEqual(kwargs["timeout"], 120)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Polkit is Linux-only")
    @patch("nativerelay.privacy.platform_consent.subprocess.run")
    def test_token_permission_uses_distinct_polkit_action(self, run):
        run.return_value = Mock(returncode=0)
        presenter = object.__new__(PolkitConsentPresenter)
        presenter.timeout_seconds = 120
        presenter.pkcheck_path = "/usr/bin/pkcheck"
        token_request = NetworkIdentityRequest(
            permission=NETWORK_IDENTITY_TOKEN_READ_PERMISSION,
            kinds=frozenset({"ip"}),
        )
        self.assertTrue(presenter.present(IDENTITY, token_request))
        args = run.call_args.args[0]
        self.assertIn(POLKIT_TOKEN_ACTION_ID, args)
        self.assertNotIn(POLKIT_ACTION_ID, args)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Polkit is Linux-only")
    @patch("nativerelay.privacy.platform_consent.subprocess.run")
    def test_polkit_denial_and_timeout_fail_closed(self, run):
        presenter = object.__new__(PolkitConsentPresenter)
        presenter.timeout_seconds = 120
        presenter.pkcheck_path = "/usr/bin/pkcheck"
        run.return_value = Mock(returncode=1)
        self.assertFalse(presenter.present(IDENTITY, REQUEST))
        run.side_effect = __import__("subprocess").TimeoutExpired("pkcheck", 120)
        self.assertFalse(presenter.present(IDENTITY, REQUEST))


    @unittest.skipUnless(sys.platform.startswith("linux"), "Polkit is Linux-only")
    @patch("nativerelay.privacy.platform_consent.subprocess.run")
    @patch("nativerelay.privacy.platform_consent.shutil.which", return_value="/usr/bin/loginctl")
    def test_polkit_preflight_requires_both_token_and_raw_policies(self, _which, run):
        from nativerelay.privacy.platform_consent import POLKIT_TOKEN_ACTION_ID
        with tempfile.TemporaryDirectory() as root:
            raw_path = os.path.join(root, "raw.policy")
            token_path = os.path.join(root, "token.policy")
            with open(raw_path, "w", encoding="utf-8") as handle:
                handle.write(f"<action id='{POLKIT_ACTION_ID}'><allow_active>auth_self</allow_active></action>")
            with open(token_path, "w", encoding="utf-8") as handle:
                handle.write(f"<action id='{POLKIT_TOKEN_ACTION_ID}'><allow_active>auth_self</allow_active></action>")
            presenter = PolkitConsentPresenter(
                pkcheck_path="/usr/bin/pkcheck",
                policy_path=raw_path,
                token_policy_path=token_path,
            )
            run.side_effect = [
                Mock(returncode=0, stdout="1 1000 user seat0"),
                Mock(returncode=0, stdout=str(os.getuid()) + "\nyes\nactive\n"),
                Mock(returncode=0, stdout=""),
            ]
            presenter.preflight()
            self.assertEqual(run.call_count, 3)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Polkit is Linux-only")
    def test_polkit_preflight_requires_installed_policy(self):
        from nativerelay.privacy.platform_consent import PlatformConsentUnavailable
        with tempfile.TemporaryDirectory() as root:
            presenter = PolkitConsentPresenter(
                pkcheck_path="/usr/bin/pkcheck",
                policy_path=os.path.join(root, "missing.policy"),
            )
            with self.assertRaises(PlatformConsentUnavailable):
                presenter.preflight()


    def test_windows_rejects_unbound_identity_before_prompt(self):
        from dataclasses import replace
        from nativerelay.privacy.platform_consent import PlatformConsentUnavailable
        presenter = object.__new__(WindowsSecureCredentialPresenter)
        invalid_identity = replace(IDENTITY, user_id="unknown-session")
        with patch("nativerelay.privacy.platform_consent.sys.platform", "win32"):
            with self.assertRaisesRegex(PlatformConsentUnavailable, "credential prompt was not launched"):
                presenter.present(invalid_identity, REQUEST)

    def test_windows_credential_buffer_uses_com_task_free(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from nativerelay.privacy.platform_consent import _configure_credential_buffer_free

        task_free = Mock()
        ole32 = SimpleNamespace(CoTaskMemFree=task_free)
        configured = _configure_credential_buffer_free(ole32)
        self.assertIs(configured, task_free)
        self.assertIsNone(task_free.restype)
        self.assertEqual(len(task_free.argtypes), 1)

    def test_windows_uses_secure_desktop_flag(self):
        self.assertEqual(WindowsSecureCredentialPresenter.CREDUIWIN_SECURE_PROMPT, 0x1000)
        self.assertFalse(hasattr(WindowsSecureCredentialPresenter, "CREDUIWIN_GENERIC"))
        self.assertEqual(WindowsSecureCredentialPresenter.LOGON32_LOGON_INTERACTIVE, 2)

    def test_windows_local_logon_account_uses_local_computer_domain(self):
        from nativerelay.privacy.platform_consent import _resolve_windows_logon_account

        self.assertEqual(
            _resolve_windows_logon_account("alice", ""),
            ("alice", "."),
        )

    def test_windows_logon_account_splits_domain_qualified_username(self):
        from nativerelay.privacy.platform_consent import _resolve_windows_logon_account

        self.assertEqual(
            _resolve_windows_logon_account("WORKSTATION\\alice", ""),
            ("alice", "WORKSTATION"),
        )

    def test_windows_logon_account_preserves_explicit_domain(self):
        from nativerelay.privacy.platform_consent import _resolve_windows_logon_account

        self.assertEqual(
            _resolve_windows_logon_account("alice", "WORKGROUP"),
            ("alice", "WORKGROUP"),
        )

    def test_windows_username_prefill_blob_uses_empty_password(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from nativerelay.privacy.platform_consent import _pack_username_for_credential_prompt

        calls = []
        def pack(flags, username, password, output, size):
            calls.append((flags, username, password, output))
            if output is None:
                size._obj.value = 64
                import ctypes
                ctypes.set_last_error(122)
                return False
            size._obj.value = 64
            return True

        fake_pack = Mock(side_effect=pack)
        with patch("nativerelay.privacy.platform_consent.ctypes.set_last_error", create=True), \
             patch("nativerelay.privacy.platform_consent.ctypes.get_last_error", return_value=122, create=True):
            packed = _pack_username_for_credential_prompt(
                SimpleNamespace(CredPackAuthenticationBufferW=fake_pack), "MACHINE\\alice"
            )
            self.assertIsNotNone(packed)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][1:3], ("MACHINE\\alice", ""))
            self.assertEqual(calls[1][1:3], ("MACHINE\\alice", ""))
            self.assertIsNone(_pack_username_for_credential_prompt(
                SimpleNamespace(CredPackAuthenticationBufferW=fake_pack), ""
            ))

    @patch("nativerelay.privacy.platform_consent.sys.platform", "linux")
    def test_platform_factory_selects_polkit(self):
        with patch.object(PolkitConsentPresenter, "__init__", return_value=None):
            self.assertIsInstance(create_platform_consent_presenter(), PolkitConsentPresenter)

    @patch("nativerelay.privacy.platform_consent.sys.platform", "darwin")
    def test_platform_factory_selects_macos_authorization(self):
        from nativerelay.privacy.platform_consent import MacOSAuthorizationConsentPresenter
        with patch.object(MacOSAuthorizationConsentPresenter, "__init__", return_value=None):
            self.assertIsInstance(
                create_platform_consent_presenter(), MacOSAuthorizationConsentPresenter
            )

    @patch("nativerelay.privacy.platform_consent.sys.platform", "win32")
    def test_platform_factory_selects_windows_secure_prompt(self):
        with patch.object(WindowsSecureCredentialPresenter, "__init__", return_value=None):
            self.assertIsInstance(
                create_platform_consent_presenter(), WindowsSecureCredentialPresenter
            )


if __name__ == "__main__":
    unittest.main()
