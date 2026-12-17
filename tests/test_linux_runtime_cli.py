"""Tests for fail-closed Linux privacy runtime orchestration."""
import unittest
import sys
from unittest.mock import patch, Mock

from nativerelay.privacy import runtime_cli


class LinuxPrivacyRuntimeTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux logind is Linux-only")
    @patch("nativerelay.privacy.runtime_cli._run")
    @patch("nativerelay.privacy.runtime_cli.shutil.which", return_value="/usr/bin/loginctl")
    def test_no_logind_sessions_is_reported_as_unavailable(self, _which, run):
        run.return_value = Mock(returncode=0, stdout="")
        ok, detail = runtime_cli._active_logind_session()
        self.assertFalse(ok)
        self.assertIn("no active logind session", detail)

    @patch("nativerelay.privacy.runtime_cli._run")
    @patch("nativerelay.privacy.runtime_cli._checks")
    @patch("nativerelay.privacy.runtime_cli._print_checks", return_value=False)
    @patch("nativerelay.privacy.runtime_cli._activate_dbus_service")
    @patch("nativerelay.privacy.runtime_cli._start_agent_if_possible")
    def test_start_does_not_start_broker_when_prerequisites_are_missing(
        self, _start_agent, _activate_dbus, _print_checks, checks, run
    ):
        checks.return_value = [{"name": "logind_session", "ok": False, "detail": "missing"}]
        self.assertEqual(runtime_cli.start_runtime(), runtime_cli.EXIT_UNAVAILABLE)
        run.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux logind is Linux-only")
    @patch("nativerelay.privacy.runtime_cli._run")
    @patch("nativerelay.privacy.runtime_cli.shutil.which", return_value="/usr/bin/loginctl")
    def test_active_session_must_belong_to_current_user(self, _which, run):
        run.side_effect = [
            Mock(returncode=0, stdout="7 2000 other seat0"),
            Mock(returncode=0, stdout="2000\\nyes\\nactive\\n"),
        ]
        ok, detail = runtime_cli._active_logind_session()
        self.assertFalse(ok)
        self.assertIn("no active logind session", detail)


if __name__ == "__main__":
    unittest.main()
