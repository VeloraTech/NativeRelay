import os
import subprocess
import unittest
from pathlib import Path


class InstallationScriptTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "PowerShell parsing is validated on Windows CI")
    def test_windows_installation_scripts_parse_without_errors(self):
        scripts = (
            Path("packaging/windows/Install-NativeRelay.ps1"),
            Path("packaging/windows/Uninstall-NativeRelay.ps1"),
        )
        for script in scripts:
            command = (
                "$tokens = $null; $errors = $null; "
                "[void][System.Management.Automation.Language.Parser]::ParseFile("
                f"'{script.as_posix()}', [ref]$tokens, [ref]$errors); "
                "if ($errors.Count -gt 0) { "
                "$errors | ForEach-Object { Write-Error $_ }; exit 1 "
                "}"
            )
            subprocess.run(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                check=True,
                capture_output=True,
                text=True,
            )

    def test_windows_installer_uses_user_scope_and_preserves_shared_path(self):
        installer = Path("packaging/windows/Install-NativeRelay.ps1").read_text()
        self.assertTrue(installer.lstrip().startswith("param("))
        self.assertIn("pip install --user --upgrade nativerelay", installer)
        self.assertIn('SetEnvironmentVariable("Path"', installer)
        self.assertIn('"User")', installer)
        self.assertNotIn('SetEnvironmentVariable("Path", $newPath, "Machine")', installer)
        self.assertIn("pip uninstall -y nativerelay", installer)
