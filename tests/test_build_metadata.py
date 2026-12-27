import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile

from nativerelay.build import build_wheel


class WheelMetadataTests(unittest.TestCase):
    def test_wheel_includes_project_identity_and_readme(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = build_wheel(directory)
            wheel_path = Path(directory) / filename

            with ZipFile(wheel_path) as wheel:
                metadata = wheel.read("nativerelay-0.5.2.dist-info/METADATA").decode("utf-8")

        self.assertIn("Author: VeloraTech", metadata)
        self.assertIn("Maintainer: VeloraTech", metadata)
        self.assertIn("Summary: A local OS observation layer for developer tools", metadata)
        self.assertIn("Home-page: https://github.com/VeloraTech/NativeRelay", metadata)
        self.assertIn("Project-URL: Homepage, https://github.com/VeloraTech/NativeRelay", metadata)
        self.assertIn("Description-Content-Type: text/markdown; charset=UTF-8", metadata)
        self.assertIn("NativeRelay gives developer tools one local way to observe", metadata)
