"""Linux GPU utilization tests using synthetic sysfs counters."""
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux DRM counters require Linux")
class LinuxGpuUtilizationTests(unittest.TestCase):
    def test_amd_gpu_busy_percent_is_read_without_privileges(self):
        from nativerelay.hardware.platform.linux import LinuxHardwareAdapter
        adapter = LinuxHardwareAdapter()
        def listdir(path):
            return ["card0"] if path == "/sys/class/drm" else []
        with patch("nativerelay.hardware.platform.linux.os.listdir", side_effect=listdir), \
             patch.object(adapter, "_read_first_line",
                          side_effect=lambda path: "37" if path.endswith("gpu_busy_percent") else None), \
             patch("nativerelay.hardware.platform.linux.shutil.which", return_value=None):
            self.assertEqual(adapter._collect_gpu_utilization(), 37.0)

    def test_intel_engine_busy_uses_delta_over_elapsed_time(self):
        from nativerelay.hardware.platform.linux import LinuxHardwareAdapter
        adapter = LinuxHardwareAdapter()
        values = {"busy": "1000000000"}
        def listdir(path):
            if path == "/sys/class/drm":
                return ["card0"]
            if path.endswith("/engine"):
                return ["rcs0"]
            return []
        with patch("nativerelay.hardware.platform.linux.os.listdir", side_effect=listdir), \
             patch.object(adapter, "_read_first_line",
                          side_effect=lambda path: values["busy"] if path.endswith("/busy") else None), \
             patch("nativerelay.hardware.platform.linux.shutil.which", return_value=None), \
             patch("nativerelay.hardware.platform.linux.time.monotonic_ns",
                   side_effect=[1_000_000_000, 2_000_000_000]):
            self.assertIsNone(adapter._collect_gpu_utilization())
            values["busy"] = "1500000000"
            self.assertEqual(adapter._collect_gpu_utilization(), 50.0)

    def test_hybrid_gpu_utilization_includes_nvidia_and_sysfs_devices(self):
        from nativerelay.hardware.platform.linux import LinuxHardwareAdapter
        adapter = LinuxHardwareAdapter()
        def listdir(path):
            return ["card0"] if path == "/sys/class/drm" else []
        with patch("nativerelay.hardware.platform.linux.os.listdir", side_effect=listdir), \
             patch.object(adapter, "_read_first_line",
                          side_effect=lambda path: "37" if path.endswith("gpu_busy_percent") else None), \
             patch("nativerelay.hardware.platform.linux.shutil.which",
                   return_value="/usr/bin/nvidia-smi"), \
             patch("nativerelay.hardware.platform.linux.subprocess.run",
                   return_value=SimpleNamespace(returncode=0, stdout="82\n")):
            self.assertEqual(adapter._collect_gpu_utilization(), 82.0)


if __name__ == "__main__":
    unittest.main()
