"""Linux GPU utilization tests using synthetic sysfs counters."""
import sys
import unittest


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux DRM counters require Linux")
class LinuxGpuUtilizationTests(unittest.TestCase):
 def setUp(self):
    from pytest import MonkeyPatch
    self.monkeypatch = MonkeyPatch()

 def tearDown(self):
    self.monkeypatch.undo()

 def test_amd_gpu_busy_percent_is_read_without_privileges(self):
    from nativerelay.hardware.platform.linux import LinuxHardwareAdapter
    adapter = LinuxHardwareAdapter()
    self.monkeypatch.setattr("nativerelay.hardware.platform.linux.os.listdir",
                        lambda path: ["card0"] if path == "/sys/class/drm" else [])
    monkeypatch.setattr(adapter, "_read_first_line",
                        lambda path: "37" if path.endswith("gpu_busy_percent") else None)
    monkeypatch.setattr("nativerelay.hardware.platform.linux.shutil.which", lambda _name: None)
    assert adapter._collect_gpu_utilization() == 37.0


 def test_intel_engine_busy_uses_delta_over_elapsed_time(self):
    from nativerelay.hardware.platform.linux import LinuxHardwareAdapter
    adapter = LinuxHardwareAdapter()
    values = {"busy": "1000000000"}
    monkeypatch.setattr("nativerelay.hardware.platform.linux.os.listdir",
                        lambda path: ["card0"] if path == "/sys/class/drm" else
                        ["rcs0"] if path.endswith("/engine") else [])
    monkeypatch.setattr(adapter, "_read_first_line",
                        lambda path: values["busy"] if path.endswith("/busy") else None)
    monkeypatch.setattr("nativerelay.hardware.platform.linux.shutil.which", lambda _name: None)
    clock = iter([1_000_000_000, 2_000_000_000])
    monkeypatch.setattr("nativerelay.hardware.platform.linux.time.monotonic_ns",
                        lambda: next(clock))
    assert adapter._collect_gpu_utilization() is None
    values["busy"] = "1500000000"
    assert adapter._collect_gpu_utilization() == 50.0



 def test_linux_hybrid_gpu_utilization_includes_nvidia_and_sysfs_devices(self):
    from types import SimpleNamespace
    from nativerelay.hardware.platform.linux import LinuxHardwareAdapter
    adapter = LinuxHardwareAdapter()
    monkeypatch.setattr("nativerelay.hardware.platform.linux.os.listdir",
                        lambda path: ["card0"] if path == "/sys/class/drm" else [])
    monkeypatch.setattr(adapter, "_read_first_line",
                        lambda path: "37" if path.endswith("gpu_busy_percent") else None)
    monkeypatch.setattr("nativerelay.hardware.platform.linux.shutil.which",
                        lambda name: "/usr/bin/nvidia-smi" if name == "nvidia-smi" else None)
    monkeypatch.setattr("nativerelay.hardware.platform.linux.subprocess.run",
                        lambda *args, **kwargs: SimpleNamespace(
                            returncode=0, stdout="82\n"))
    assert adapter._collect_gpu_utilization() == 82.0
