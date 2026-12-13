"""Windows named-pipe broker transport integration tests."""
from __future__ import annotations

import ctypes
import json
import sys
import threading
import time
import unittest
from unittest.mock import patch
from ctypes import wintypes

from nativerelay.privacy.broker_protocol import frame
from nativerelay.privacy.windows_ipc import WindowsNamedPipeBrokerServer


@unittest.skipUnless(sys.platform == "win32", "Windows named-pipe APIs only")
class WindowsNamedPipeBrokerTests(unittest.TestCase):
    def test_server_rejects_grant_until_trusted_consent_ui_exists(self):
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.WriteFile.argtypes = [
            wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
        ]
        kernel32.WriteFile.restype = wintypes.BOOL
        kernel32.ReadFile.argtypes = [
            wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID,
        ]
        kernel32.ReadFile.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        pipe_name = rf"\\.\pipe\NativeRelay.Tests.{threading.get_ident()}"
        class TestStateStore:
            def load(self):
                return None
            def save(self, payload):
                self.payload = payload

        server = WindowsNamedPipeBrokerServer(
            pipe_name=pipe_name, state_store=TestStateStore()
        )
        server.start()
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        client = None
        try:
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                client = kernel32.CreateFileW(
                    pipe_name, 0xC0000000, 0, None, 3, 0, None
                )
                if client != wintypes.HANDLE(-1).value:
                    break
                if ctypes.get_last_error() not in (2, 231):
                    self.fail(f"CreateFileW failed: {ctypes.get_last_error()}")
                time.sleep(0.02)
            self.assertIsNotNone(client)
            self.assertNotEqual(client, wintypes.HANDLE(-1).value)

            request = {
                "version": 1,
                "operation": "request_grant",
                "permission": "network.identity.read",
                "kinds": ["ip"],
                "interfaces": [],
                "ttl_seconds": 300,
                "one_time": True,
            }
            payload = frame(json.dumps(request).encode("utf-8"))
            written = wintypes.DWORD()
            request_buffer = ctypes.create_string_buffer(payload)
            self.assertTrue(kernel32.WriteFile(
                client, request_buffer, len(payload), ctypes.byref(written), None
            ))
            self.assertEqual(written.value, len(payload))

            header = ctypes.create_string_buffer(4)
            read = wintypes.DWORD()
            self.assertTrue(kernel32.ReadFile(
                client, header, 4, ctypes.byref(read), None
            ))
            self.assertEqual(read.value, 4)
            response_size = int.from_bytes(header.raw, "big")
            self.assertGreater(response_size, 0)
            self.assertLessEqual(response_size, 4096)
            response_buffer = ctypes.create_string_buffer(response_size)
            self.assertTrue(kernel32.ReadFile(
                client, response_buffer, response_size, ctypes.byref(read), None
            ))
            self.assertEqual(read.value, response_size)
            response = json.loads(response_buffer.raw[:read.value].decode("utf-8"))
            self.assertFalse(response["granted"])
            self.assertIsNone(response["grant_id"])
            self.assertEqual(response["reason"], "consent_or_storage_denied")
        finally:
            if client is not None and client != wintypes.HANDLE(-1).value:
                kernel32.CloseHandle(client)
            server.close()
            worker.join(timeout=3)
            self.assertFalse(worker.is_alive())



class WindowsBrokerDependencyWiringTests(unittest.TestCase):
    def test_host_dependencies_reach_windows_connection_and_persist_grant(self):
        import json
        from nativerelay.privacy.grants import ConsumerIdentity
        from nativerelay.privacy import windows_ipc

        identity = ConsumerIdentity(
            consumer_id="sha256:" + "b" * 64, pid=88, user_id="sid:test/session:1",
            executable="C:/Program Files/Requester/app.exe",
            executable_sha256="b" * 64, process_instance="pid:88/created:100",
        )
        class Provider:
            def identify(self):
                return identity
        class Presenter:
            def present(self, peer, request):
                return peer == identity
        class Store:
            def __init__(self):
                self.payload = None
            def load(self):
                return self.payload
            def save(self, payload):
                self.payload = payload

        store = Store()
        request = {
            "version": 1, "operation": "request_grant",
            "permission": "network.identity.read", "kinds": ["ip"],
            "interfaces": [], "ttl_seconds": 300, "one_time": True,
        }
        with patch.object(windows_ipc, "_read_frame", return_value=json.dumps(request).encode()):
            with patch.object(windows_ipc, "_write_frame") as write:
                with patch("nativerelay.privacy.windows_ipc.WindowsNamedPipeIdentityProvider", return_value=Provider()):
                    windows_ipc._handle_connection(
                        object(), 123, presenter=Presenter(), state_store=store
                    )
        self.assertIsNotNone(store.payload)
        response = json.loads(write.call_args.args[2].decode())
        self.assertTrue(response["granted"])


if __name__ == "__main__":
    unittest.main()
