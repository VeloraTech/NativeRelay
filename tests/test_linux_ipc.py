"""Tests for the Linux broker IPC framing and strict request schema."""
from __future__ import annotations

import json
import os
import socket
import stat
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from pathlib import Path

from nativerelay.privacy.linux_ipc import (
    BrokerProtocolError,
    LinuxUnixBrokerServer,
    decode_request,
    encode_response,
    read_frame,
    write_frame,
    handle_connection,
)


def request_payload(**overrides):
    data = {
        "version": 1,
        "operation": "request_grant",
        "permission": "network.identity.read",
        "kinds": ["ip"],
        "interfaces": [],
        "ttl_seconds": 300,
        "one_time": True,
    }
    data.update(overrides)
    return json.dumps(data).encode("utf-8")


class LinuxBrokerProtocolTests(unittest.TestCase):
    def test_valid_request_is_normalized(self):
        request = decode_request(request_payload())
        self.assertEqual(request.permission, "network.identity.read")
        self.assertEqual(request.kinds, frozenset({"ip"}))
        self.assertTrue(request.one_time)

    def test_caller_identity_fields_are_rejected(self):
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(pid=1234, app_id="claimed.app"))

    def test_extra_and_missing_fields_are_rejected(self):
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(extra="no"))
        with self.assertRaises(BrokerProtocolError):
            decode_request(json.dumps({"version": 1}).encode())

    def test_duplicate_json_keys_are_rejected(self):
        payload = b'{"version":1,"version":1}'
        with self.assertRaises(BrokerProtocolError):
            decode_request(payload)

    def test_invalid_types_are_rejected_without_bool_as_int_coercion(self):
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(ttl_seconds=True))
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(one_time=1))
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(kinds="ip"))

    def test_invalid_scope_is_rejected(self):
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(kinds=["hostname"]))
        with self.assertRaises(BrokerProtocolError):
            decode_request(request_payload(ttl_seconds=86401))

    def test_oversized_and_empty_payloads_are_rejected(self):
        with self.assertRaises(BrokerProtocolError):
            decode_request(b"x" * 4097)
        with self.assertRaises(BrokerProtocolError):
            decode_request(b"")


    def test_read_identity_request_requires_grant_id_and_exact_schema(self):
        from nativerelay.privacy.broker_protocol import NetworkIdentityReadRequest
        payload = json.dumps({
            "version": 1, "operation": "read_identity",
            "grant_id": "a" * 32, "kinds": ["ip", "mac"],
            "interfaces": ["wlan0"],
        }).encode()
        request = decode_request(payload)
        self.assertIsInstance(request, NetworkIdentityReadRequest)
        self.assertEqual(request.kinds, frozenset({"ip", "mac"}))
        with self.assertRaises(BrokerProtocolError):
            decode_request(payload.replace(b'"grant_id"', b'"pid"'))

    def test_response_contains_only_metadata(self):
        response = encode_response(granted=False, reason="trusted_consent_unavailable")
        self.assertNotIn(b"192.0.2.", response)
        self.assertNotIn(b"00:11:22", response)
        self.assertIn(b'"granted":false', response)
        self.assertIn(b'"grant_id":null', response)

    def test_length_prefixed_frame_round_trip(self):
        left, right = socket.socketpair()
        try:
            write_frame(left, request_payload())
            self.assertEqual(read_frame(right), request_payload())
        finally:
            left.close()
            right.close()


    def test_host_dependencies_reach_linux_connection_and_persist_grant(self):
        from nativerelay.privacy.grants import ConsumerIdentity

        identity = ConsumerIdentity(
            consumer_id="sha256:" + "a" * 64, pid=77, user_id="uid:1000",
            executable="/usr/bin/requester", executable_sha256="a" * 64,
            process_instance="boot:test/pid:77/start:5",
        )
        class Provider:
            def identify(self):
                return identity
        class Presenter:
            def present(self, peer, request):
                return peer == identity and request.permission == "network.identity.read"
        class Store:
            def __init__(self):
                self.payload = None
            def load(self):
                return self.payload
            def save(self, payload):
                self.payload = payload

        store = Store()
        server_side, client_side = socket.socketpair()
        try:
            with patch("nativerelay.privacy.linux_ipc.LinuxPeerIdentityProvider", return_value=Provider()):
                worker = threading.Thread(
                    target=handle_connection,
                    args=(server_side,),
                    kwargs={"presenter": Presenter(), "state_store": store},
                )
                worker.start()
                write_frame(client_side, request_payload())
                response = json.loads(read_frame(client_side).decode("utf-8"))
                worker.join(timeout=3)
            self.assertFalse(worker.is_alive())
            self.assertTrue(response["granted"])
            self.assertIsNotNone(store.payload)
            self.assertIn(b'"grants"', store.payload)
        finally:
            server_side.close()
            client_side.close()

    def test_oversized_frame_header_is_rejected_before_body_read(self):
        left, right = socket.socketpair()
        try:
            left.sendall((4097).to_bytes(4, "big"))
            with self.assertRaises(BrokerProtocolError):
                read_frame(right)
        finally:
            left.close()
            right.close()


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux Unix socket permissions")
class LinuxBrokerSocketTests(unittest.TestCase):
    def test_server_creates_private_directory_and_socket(self):
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root, 0o700)
            server = LinuxUnixBrokerServer(runtime_dir=root)
            try:
                server.start()
                directory_mode = stat.S_IMODE(server.socket_path.parent.stat().st_mode)
                socket_mode = stat.S_IMODE(server.socket_path.stat().st_mode)
                self.assertEqual(directory_mode, 0o700)
                self.assertEqual(socket_mode, 0o600)
                self.assertTrue(stat.S_ISSOCK(server.socket_path.stat().st_mode))
            finally:
                server.close()
            self.assertFalse(server.socket_path.exists())

    def test_server_rejects_group_accessible_runtime_directory(self):
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root, 0o755)
            server = LinuxUnixBrokerServer(runtime_dir=root)
            with self.assertRaises(PermissionError):
                server.start()

    def test_live_listener_never_grants_without_native_consent_ui(self):
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root, 0o700)
            server = LinuxUnixBrokerServer(runtime_dir=root)
            server.start()
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                client.settimeout(3)
                client.connect(str(server.socket_path))
                write_frame(client, request_payload())
                response = json.loads(read_frame(client).decode("utf-8"))
                self.assertFalse(response["granted"])
                self.assertIsNone(response["grant_id"])
            finally:
                client.close()
                server.close()
                worker.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
