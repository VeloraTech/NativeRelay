"""Shared strict wire protocol for NativeRelay's local privacy broker."""
from __future__ import annotations

import json
import struct
from typing import Any

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 4096
ALLOWED_REQUEST_FIELDS = frozenset({
    "version", "operation", "permission", "kinds", "interfaces",
    "ttl_seconds", "one_time",
})


class BrokerProtocolError(ValueError):
    """A malformed or unsupported local broker message."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise BrokerProtocolError("duplicate JSON key")
        result[key] = value
    return result


def decode_request(payload: bytes):
    """Decode one strict request; caller identity is never in the schema."""
    from .grants import NetworkIdentityRequest

    if not isinstance(payload, bytes) or not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid message size")
    try:
        data = json.loads(payload.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise BrokerProtocolError("invalid JSON request") from exc
    if not isinstance(data, dict) or set(data) != ALLOWED_REQUEST_FIELDS:
        raise BrokerProtocolError("request fields do not match protocol")
    if type(data["version"]) is not int or data["version"] != PROTOCOL_VERSION:
        raise BrokerProtocolError("unsupported protocol version")
    if data["operation"] != "request_grant":
        raise BrokerProtocolError("unsupported operation")
    if not isinstance(data["permission"], str):
        raise BrokerProtocolError("permission must be a string")
    if not isinstance(data["kinds"], list) or not all(type(v) is str for v in data["kinds"]):
        raise BrokerProtocolError("kinds must be a list of strings")
    if not isinstance(data["interfaces"], list) or not all(type(v) is str for v in data["interfaces"]):
        raise BrokerProtocolError("interfaces must be a list of strings")
    if type(data["ttl_seconds"]) is not int:
        raise BrokerProtocolError("ttl_seconds must be an integer")
    if type(data["one_time"]) is not bool:
        raise BrokerProtocolError("one_time must be a boolean")
    try:
        return NetworkIdentityRequest(
            permission=data["permission"],
            kinds=frozenset(data["kinds"]),
            interfaces=frozenset(data["interfaces"]),
            ttl_seconds=data["ttl_seconds"],
            one_time=data["one_time"],
        )
    except (TypeError, ValueError) as exc:
        raise BrokerProtocolError("invalid grant scope") from exc


def encode_response(*, granted: bool, grant_id: str | None = None, reason: str) -> bytes:
    """Encode metadata only; raw network identifiers never cross this protocol."""
    return json.dumps({
        "version": PROTOCOL_VERSION,
        "granted": bool(granted),
        "grant_id": grant_id if granted else None,
        "reason": reason,
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")


def frame(payload: bytes) -> bytes:
    if not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid frame size")
    return struct.pack("!I", len(payload)) + payload
