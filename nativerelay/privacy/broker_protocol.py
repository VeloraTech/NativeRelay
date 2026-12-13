"""Shared strict wire protocol for NativeRelay's local privacy broker."""
from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass
from typing import Any

PROTOCOL_VERSION = 1
MAX_MESSAGE_BYTES = 4096
_GRANT_FIELDS = frozenset({
    "version", "operation", "permission", "kinds", "interfaces",
    "ttl_seconds", "one_time",
})
_READ_FIELDS = frozenset({
    "version", "operation", "grant_id", "kinds", "interfaces",
})
_GRANT_ID = re.compile(r"^[0-9a-f]{32}$")


class BrokerProtocolError(ValueError):
    """A malformed or unsupported local broker message."""


@dataclass(frozen=True)
class NetworkIdentityReadRequest:
    grant_id: str
    kinds: frozenset[str]
    interfaces: frozenset[str]


@dataclass(frozen=True)
class NetworkIdentityTokenReadRequest:
    grant_id: str
    kinds: frozenset[str]
    interfaces: frozenset[str]


@dataclass(frozen=True)
class NetworkIdentityRevokeRequest:
    grant_id: str


@dataclass(frozen=True)
class NetworkIdentityTokenRotationRequest:
    pass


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
    if not isinstance(data, dict):
        raise BrokerProtocolError("request must be an object")
    if type(data.get("version")) is not int or data["version"] != PROTOCOL_VERSION:
        raise BrokerProtocolError("unsupported protocol version")

    if data.get("operation") == "request_grant":
        if set(data) != _GRANT_FIELDS:
            raise BrokerProtocolError("grant request fields do not match protocol")
        if not isinstance(data["permission"], str):
            raise BrokerProtocolError("permission must be a string")
        if not isinstance(data["kinds"], list) or not all(type(v) is str for v in data["kinds"]):
            raise BrokerProtocolError("kinds must be a list of strings")
        if not isinstance(data["interfaces"], list) or not all(type(v) is str for v in data["interfaces"]):
            raise BrokerProtocolError("interfaces must be a list of strings")
        if len(set(data["kinds"])) != len(data["kinds"]) or len(set(data["interfaces"])) != len(data["interfaces"]):
            raise BrokerProtocolError("duplicate kinds or interface scopes are not allowed")
        if type(data["ttl_seconds"]) is not int or type(data["one_time"]) is not bool:
            raise BrokerProtocolError("invalid grant lifetime or use limit")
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

    if data.get("operation") == "revoke_grant":
        if set(data) != {"version", "operation", "grant_id"}:
            raise BrokerProtocolError("grant revocation fields do not match protocol")
        grant_id = data["grant_id"]
        if not isinstance(grant_id, str) or not _GRANT_ID.fullmatch(grant_id):
            raise BrokerProtocolError("invalid grant identifier")
        return NetworkIdentityRevokeRequest(grant_id)

    if data.get("operation") == "rotate_identity_tokens":
        if set(data) != {"version", "operation"}:
            raise BrokerProtocolError("token rotation fields do not match protocol")
        return NetworkIdentityTokenRotationRequest()

    if data.get("operation") in {"read_identity", "read_identity_tokens"}:
        if set(data) != _READ_FIELDS:
            raise BrokerProtocolError("identity read fields do not match protocol")
        grant_id = data["grant_id"]
        if not isinstance(grant_id, str) or not _GRANT_ID.fullmatch(grant_id):
            raise BrokerProtocolError("invalid grant identifier")
        if (not isinstance(data["kinds"], list)
                or not data["kinds"] or not all(type(v) is str for v in data["kinds"])
                or not isinstance(data["interfaces"], list)
                or not all(type(v) is str for v in data["interfaces"])):
            raise BrokerProtocolError("invalid identity read scope")
        kinds, interfaces = frozenset(data["kinds"]), frozenset(data["interfaces"])
        if not kinds.issubset({"ip", "mac"}) or not kinds or len(kinds) != len(data["kinds"]):
            raise BrokerProtocolError("invalid or duplicate identifier kinds")
        if len(interfaces) != len(data["interfaces"]) or any(not x or len(x) > 128 for x in interfaces):
            raise BrokerProtocolError("invalid interface names")
        if data["operation"] == "read_identity_tokens":
            return NetworkIdentityTokenReadRequest(grant_id, kinds, interfaces)
        return NetworkIdentityReadRequest(grant_id, kinds, interfaces)

    raise BrokerProtocolError("unsupported operation")


def encode_response(*, granted: bool, grant_id: str | None = None, reason: str) -> bytes:
    """Encode metadata only; raw network identifiers never enter this response."""
    return json.dumps({
        "version": PROTOCOL_VERSION,
        "granted": bool(granted),
        "grant_id": grant_id if granted else None,
        "reason": reason,
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")


def encode_identity_response(identities: list[dict[str, object]]) -> bytes:
    """Encode raw values only after the broker has consumed a matching grant."""
    payload = json.dumps({
        "version": PROTOCOL_VERSION,
        "granted": True,
        "identities": identities,
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("authorized identity response exceeds the protocol limit")
    return payload


def encode_identity_token_response(identities: list[dict[str, object]]) -> bytes:
    """Encode pseudonymous identifiers; raw values must never enter this payload."""
    payload = json.dumps({"version": PROTOCOL_VERSION, "granted": True, "identity_tokens": identities}, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("identity token response exceeds the protocol limit")
    return payload


def frame(payload: bytes) -> bytes:
    if not payload or len(payload) > MAX_MESSAGE_BYTES:
        raise BrokerProtocolError("invalid frame size")
    return struct.pack("!I", len(payload)) + payload
