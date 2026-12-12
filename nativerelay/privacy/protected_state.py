"""OS-protected persistence for NativeRelay privacy-broker state.

The payload is stored as one OS-vault secret (DPAPI, Keychain, or Secret
Service). This is intended for the single NativeRelay-owned broker process;
it is not a multi-writer database. The broker must serialize mutations.
"""
from __future__ import annotations

import json
from typing import Any, Protocol

from .secret_store import SecretStoreUnavailable

STATE_SECRET_NAME = "network-identity-broker-state-v1"
STATE_VERSION = 1
MAX_STATE_BYTES = 1024 * 1024


class SecretStore(Protocol):
    def get_secret(self, name: str) -> bytes | None: ...
    def set_secret(self, name: str, value: bytes) -> None: ...


class ProtectedGrantStateStore:
    """Persist grant/audit metadata inside the configured OS-protected vault.

    Raw IP/MAC values are not part of the grant-state schema. The broker must
    pass only its serialized grant metadata and must never put collected
    network identifiers in this record.
    """

    def __init__(self, secret_store: SecretStore) -> None:
        if not callable(getattr(secret_store, "get_secret", None)) or not callable(
            getattr(secret_store, "set_secret", None)
        ):
            raise TypeError("secret_store must provide get_secret and set_secret")
        self._secret_store = secret_store

    @staticmethod
    def _validate_payload(payload: bytes) -> None:
        if not isinstance(payload, bytes) or not payload or len(payload) > MAX_STATE_BYTES:
            raise ValueError("protected broker state has an invalid size")
        try:
            decoded = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("protected broker state is not valid JSON") from exc
        if not isinstance(decoded, dict) or set(decoded) != {"version", "grants", "audit"}:
            raise ValueError("protected broker state has an unsupported schema")
        if type(decoded["version"]) is not int or decoded["version"] != STATE_VERSION:
            raise ValueError("protected broker state version is unsupported")
        if not isinstance(decoded["grants"], list) or not isinstance(decoded["audit"], list):
            raise ValueError("protected broker state collections are invalid")

    def load(self) -> bytes | None:
        try:
            payload = self._secret_store.get_secret(STATE_SECRET_NAME)
        except Exception as exc:
            raise SecretStoreUnavailable("could not read protected broker state") from exc
        if payload is None:
            return None
        self._validate_payload(payload)
        return payload

    def save(self, payload: bytes) -> None:
        self._validate_payload(payload)
        try:
            self._secret_store.set_secret(STATE_SECRET_NAME, payload)
            persisted = self._secret_store.get_secret(STATE_SECRET_NAME)
        except Exception as exc:
            raise SecretStoreUnavailable("could not persist protected broker state") from exc
        if persisted != payload:
            raise SecretStoreUnavailable("protected broker state did not verify after write")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate protected-state key")
        result[key] = value
    return result
