"""Privacy-preserving network identity primitives.

This module deliberately exposes pseudonyms, not raw IP or MAC addresses.
Persistent secret storage is supplied by a platform-backed SecretStore; there
is no plaintext-file or process-memory production fallback.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import threading
from dataclasses import dataclass
from typing import Callable, Protocol, runtime_checkable


NETWORK_IDENTITY_TOKEN_READ_PERMISSION = "network.identity.token.read"
NETWORK_IDENTITY_READ_PERMISSION = "network.identity.read"
_KEY_PREFIX = "nativerelay/network-identity/v1/"
_KEY_BYTES = 32
_MAC_RE = re.compile(r"^[0-9a-fA-F]{12}$")


@runtime_checkable
class SecretStore(Protocol):
    """OS-protected secret storage.

    Implementations must protect values at rest and make get-or-create atomic
    across threads and processes. Implementations must never silently fall
    back to plaintext files.
    """

    def get_secret(self, name: str) -> bytes | None:
        """Return a secret, or None when it does not exist."""
        ...

    def get_or_create_secret(
        self, name: str, factory: Callable[[], bytes]
    ) -> bytes:
        """Atomically return an existing secret or persist a newly generated one."""
        ...

    def set_secret(self, name: str, value: bytes) -> None:
        """Replace a protected secret atomically."""
        ...


@dataclass(frozen=True)
class NetworkIdentityToken:
    """A stable, app-scoped pseudonym for one network identifier."""

    kind: str
    token: str
    scheme: str = "hmac-sha256"
    version: int = 1

    def __post_init__(self) -> None:
        if self.kind not in ("ip", "mac"):
            raise ValueError("kind must be 'ip' or 'mac'")
        if not self.token.startswith("nrid:v1:"):
            raise ValueError("token must use the nrid:v1 scheme")
        if self.scheme != "hmac-sha256" or self.version != 1:
            raise ValueError("unsupported network identity token scheme")


class NetworkIdentityVault:
    """Generate stable pseudonyms without disclosing raw network identifiers.

    Keys are isolated by consumer application identifier. The identifier is
    a namespace, not an authentication credential: callers must not treat a
    caller-supplied app_id as proof of process identity.
    """

    def __init__(self, secret_store: SecretStore) -> None:
        if not isinstance(secret_store, SecretStore):
            raise TypeError("secret_store must implement SecretStore")
        self._secret_store = secret_store
        self._lock = threading.RLock()

    @staticmethod
    def _validate_app_id(app_id: str) -> str:
        if not isinstance(app_id, str):
            raise TypeError("app_id must be a string")
        app_id = app_id.strip()
        if not app_id or len(app_id) > 200 or any(ord(ch) < 32 for ch in app_id):
            raise ValueError("app_id must be 1-200 printable characters")
        return app_id

    @staticmethod
    def _canonicalize(kind: str, value: str) -> bytes:
        if kind == "ip":
            try:
                return ipaddress.ip_address(value).compressed.encode("ascii")
            except (ValueError, TypeError):
                raise ValueError("value is not a valid IP address") from None
        if kind == "mac":
            if not isinstance(value, str):
                raise TypeError("MAC address must be a string")
            compact = re.sub(r"[:-]", "", value.strip())
            if not _MAC_RE.fullmatch(compact):
                raise ValueError("value is not a valid MAC address")
            compact = compact.lower()
            return ":".join(compact[i:i + 2] for i in range(0, 12, 2)).encode("ascii")
        raise ValueError("kind must be 'ip' or 'mac'")

    @staticmethod
    def _storage_name(app_id: str) -> str:
        encoded = base64.urlsafe_b64encode(app_id.encode("utf-8")).decode("ascii").rstrip("=")
        return _KEY_PREFIX + encoded

    def rotate(self, app_id: str) -> None:
        """Replace one consumer namespace key; previously issued tokens stop matching."""
        app_id = self._validate_app_id(app_id)
        setter = getattr(self._secret_store, "set_secret", None)
        if not callable(setter):
            raise RuntimeError("secret store does not support protected key rotation")
        name = self._storage_name(app_id)
        replacement = secrets.token_bytes(_KEY_BYTES)
        with self._lock:
            setter(name, replacement)
            if self._secret_store.get_secret(name) != replacement:
                raise RuntimeError("rotated HMAC key did not persist")

    def pseudonymize(self, app_id: str, kind: str, value: str) -> NetworkIdentityToken:
        """Return an app-scoped token; the raw value is never returned or logged."""
        app_id = self._validate_app_id(app_id)
        canonical = self._canonicalize(kind, value)
        name = self._storage_name(app_id)
        with self._lock:
            key = self._secret_store.get_or_create_secret(
                name, lambda: secrets.token_bytes(_KEY_BYTES)
            )
        if not isinstance(key, bytes) or len(key) != _KEY_BYTES:
            raise RuntimeError("secure storage returned an invalid key")
        message = b"NativeRelay\0network-identity\0v1\0" + kind.encode("ascii") + b"\0" + canonical
        digest = hmac.new(key, message, hashlib.sha256).digest()
        token = "nrid:v1:" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        return NetworkIdentityToken(kind=kind, token=token)
