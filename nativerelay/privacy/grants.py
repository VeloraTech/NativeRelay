"""Fail-closed authorization core for sensitive network identity access.

This module is policy plumbing, not a standalone security boundary. A production
host must supply a trusted local broker that derives caller identity from the
OS and obtains approval through a NativeRelay-owned consent surface. No caller
boolean or caller-provided app_id can create a grant.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Protocol

from .network_identity import NETWORK_IDENTITY_READ_PERMISSION


_ALLOWED_KINDS = frozenset({"ip", "mac"})
_MAX_TTL_SECONDS = 24 * 60 * 60


@dataclass(frozen=True)
class ConsumerIdentity:
    """OS-derived identity asserted by the trusted broker, not the requester."""

    consumer_id: str
    pid: int
    user_id: str
    executable: str
    executable_sha256: str
    process_instance: str

    def __post_init__(self) -> None:
        for field in ("consumer_id", "user_id", "executable", "executable_sha256", "process_instance"):
            value = getattr(self, field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{field} is required")
        if isinstance(self.pid, bool) or not isinstance(self.pid, int) or self.pid <= 0:
            raise ValueError("pid must be a positive integer")
        if len(self.executable_sha256) != 64:
            raise ValueError("executable_sha256 must be a SHA-256 hex digest")
        try:
            int(self.executable_sha256, 16)
        except ValueError:
            raise ValueError("executable_sha256 must be a SHA-256 hex digest") from None


@dataclass(frozen=True)
class NetworkIdentityRequest:
    permission: str = NETWORK_IDENTITY_READ_PERMISSION
    kinds: frozenset[str] = frozenset({"ip", "mac"})
    interfaces: frozenset[str] = frozenset()
    ttl_seconds: int = 900
    one_time: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.kinds, (str, bytes)) or isinstance(self.interfaces, (str, bytes)):
            raise ValueError("kinds and interfaces must be collections, not strings")
        try:
            kinds = frozenset(self.kinds)
            interfaces = frozenset(self.interfaces)
        except TypeError:
            raise ValueError("kinds and interfaces must be iterable") from None
        object.__setattr__(self, "kinds", kinds)
        object.__setattr__(self, "interfaces", interfaces)
        if not isinstance(self.one_time, bool):
            raise ValueError("one_time must be a boolean")
        if self.permission != NETWORK_IDENTITY_READ_PERMISSION:
            raise ValueError("unsupported permission")
        if not kinds or not kinds.issubset(_ALLOWED_KINDS):
            raise ValueError("kinds must contain only 'ip' and/or 'mac'")
        if any(not isinstance(item, str) or not item.strip() or len(item) > 128
               for item in interfaces):
            raise ValueError("interface scopes must be non-empty names up to 128 characters")
        if (isinstance(self.ttl_seconds, bool) or not isinstance(self.ttl_seconds, int)
                or not 1 <= self.ttl_seconds <= _MAX_TTL_SECONDS):
            raise ValueError("ttl_seconds must be between 1 second and 24 hours")


@dataclass(frozen=True)
class ConsentDecision:
    """Decision returned by a configured trusted broker after user interaction."""

    approved: bool
    identity: ConsumerIdentity
    request: NetworkIdentityRequest


class TrustedConsentBroker(Protocol):
    """Implemented by the NativeRelay-owned local broker, never by a requester."""

    def request_consent(
        self, identity: ConsumerIdentity, request: NetworkIdentityRequest
    ) -> ConsentDecision:
        """Display a trusted prompt and return a decision bound to this exact request."""
        ...


class ConsumerIdentityProvider(Protocol):
    def identify(self) -> ConsumerIdentity:
        """Resolve the calling process from OS process metadata."""
        ...


@dataclass
class _Grant:
    grant_id: str
    identity: ConsumerIdentity
    request: NetworkIdentityRequest
    issued_at: float
    expires_at: float
    uses_remaining: int | None
    revoked: bool = False


@dataclass(frozen=True)
class AuditRecord:
    event: str
    grant_id: str | None
    consumer_id: str
    permission: str
    timestamp: float
    reason: str


class GrantManager:
    """Central authorization policy; denies unless trusted broker + identity exist.

    Grants and audit records are process-memory only in this first slice. They
    intentionally do not survive restart until an authenticated broker and
    protected grant persistence format are implemented.
    """

    def __init__(
        self,
        *,
        broker: TrustedConsentBroker | None = None,
        identity_provider: ConsumerIdentityProvider | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._broker = broker
        self._identity_provider = identity_provider
        self._clock = clock
        self._grants: dict[str, _Grant] = {}
        self._audit: list[AuditRecord] = []
        self._lock = threading.RLock()

    def request_grant(self, request: NetworkIdentityRequest) -> str | None:
        """Ask the trusted broker; returns None when consent cannot be established."""
        if not isinstance(request, NetworkIdentityRequest):
            raise TypeError("request must be a NetworkIdentityRequest")
        if self._broker is None or self._identity_provider is None:
            self._record("denied", None, "unknown", request.permission,
                         "trusted_consent_unavailable")
            return None
        try:
            identity = self._identity_provider.identify()
            decision = self._broker.request_consent(identity, request)
        except Exception:
            self._record("denied", None, "unknown", request.permission,
                         "identity_or_consent_error")
            return None
        if (not isinstance(decision, ConsentDecision)
                or not isinstance(decision.approved, bool) or not decision.approved
                or decision.identity != identity or decision.request != request):
            self._record("denied", None, identity.consumer_id, request.permission,
                         "consent_not_approved_or_binding_mismatch")
            return None
        now = self._clock()
        grant_id = uuid.uuid4().hex
        grant = _Grant(
            grant_id=grant_id, identity=identity, request=request,
            issued_at=now, expires_at=now + request.ttl_seconds,
            uses_remaining=1 if request.one_time else None,
        )
        with self._lock:
            self._grants[grant_id] = grant
            self._append_audit("granted", grant_id, identity.consumer_id,
                               request.permission, "trusted_user_approval")
        return grant_id

    def authorize(
        self,
        grant_id: str,
        *,
        permission: str,
        kind: str,
        interface: str | None = None,
    ) -> bool:
        """Consume authorization for the currently identified OS process."""
        if self._identity_provider is None:
            self._record("denied", grant_id, "unknown", permission, "identity_unavailable")
            return False
        try:
            identity = self._identity_provider.identify()
        except Exception:
            self._record("denied", grant_id, "unknown", permission, "identity_error")
            return False
        with self._lock:
            grant = self._grants.get(grant_id)
            reason = self._denial_reason(grant, identity, permission, kind, interface, self._clock())
            if reason:
                self._append_audit("denied", grant_id, identity.consumer_id, permission, reason)
                return False
            assert grant is not None
            if grant.uses_remaining is not None:
                grant.uses_remaining -= 1
                if grant.uses_remaining == 0:
                    grant.revoked = True
                    self._append_audit("consumed", grant_id, identity.consumer_id,
                                       permission, "one_time_grant_consumed")
            else:
                self._append_audit("authorized", grant_id, identity.consumer_id,
                                   permission, "grant_valid")
            return True

    @staticmethod
    def _denial_reason(
        grant: _Grant | None, identity: ConsumerIdentity, permission: str,
        kind: str, interface: str | None, now: float,
    ) -> str | None:
        if grant is None:
            return "grant_not_found"
        if grant.revoked:
            return "grant_revoked_or_consumed"
        if now >= grant.expires_at:
            return "grant_expired"
        if grant.identity != identity:
            return "consumer_identity_mismatch"
        if permission != grant.request.permission:
            return "permission_mismatch"
        if kind not in grant.request.kinds:
            return "identifier_kind_out_of_scope"
        if grant.request.interfaces and interface not in grant.request.interfaces:
            return "interface_out_of_scope"
        return None

    def revoke(self, grant_id: str) -> bool:
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None or grant.revoked:
                return False
            grant.revoked = True
            self._append_audit("revoked", grant_id, grant.identity.consumer_id,
                               grant.request.permission, "explicit_revocation")
            return True

    def audit_records(self) -> tuple[AuditRecord, ...]:
        """Return metadata-only audit records; no raw IP/MAC values are accepted."""
        with self._lock:
            return tuple(self._audit)

    def _record(self, event: str, grant_id: str | None, consumer_id: str,
                permission: str, reason: str) -> None:
        with self._lock:
            self._append_audit(event, grant_id, consumer_id, permission, reason)

    def _append_audit(self, event: str, grant_id: str | None, consumer_id: str,
                      permission: str, reason: str) -> None:
        self._audit.append(AuditRecord(
            event=event, grant_id=grant_id, consumer_id=consumer_id,
            permission=permission, timestamp=self._clock(), reason=reason,
        ))
