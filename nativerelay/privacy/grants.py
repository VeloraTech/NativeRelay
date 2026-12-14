"""Fail-closed authorization core for sensitive network identity access.

This module is policy plumbing, not a standalone security boundary. A production
host must supply a trusted local broker that derives caller identity from the
OS and obtains approval through a NativeRelay-owned consent surface. No caller
boolean or caller-provided app_id can create a grant.
"""
from __future__ import annotations

import json
import math
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable, Protocol

from .network_identity import (
    NETWORK_IDENTITY_READ_PERMISSION,
    NETWORK_IDENTITY_TOKEN_READ_PERMISSION,
)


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
        if self.permission not in {NETWORK_IDENTITY_READ_PERMISSION, NETWORK_IDENTITY_TOKEN_READ_PERMISSION}:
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
    reason: str | None = None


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


class GrantStateStore(Protocol):
    """Single-broker protected state persistence adapter."""

    def load(self) -> bytes | None: ...
    def save(self, payload: bytes) -> None: ...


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

    Persistence is optional and must be supplied by the NativeRelay-owned
    broker using an OS-protected state store. The store is a single-writer
    contract: the broker serializes all requests and mutations.
    """

    def __init__(
        self,
        *,
        broker: TrustedConsentBroker | None = None,
        identity_provider: ConsumerIdentityProvider | None = None,
        clock: Callable[[], float] = time.time,
        state_store: GrantStateStore | None = None,
    ) -> None:
        self._broker = broker
        self._identity_provider = identity_provider
        self._clock = clock
        self._state_store = state_store
        self._grants: dict[str, _Grant] = {}
        self._audit: list[AuditRecord] = []
        self._last_denial_reason: str | None = None
        self._lock = threading.RLock()
        if self._state_store is not None:
            payload = self._state_store.load()
            if payload is not None:
                self._restore_state(payload)

    @property
    def last_denial_reason(self) -> str | None:
        """Safe machine-readable reason for the most recent denied grant request."""
        return self._last_denial_reason

    def request_grant(self, request: NetworkIdentityRequest) -> str | None:
        """Ask the trusted broker; returns None when consent cannot be established."""
        if not isinstance(request, NetworkIdentityRequest):
            raise TypeError("request must be a NetworkIdentityRequest")
        self._last_denial_reason = None
        if self._broker is None or self._identity_provider is None:
            self._last_denial_reason = "trusted_consent_unavailable"
            self._record("denied", None, "unknown", request.permission,
                         "trusted_consent_unavailable")
            return None
        try:
            identity = self._identity_provider.identify()
        except Exception as exc:
            self._last_denial_reason = f"consumer_identity_unavailable:{type(exc).__name__}"
            self._record("denied", None, "unknown", request.permission,
                         self._last_denial_reason)
            return None
        try:
            decision = self._broker.request_consent(identity, request)
        except Exception as exc:
            self._last_denial_reason = f"consent_broker_error:{type(exc).__name__}"
            self._record("denied", None, identity.consumer_id, request.permission,
                         self._last_denial_reason)
            return None
        if (not isinstance(decision, ConsentDecision)
                or not isinstance(decision.approved, bool) or not decision.approved
                or decision.identity != identity or decision.request != request):
            self._last_denial_reason = (decision.reason if isinstance(decision, ConsentDecision) and decision.reason
                                        else "consent_not_approved_or_binding_mismatch")
            self._record("denied", None, identity.consumer_id, request.permission,
                         self._last_denial_reason)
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
            try:
                self._persist_locked()
            except Exception:
                self._grants.pop(grant_id, None)
                self._last_denial_reason = "protected_state_persistence_failed"
                self._append_audit("denied", None, identity.consumer_id,
                                   request.permission, self._last_denial_reason)
                return None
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
                try:
                    self._persist_locked()
                except Exception:
                    pass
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
            try:
                self._persist_locked()
            except Exception:
                # Do not return authorization when the updated use/audit state
                # could not be durably recorded.
                grant.revoked = True
                return False
            return True


    def authorize_collection(
        self,
        grant_id: str,
        *,
        permission: str,
        kinds: frozenset[str],
        interfaces: frozenset[str],
    ) -> bool:
        """Authorize one complete collection operation and consume a one-time grant once.

        This prevents a grant covering both IP and MAC from being consumed by
        the first per-kind check before the same authorized read can finish.
        """
        if (not isinstance(grant_id, str) or len(grant_id) != 32
                or not isinstance(kinds, frozenset) or not kinds
                or not kinds.issubset(_ALLOWED_KINDS)
                or not isinstance(interfaces, frozenset)
                or any(not isinstance(name, str) or not name or len(name) > 128
                       for name in interfaces)):
            return False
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
            reason = self._denial_reason(
                grant, identity, permission, next(iter(kinds)), next(iter(interfaces), None), self._clock()
            )
            if reason is None and grant is not None:
                if not kinds.issubset(grant.request.kinds):
                    reason = "identifier_kind_out_of_scope"
                elif grant.request.interfaces and (
                    not interfaces or not interfaces.issubset(grant.request.interfaces)
                ):
                    reason = "interface_out_of_scope"
            if reason:
                self._append_audit("denied", grant_id, identity.consumer_id, permission, reason)
                try:
                    self._persist_locked()
                except Exception:
                    pass
                return False
            assert grant is not None
            if grant.uses_remaining is not None:
                grant.uses_remaining -= 1
                if grant.uses_remaining == 0:
                    grant.revoked = True
                    self._append_audit(
                        "consumed", grant_id, identity.consumer_id,
                        permission, "one_time_collection_consumed",
                    )
            else:
                self._append_audit(
                    "authorized", grant_id, identity.consumer_id,
                    permission, "collection_scope_valid",
                )
            try:
                self._persist_locked()
            except Exception:
                grant.revoked = True
                return False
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
        """Revoke a grant only when the current OS peer owns it."""
        if self._identity_provider is None:
            self._record("denied", grant_id, "unknown", "unknown", "identity_unavailable")
            return False
        try:
            identity = self._identity_provider.identify()
        except Exception:
            self._record("denied", grant_id, "unknown", "unknown", "identity_error")
            return False
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None or grant.revoked or grant.identity != identity:
                self._append_audit("denied", grant_id, identity.consumer_id,
                                   grant.request.permission if grant else "unknown",
                                   "grant_not_found_or_consumer_mismatch")
                try:
                    self._persist_locked()
                except Exception:
                    pass
                return False
            grant.revoked = True
            self._append_audit("revoked", grant_id, grant.identity.consumer_id,
                               grant.request.permission, "explicit_revocation")
            try:
                self._persist_locked()
            except Exception:
                return False
            return True

    def audit_records(self) -> tuple[AuditRecord, ...]:
        """Return metadata-only audit records; no raw IP/MAC values are accepted."""
        with self._lock:
            return tuple(self._audit)

    def _record(self, event: str, grant_id: str | None, consumer_id: str,
                permission: str, reason: str) -> None:
        with self._lock:
            self._append_audit(event, grant_id, consumer_id, permission, reason)
            try:
                self._persist_locked()
            except Exception:
                # Denial remains the outcome even if its audit record cannot persist.
                pass

    def _append_audit(self, event: str, grant_id: str | None, consumer_id: str,
                      permission: str, reason: str) -> None:
        self._audit.append(AuditRecord(
            event=event, grant_id=grant_id, consumer_id=consumer_id,
            permission=permission, timestamp=self._clock(), reason=reason,
        ))
        if len(self._audit) > 1000:
            del self._audit[:-1000]

    def _persist_locked(self) -> None:
        if self._state_store is None:
            return
        grants = []
        for grant in self._grants.values():
            grants.append({
                "grant_id": grant.grant_id,
                "identity": {
                    "consumer_id": grant.identity.consumer_id,
                    "pid": grant.identity.pid,
                    "user_id": grant.identity.user_id,
                    "executable": grant.identity.executable,
                    "executable_sha256": grant.identity.executable_sha256,
                    "process_instance": grant.identity.process_instance,
                },
                "request": {
                    "permission": grant.request.permission,
                    "kinds": sorted(grant.request.kinds),
                    "interfaces": sorted(grant.request.interfaces),
                    "ttl_seconds": grant.request.ttl_seconds,
                    "one_time": grant.request.one_time,
                },
                "issued_at": grant.issued_at,
                "expires_at": grant.expires_at,
                "uses_remaining": grant.uses_remaining,
                "revoked": grant.revoked,
            })
        audit = [
            {"event": item.event, "grant_id": item.grant_id,
             "consumer_id": item.consumer_id, "permission": item.permission,
             "timestamp": item.timestamp, "reason": item.reason}
            for item in self._audit
        ]
        payload = json.dumps(
            {"version": 1, "grants": grants, "audit": audit},
            separators=(",", ":"), sort_keys=True,
        ).encode("utf-8")
        if len(payload) > 1024 * 1024:
            raise ValueError("persisted grant state exceeds the 1 MiB limit")
        self._state_store.save(payload)

    def _restore_state(self, payload: bytes) -> None:
        if not isinstance(payload, bytes) or not payload or len(payload) > 1024 * 1024:
            raise ValueError("persisted grant state has an invalid size")
        try:
            data = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_state_object)
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
            raise ValueError("persisted grant state is corrupt") from exc
        if (not isinstance(data, dict) or set(data) != {"version", "grants", "audit"}
                or type(data["version"]) is not int or data["version"] != 1
                or not isinstance(data["grants"], list)
                or not isinstance(data["audit"], list)
                or len(data["grants"]) > 10000 or len(data["audit"]) > 1000):
            raise ValueError("persisted grant state has an unsupported schema")
        restored: dict[str, _Grant] = {}
        for item in data["grants"]:
            if not isinstance(item, dict) or set(item) != {
                "grant_id", "identity", "request", "issued_at", "expires_at",
                "uses_remaining", "revoked",
            }:
                raise ValueError("persisted grant record is malformed")
            grant_id = item["grant_id"]
            try:
                if not isinstance(grant_id, str) or len(grant_id) != 32:
                    raise ValueError
                uuid.UUID(hex=grant_id)
            except (ValueError, AttributeError):
                raise ValueError("persisted grant identifier is invalid") from None
            identity_data, request_data = item["identity"], item["request"]
            if not isinstance(identity_data, dict) or set(identity_data) != {
                "consumer_id", "pid", "user_id", "executable",
                "executable_sha256", "process_instance",
            }:
                raise ValueError("persisted consumer identity is malformed")
            if not isinstance(request_data, dict) or set(request_data) != {
                "permission", "kinds", "interfaces", "ttl_seconds", "one_time",
            }:
                raise ValueError("persisted grant scope is malformed")
            identity = ConsumerIdentity(**identity_data)
            request = NetworkIdentityRequest(
                permission=request_data["permission"],
                kinds=frozenset(request_data["kinds"]),
                interfaces=frozenset(request_data["interfaces"]),
                ttl_seconds=request_data["ttl_seconds"],
                one_time=request_data["one_time"],
            )
            issued_at, expires_at = item["issued_at"], item["expires_at"]
            if (isinstance(issued_at, bool) or not isinstance(issued_at, (int, float))
                    or isinstance(expires_at, bool) or not isinstance(expires_at, (int, float))
                    or not math.isfinite(issued_at) or not math.isfinite(expires_at)
                    or expires_at <= issued_at):
                raise ValueError("persisted grant timestamps are invalid")
            uses = item["uses_remaining"]
            if uses is not None and (type(uses) is not int or uses < 0):
                raise ValueError("persisted grant use count is invalid")
            if not isinstance(item["revoked"], bool):
                raise ValueError("persisted grant revocation state is invalid")
            if request.one_time:
                if uses not in (0, 1) or (uses == 0 and not item["revoked"]):
                    raise ValueError("persisted one-time grant state is inconsistent")
            elif uses is not None:
                raise ValueError("persisted reusable grant has a one-time use count")
            if grant_id in restored:
                raise ValueError("persisted grant identifier is duplicated")
            restored[grant_id] = _Grant(
                grant_id=grant_id, identity=identity, request=request,
                issued_at=float(issued_at), expires_at=float(expires_at),
                uses_remaining=uses, revoked=item["revoked"],
            )
        restored_audit = []
        for item in data["audit"]:
            if not isinstance(item, dict) or set(item) != {
                "event", "grant_id", "consumer_id", "permission", "timestamp", "reason",
            }:
                raise ValueError("persisted audit record is malformed")
            if (not all(isinstance(item[key], str) and item[key]
                        for key in ("event", "consumer_id", "permission", "reason"))
                    or (item["grant_id"] is not None and not isinstance(item["grant_id"], str))
                    or isinstance(item["timestamp"], bool)
                    or not isinstance(item["timestamp"], (int, float))
                    or not math.isfinite(item["timestamp"])):
                raise ValueError("persisted audit record contains invalid fields")
            restored_audit.append(AuditRecord(
                event=item["event"], grant_id=item["grant_id"],
                consumer_id=item["consumer_id"], permission=item["permission"],
                timestamp=float(item["timestamp"]), reason=item["reason"],
            ))
        self._grants = restored
        self._audit = restored_audit


def _unique_state_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate persisted-state key")
        result[key] = value
    return result
