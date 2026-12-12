"""Trusted consent orchestration for the NativeRelay broker host.

This class is intended to run only inside the NativeRelay-owned broker process.
The presenter must be a NativeRelay-controlled local UI; requesting apps must
not be able to supply or replace it. Missing UI or identity verification denies.
"""
from __future__ import annotations

from typing import Protocol

from .grants import (
    ConsumerIdentity,
    ConsumerIdentityProvider,
    ConsentDecision,
    NetworkIdentityRequest,
)


class ConsentPresenter(Protocol):
    """NativeRelay-owned UI adapter that returns only an explicit user choice."""

    def present(self, identity: ConsumerIdentity, request: NetworkIdentityRequest) -> bool:
        """Show the exact consumer and requested scope, then return the user's choice."""
        ...


class TrustedLocalConsentBroker:
    """Bind consent to the peer identity observed by the trusted broker host."""

    def __init__(
        self,
        *,
        identity_provider: ConsumerIdentityProvider,
        presenter: ConsentPresenter | None,
    ) -> None:
        self._identity_provider = identity_provider
        self._presenter = presenter

    def request_consent(
        self, identity: ConsumerIdentity, request: NetworkIdentityRequest
    ) -> ConsentDecision:
        if self._presenter is None:
            return ConsentDecision(False, identity, request)
        try:
            observed_identity = self._identity_provider.identify()
            if observed_identity != identity:
                return ConsentDecision(False, observed_identity, request)
            approved = self._presenter.present(observed_identity, request)
            if not isinstance(approved, bool):
                approved = False
            return ConsentDecision(approved, observed_identity, request)
        except Exception:
            # A failed identity check or UI operation is always a denial.
            return ConsentDecision(False, identity, request)
