"""Trusted consent orchestration and NativeRelay-owned local consent UI.

The presenter runs only inside the NativeRelay broker host. It is not a CLI
prompt and no requesting process can provide a presenter or approval value.
"""
from __future__ import annotations

import logging
from typing import Protocol

from .grants import (
    ConsumerIdentity,
    ConsumerIdentityProvider,
    ConsentDecision,
    NetworkIdentityRequest,
)

logger = logging.getLogger(__name__)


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
            return ConsentDecision(False, identity, request, "consent_presenter_unavailable")
        try:
            observed_identity = self._identity_provider.identify()
            if observed_identity != identity:
                return ConsentDecision(False, observed_identity, request, "consumer_identity_changed_before_consent")
            approved = self._presenter.present(observed_identity, request)
            # Re-resolve after the human delay. This detects exit/PID reuse while
            # the dialog was open and binds approval to the still-live peer.
            current_identity = self._identity_provider.identify()
            if current_identity != observed_identity or approved is not True:
                return ConsentDecision(False, current_identity, request, "consent_not_approved_or_consumer_exited")
            return ConsentDecision(True, current_identity, request)
        except Exception as exc:
            # Keep the public denial reason stable and safe. The traceback is
            # useful for diagnosing OS/API failures and contains no local-variable
            # dumps, request payloads, or credential contents.
            logger.exception("NativeRelay consent presenter failed (%s)", type(exc).__name__)
            return ConsentDecision(False, identity, request, f"consent_presenter_error:{type(exc).__name__}")
