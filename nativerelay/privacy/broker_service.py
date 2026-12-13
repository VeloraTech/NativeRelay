"""Shared authorization-to-collection pipeline for both native IPC transports."""
from __future__ import annotations

from .broker_protocol import (
    NetworkIdentityReadRequest,
    decode_request,
    encode_identity_response,
    encode_response,
)
from .consent import TrustedLocalConsentBroker
from .grants import GrantManager, NetworkIdentityRequest
from .network_identity import NETWORK_IDENTITY_READ_PERMISSION
from .native_network_identity import _collect_network_identity


def process_request(
    payload: bytes,
    *,
    identity_provider,
    presenter,
    state_store,
    collector=_collect_network_identity,
) -> bytes:
    """Process one request. The collector is unreachable until grant checks pass."""
    request = decode_request(payload)
    if state_store is None:
        return encode_response(granted=False, reason="protected_state_unavailable")
    broker = TrustedLocalConsentBroker(
        identity_provider=identity_provider,
        presenter=presenter,
    )
    manager = GrantManager(
        broker=broker if isinstance(request, NetworkIdentityRequest) else None,
        identity_provider=identity_provider,
        state_store=state_store,
    )
    if isinstance(request, NetworkIdentityRequest):
        grant_id = manager.request_grant(request)
        return (
            encode_response(granted=True, grant_id=grant_id, reason="approved")
            if grant_id is not None else
            encode_response(granted=False, reason="consent_or_storage_denied")
        )
    if not isinstance(request, NetworkIdentityReadRequest):
        return encode_response(granted=False, reason="unsupported_request")
    if not manager.authorize_collection(
        request.grant_id,
        permission=NETWORK_IDENTITY_READ_PERMISSION,
        kinds=request.kinds,
        interfaces=request.interfaces,
    ):
        return encode_response(granted=False, reason="grant_authorization_denied")
    # This call is intentionally after authorization and durable use accounting.
    identities = collector(kinds=request.kinds, interfaces=request.interfaces)
    return encode_identity_response(identities)
