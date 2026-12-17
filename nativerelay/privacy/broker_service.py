"""Shared authorization-to-collection pipeline for both native IPC transports."""
from __future__ import annotations
import hashlib
import logging
from .broker_protocol import (NetworkIdentityReadRequest, NetworkIdentityTokenReadRequest, NetworkIdentityRevokeRequest, NetworkIdentityTokenRotationRequest, decode_request, encode_identity_response, encode_identity_token_response, encode_response)
from .consent import TrustedLocalConsentBroker
from .grants import GrantManager, NetworkIdentityRequest
from .network_identity import (NETWORK_IDENTITY_READ_PERMISSION, NETWORK_IDENTITY_TOKEN_READ_PERMISSION, NetworkIdentityVault)
from .native_network_identity import _collect_network_identity

logger = logging.getLogger(__name__)

def _consumer_namespace(identity) -> str:
    """Stable namespace from OS-authenticated identity, excluding ephemeral PID data."""
    # Windows SIDs plus session IDs can push the readable identity tuple over
    # NetworkIdentityVault's 200-character namespace limit. Hash the complete
    # OS-authenticated tuple into a fixed-size, versioned namespace instead.
    material = "\0".join((identity.consumer_id, identity.user_id, identity.executable_sha256.lower()))
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return "consumer:v1:" + digest

def process_request(payload: bytes, *, identity_provider, presenter, state_store, secret_store=None, collector=_collect_network_identity) -> bytes:
    """Process one request; collection follows OS-bound authorization only."""
    request = decode_request(payload)
    if state_store is None:
        return encode_response(granted=False, reason="protected_state_unavailable")
    broker = TrustedLocalConsentBroker(identity_provider=identity_provider, presenter=presenter)
    manager = GrantManager(broker=broker if isinstance(request, NetworkIdentityRequest) else None, identity_provider=identity_provider, state_store=state_store)
    if isinstance(request, NetworkIdentityRevokeRequest):
        revoked = manager.revoke(request.grant_id)
        return encode_response(granted=revoked, reason="grant_revoked" if revoked else "grant_revocation_denied")
    if isinstance(request, NetworkIdentityTokenRotationRequest):
        if secret_store is None:
            return encode_response(granted=False, reason="protected_secret_store_unavailable")
        try:
            namespace = _consumer_namespace(identity_provider.identify())
            NetworkIdentityVault(secret_store).rotate(namespace)
            return encode_response(granted=True, reason="token_key_rotated")
        except Exception:
            return encode_response(granted=False, reason="token_key_rotation_failed")
    if isinstance(request, NetworkIdentityRequest):
        grant_id = manager.request_grant(request)
        return encode_response(granted=True, grant_id=grant_id, reason="approved") if grant_id is not None else encode_response(granted=False, reason=manager.last_denial_reason or "consent_or_storage_denied")
    if isinstance(request, NetworkIdentityTokenReadRequest):
        permission = NETWORK_IDENTITY_TOKEN_READ_PERMISSION
    elif isinstance(request, NetworkIdentityReadRequest):
        permission = NETWORK_IDENTITY_READ_PERMISSION
    else:
        return encode_response(granted=False, reason="unsupported_request")
    if not manager.authorize_collection(request.grant_id, permission=permission, kinds=request.kinds, interfaces=request.interfaces):
        return encode_response(granted=False, reason="grant_authorization_denied")
    if isinstance(request, NetworkIdentityTokenReadRequest) and secret_store is None:
        return encode_response(granted=False, reason="protected_secret_store_unavailable")
    identities = collector(kinds=request.kinds, interfaces=request.interfaces)
    if isinstance(request, NetworkIdentityReadRequest):
        return encode_identity_response(identities)
    try:
        namespace = _consumer_namespace(identity_provider.identify())
        vault = NetworkIdentityVault(secret_store)
        token_records = []
        for record in identities:
            item = {"interface": record["interface"]}
            if "ip" in record:
                item["ip"] = [vault.pseudonymize(namespace, "ip", value).token for value in record["ip"]]
            if "mac" in record:
                item["mac"] = vault.pseudonymize(namespace, "mac", record["mac"]).token
            token_records.append(item)
        return encode_identity_token_response(token_records)
    except Exception as exc:
        # The traceback contains source locations and exception types, but no
        # local-variable dump or collected IP/MAC values. Keep the IPC reason
        # machine-readable and never expose the exception message to the client.
        logger.exception("Network identity tokenization failed (%s)", type(exc).__name__)
        return encode_response(
            granted=False,
            reason=f"identity_tokenization_failed:{type(exc).__name__}",
        )
