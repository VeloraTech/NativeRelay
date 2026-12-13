"""Public, opt-in network identity privacy API.

Ordinary hardware profiles and event collection never expose raw network
identifiers. Consumers explicitly request access through the local broker or
use the pseudonym primitives. Broker servers, grant managers, consent
presenters and OS adapters remain internal implementation modules.
"""

from .client import (
    BrokerClientError,
    read_network_identity,
    request_network_identity_grant,
)
from .network_identity import (
    NETWORK_IDENTITY_READ_PERMISSION,
    NetworkIdentityToken,
    NetworkIdentityVault,
    SecretStore,
)

__all__ = [
    "NETWORK_IDENTITY_READ_PERMISSION",
    "NetworkIdentityToken",
    "NetworkIdentityVault",
    "SecretStore",
    "BrokerClientError",
    "request_network_identity_grant",
    "read_network_identity",
]
