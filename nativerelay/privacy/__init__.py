"""Privacy primitives for NativeRelay.

Network identity access is intentionally separate from ordinary hardware
collection. See :mod:`nativerelay.privacy.network_identity`.
"""

from .secret_store import (
    SecretStoreUnavailable,
    WindowsDPAPISecretStore,
    MacOSKeychainSecretStore,
    LinuxSecretServiceStore,
    create_platform_secret_store,
)
from .network_identity import (
    NETWORK_IDENTITY_READ_PERMISSION,
    NetworkIdentityToken,
    NetworkIdentityVault,
    SecretStore,
)
from .linux_peer_identity import LinuxPeerIdentityProvider, PeerIdentityError
from .linux_ipc import LinuxUnixBrokerServer, BrokerProtocolError
from .windows_ipc import WindowsNamedPipeBrokerServer, WindowsBrokerError
from .windows_peer_identity import WindowsNamedPipeIdentityProvider, WindowsPeerIdentityError
from .consent import ConsentPresenter, TkConsentPresenter, TrustedLocalConsentBroker
from .platform_consent import (
    PolkitConsentPresenter, WindowsSecureCredentialPresenter,
    PlatformConsentUnavailable, create_platform_consent_presenter,
)
from .client import BrokerClientError, request_network_identity_grant, read_network_identity
from .native_network_identity import (
    NetworkIdentityCollectionError, collect_network_identity,
)
from .protected_state import ProtectedGrantStateStore
from .grants import (
    AuditRecord,
    ConsumerIdentity,
    ConsentDecision,
    GrantManager,
    GrantStateStore,
    NetworkIdentityRequest,
    TrustedConsentBroker,
    ConsumerIdentityProvider,
)

__all__ = [
    "NETWORK_IDENTITY_READ_PERMISSION",
    "NetworkIdentityToken",
    "NetworkIdentityVault",
    "SecretStore",
    "SecretStoreUnavailable",
    "WindowsDPAPISecretStore",
    "MacOSKeychainSecretStore",
    "LinuxSecretServiceStore",
    "create_platform_secret_store",
    "AuditRecord",
    "ConsumerIdentity",
    "ConsentDecision",
    "GrantManager",
    "GrantStateStore",
    "NetworkIdentityRequest",
    "TrustedConsentBroker",
    "ConsumerIdentityProvider",
    "ConsentPresenter",
    "TrustedLocalConsentBroker",
    "ProtectedGrantStateStore",
    "LinuxPeerIdentityProvider",
    "PeerIdentityError",
    "LinuxUnixBrokerServer",
    "BrokerProtocolError",
    "WindowsNamedPipeIdentityProvider",
    "WindowsPeerIdentityError",
    "WindowsNamedPipeBrokerServer",
    "WindowsBrokerError",
]
