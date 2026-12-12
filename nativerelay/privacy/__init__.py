"""Privacy primitives for NativeRelay.

Network identity access is intentionally separate from ordinary hardware
collection. See :mod:`nativerelay.privacy.network_identity`.
"""

from .secret_store import (\n    SecretStoreUnavailable,\n    WindowsDPAPISecretStore,\n    MacOSKeychainSecretStore,\n    LinuxSecretServiceStore,\n    create_platform_secret_store,\n)\nfrom .network_identity import (
    NETWORK_IDENTITY_READ_PERMISSION,
    NetworkIdentityToken,
    NetworkIdentityVault,
    SecretStore,
)

__all__ = [
    "NETWORK_IDENTITY_READ_PERMISSION",
    "NetworkIdentityToken",
    "NetworkIdentityVault",
    "SecretStore",\n    "SecretStoreUnavailable",\n    "WindowsDPAPISecretStore",\n    "MacOSKeychainSecretStore",\n    "LinuxSecretServiceStore",\n    "create_platform_secret_store",
]
