"""OS-backed secret storage for NativeRelay.

Windows uses DPAPI CurrentUser-protected blobs. macOS uses login Keychain.
Linux uses Secret Service through secret-tool. Missing/locked facilities fail
closed; there is no plaintext or in-memory production fallback.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import os
import platform
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Callable


class SecretStoreUnavailable(RuntimeError):
    """The operating system's protected secret facility is unavailable."""


class _ProcessLock:
    """Per-user inter-process lock for atomic get-or-create."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._file = None

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(self.path.parent, 0o700)
        self._file = self.path.open("a+b")
        self._file.seek(0, os.SEEK_END)
        if self._file.tell() == 0:
            self._file.write(b"0")
            self._file.flush()
        if os.name == "nt":
            import msvcrt
            self._file.seek(0)
            msvcrt.locking(self._file.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(self._file.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb):
        if self._file is None:
            return
        try:
            if os.name == "nt":
                import msvcrt
                self._file.seek(0)
                msvcrt.locking(self._file.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._file.fileno(), fcntl.LOCK_UN)
        finally:
            self._file.close()


class _BaseSecretStore:
    def __init__(self, service: str = "NativeRelay") -> None:
        self.service = service
        self._thread_lock = threading.RLock()
        self._lock_path = _lock_directory() / "secret-store.lock"

    @staticmethod
    def _validate_name(name: str) -> str:
        if not isinstance(name, str) or not name or len(name) > 512:
            raise ValueError("secret name must be non-empty and at most 512 characters")
        if any(ord(ch) < 32 for ch in name):
            raise ValueError("secret name contains control characters")
        return name

    def get_or_create_secret(self, name: str, factory: Callable[[], bytes]) -> bytes:
        name = self._validate_name(name)
        with self._thread_lock, _ProcessLock(self._lock_path):
            existing = self.get_secret(name)
            if existing is not None:
                return existing
            value = factory()
            if not isinstance(value, bytes) or not value:
                raise ValueError("secret factory must return non-empty bytes")
            self.set_secret(name, value)
            persisted = self.get_secret(name)
            if persisted != value:
                raise SecretStoreUnavailable("OS secret store did not persist the requested secret")
            return persisted

    def set_secret(self, name: str, value: bytes) -> None:
        raise NotImplementedError


class WindowsDPAPISecretStore(_BaseSecretStore):
    """DPAPI CurrentUser protection with encrypted blobs in LocalAppData."""

    def __init__(self, service: str = "NativeRelay") -> None:
        if os.name != "nt":
            raise SecretStoreUnavailable("DPAPI storage is available only on Windows")
        super().__init__(service)
        root = os.environ.get("LOCALAPPDATA")
        if not root:
            raise SecretStoreUnavailable("LOCALAPPDATA is unavailable")
        self._directory = Path(root) / "NativeRelay" / "secrets"
        self._directory.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _protect(data: bytes) -> bytes:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        source_buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        source = DATA_BLOB(len(data), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_ubyte)))
        output = DATA_BLOB()
        if not ctypes.windll.crypt32.CryptProtectData(
            ctypes.byref(source), "NativeRelay secret", None, None, None, 0x1, ctypes.byref(output)
        ):
            raise SecretStoreUnavailable("Windows DPAPI could not protect the secret")
        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(output.pbData)

    @staticmethod
    def _unprotect(data: bytes) -> bytes:
        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", ctypes.c_ulong), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]

        source_buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
        source = DATA_BLOB(len(data), ctypes.cast(source_buffer, ctypes.POINTER(ctypes.c_ubyte)))
        output = DATA_BLOB()
        if not ctypes.windll.crypt32.CryptUnprotectData(
            ctypes.byref(source), None, None, None, None, 0, ctypes.byref(output)
        ):
            raise SecretStoreUnavailable("Windows DPAPI could not unprotect the secret")
        try:
            return ctypes.string_at(output.pbData, output.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(output.pbData)

    def _path(self, name: str) -> Path:
        digest = hashlib.sha256((self.service + "|" + name).encode("utf-8")).hexdigest()
        return self._directory / (digest + ".dpapi")

    def get_secret(self, name: str) -> bytes | None:
        try:
            encrypted = self._path(self._validate_name(name)).read_bytes()
        except FileNotFoundError:
            return None
        return self._unprotect(encrypted)

    def set_secret(self, name: str, value: bytes) -> None:
        path = self._path(self._validate_name(name))
        encrypted = self._protect(value)
        fd, temporary = tempfile.mkstemp(prefix=".secret-", dir=str(self._directory))
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encrypted)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


class MacOSKeychainSecretStore(_BaseSecretStore):
    """macOS login Keychain backend using the system security utility."""

    def __init__(self, service: str = "NativeRelay") -> None:
        if platform.system() != "Darwin" or not shutil.which("security"):
            raise SecretStoreUnavailable("macOS Keychain utility is unavailable")
        super().__init__(service)

    def get_secret(self, name: str) -> bytes | None:
        result = subprocess.run(
            ["security", "find-generic-password", "-s", self.service, "-a", self._validate_name(name), "-w"],
            capture_output=True, check=False,
        )
        if result.returncode:
            error = result.stderr.lower()
            if b"could not be found" in error or b"item not found" in error:
                return None
            raise SecretStoreUnavailable("macOS Keychain lookup failed or access was denied")
        try:
            return base64.b64decode(result.stdout.strip(), validate=True)
        except ValueError:
            raise SecretStoreUnavailable("macOS Keychain returned an invalid secret") from None

    def set_secret(self, name: str, value: bytes) -> None:
        encoded = base64.b64encode(value).decode("ascii")
        result = subprocess.run(
            ["security", "add-generic-password", "-U", "-s", self.service,
             "-a", self._validate_name(name), "-w", encoded],
            capture_output=True, check=False,
        )
        if result.returncode:
            raise SecretStoreUnavailable("macOS Keychain could not store the secret")


class LinuxSecretServiceStore(_BaseSecretStore):
    """Linux Secret Service backend using libsecret's secret-tool utility."""

    def __init__(self, service: str = "NativeRelay") -> None:
        if platform.system() != "Linux" or not shutil.which("secret-tool"):
            raise SecretStoreUnavailable("Linux Secret Service unavailable; install libsecret-tools")
        super().__init__(service)

    def get_secret(self, name: str) -> bytes | None:
        result = subprocess.run(
            ["secret-tool", "lookup", "service", self.service, "key", self._validate_name(name)],
            capture_output=True, check=False,
        )
        if result.returncode:
            error = result.stderr.lower()
            if b"no such" in error or b"not found" in error or not error.strip():
                return None
            raise SecretStoreUnavailable("Linux Secret Service lookup failed or is locked")
        try:
            return base64.b64decode(result.stdout.strip(), validate=True)
        except ValueError:
            raise SecretStoreUnavailable("Linux Secret Service returned an invalid secret") from None

    def set_secret(self, name: str, value: bytes) -> None:
        result = subprocess.run(
            ["secret-tool", "store", "--label=NativeRelay protected secret",
             "service", self.service, "key", self._validate_name(name)],
            input=base64.b64encode(value) + b"\n", capture_output=True, check=False,
        )
        if result.returncode:
            raise SecretStoreUnavailable("Linux Secret Service could not store the secret")


def _lock_directory() -> Path:
    if os.name == "nt":
        root = os.environ.get("LOCALAPPDATA")
        if not root:
            raise SecretStoreUnavailable("LOCALAPPDATA is unavailable")
        return Path(root) / "NativeRelay" / "locks"
    if platform.system() == "Darwin":
        return Path.home() / "Library" / "Caches" / "NativeRelay" / "locks"
    root = os.environ.get("XDG_RUNTIME_DIR") or os.environ.get("XDG_CONFIG_HOME")
    if root:
        return Path(root) / "nativerelay" / "locks"
    return Path.home() / ".config" / "nativerelay" / "locks"


def create_platform_secret_store() -> _BaseSecretStore:
    """Create the current OS backend without falling back to plaintext."""
    system = platform.system()
    if system == "Windows":
        return WindowsDPAPISecretStore()
    if system == "Darwin":
        return MacOSKeychainSecretStore()
    if system == "Linux":
        return LinuxSecretServiceStore()
    raise SecretStoreUnavailable("no protected secret-store backend for this platform")
