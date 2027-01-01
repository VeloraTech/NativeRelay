"""OS-authenticated consent adapters for sensitive network identity access.

Linux delegates authentication UI and decision to the active Polkit agent.
Windows requests credential re-authentication on the Windows secure desktop.
No Python-drawn window is used as an authorization signal.
"""
from __future__ import annotations

import ctypes
import os
import shutil
import subprocess
import sys
from ctypes import wintypes

from .grants import ConsumerIdentity, NetworkIdentityRequest
from .network_identity import NETWORK_IDENTITY_READ_PERMISSION, NETWORK_IDENTITY_TOKEN_READ_PERMISSION

POLKIT_ACTION_ID = "org.nativerelay.network-identity.read"
POLKIT_TOKEN_ACTION_ID = "org.nativerelay.network-identity.token.read"
POLKIT_POLICY_PATH = "packaging/polkit/org.nativerelay.network-identity.read.policy"
POLKIT_TOKEN_POLICY_PATH = "packaging/polkit/org.nativerelay.network-identity.token.read.policy"


class PlatformConsentUnavailable(RuntimeError):
    """The OS authentication facility is unavailable or could not be trusted."""


class PolkitConsentPresenter:
    """Use the active system Polkit authentication agent; never draw our own UI."""

    def __init__(self, *, timeout_seconds: int = 120, pkcheck_path: str | None = None, policy_path: str = "/usr/share/polkit-1/actions/org.nativerelay.network-identity.read.policy", token_policy_path: str = "/usr/share/polkit-1/actions/org.nativerelay.network-identity.token.read.policy"):
        if sys.platform != "linux":
            raise OSError("Polkit consent is available only on Linux")
        if type(timeout_seconds) is not int or not 10 <= timeout_seconds <= 300:
            raise ValueError("timeout_seconds must be between 10 and 300")
        self.timeout_seconds = timeout_seconds
        self.pkcheck_path = pkcheck_path or shutil.which("pkcheck")
        self.policy_path = policy_path
        self.token_policy_path = token_policy_path
        if not self.pkcheck_path or not os.path.isabs(self.pkcheck_path):
            raise PlatformConsentUnavailable("pkcheck is unavailable")

    def preflight(self) -> None:
        for path, action_id in (
            (self.policy_path, POLKIT_ACTION_ID),
            (self.token_policy_path, POLKIT_TOKEN_ACTION_ID),
        ):
            try:
                with open(path, "r", encoding="utf-8") as policy_file:
                    policy = policy_file.read()
            except OSError as exc:
                raise PlatformConsentUnavailable("NativeRelay token and raw Polkit policies must both be installed") from exc
            if action_id not in policy or "<allow_active>auth_self</allow_active>" not in policy:
                raise PlatformConsentUnavailable("NativeRelay Polkit policy is invalid or too permissive")
        # pkcheck can exist and polkitd can be healthy while there is no
        # interactive logind session capable of receiving an auth_self prompt.
        # Refuse broker startup in that state instead of presenting a misleading
        # "consent denied" result later in the request lifecycle.
        loginctl = shutil.which("loginctl")
        if not loginctl:
            raise PlatformConsentUnavailable("systemd-logind is required for interactive Polkit consent")
        sessions = subprocess.run(
            [loginctl, "list-sessions", "--no-legend"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, timeout=5, check=False, env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        active_session = False
        if sessions.returncode == 0:
            for line in sessions.stdout.splitlines():
                fields = line.split()
                if not fields:
                    continue
                details = subprocess.run(
                    [loginctl, "show-session", fields[0], "-p", "User", "-p", "Active", "-p", "State", "--value"],
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    text=True, timeout=5, check=False, env={"PATH": "/usr/bin:/bin", "LANG": "C"},
                )
                values = details.stdout.splitlines()
                if details.returncode == 0 and len(values) >= 3:
                    if values[0] == str(os.getuid()) and values[1] == "yes" and values[2] == "active":
                        active_session = True
                        break
        if not active_session:
            raise PlatformConsentUnavailable(
                "no active logind desktop session is available for Polkit auth_self consent"
            )
        result = subprocess.run(
            [self.pkcheck_path, "--version"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, timeout=5, check=False,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},
        )
        if result.returncode != 0:
            raise PlatformConsentUnavailable("Polkit client preflight failed")

    def present(self, identity: ConsumerIdentity, request: NetworkIdentityRequest) -> bool:
        if not sys.platform.startswith("linux"):
            return False
        if identity.pid <= 0 or not identity.user_id.startswith("uid:"):
            return False
        try:
            if int(identity.user_id.removeprefix("uid:")) != os.getuid():
                return False
        except (ValueError, AttributeError):
            return False
        # Token access and raw disclosure are distinct OS authorization actions.
        # Polkit obtains the process subject from the kernel, not from a UI value.
        # The active desktop's registered Polkit agent renders the authentication UI.
        action_id = {
            NETWORK_IDENTITY_TOKEN_READ_PERMISSION: POLKIT_TOKEN_ACTION_ID,
            NETWORK_IDENTITY_READ_PERMISSION: POLKIT_ACTION_ID,
        }.get(request.permission)
        if action_id is None:
            return False
        command = [
            self.pkcheck_path,
            "--action-id", action_id,
            "--process", str(identity.pid),
            "--detail", "application=" + identity.executable,
            "--detail", "sha256=" + identity.executable_sha256,
            "--detail", "process_instance=" + identity.process_instance,
            "--detail", "user_session=" + identity.user_id,
            "--detail", "permission=" + request.permission,
            "--detail", "kinds=" + ",".join(sorted(request.kinds)),
            "--detail", "interfaces=" + (",".join(sorted(request.interfaces)) or "all"),
            "--detail", "ttl_seconds=" + str(request.ttl_seconds),
            "--detail", "one_time=" + str(request.one_time).lower(),
            "--allow-user-interaction",
        ]
        try:
            result = subprocess.run(
                command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=self.timeout_seconds,
                check=False, env={"PATH": "/usr/bin:/bin", "LANG": "C"},
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0


class _CREDUI_INFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hwndParent", wintypes.HWND),
        ("pszMessageText", wintypes.LPCWSTR),
        ("pszCaptionText", wintypes.LPCWSTR),
        ("hbmBanner", wintypes.HBITMAP),
    ]


def _configure_credential_buffer_free(ole32):
    """Bind the COM allocator used for CredUI output authentication buffers."""
    free = ole32.CoTaskMemFree
    free.argtypes = [wintypes.LPVOID]
    free.restype = None
    return free


def _get_current_windows_username() -> str:
    """Return the current account as DOMAIN\\user when Windows can resolve it."""
    try:
        secur32 = ctypes.WinDLL("secur32.dll", use_last_error=True)
        get_username = secur32.GetUserNameExW
        get_username.argtypes = [
            ctypes.c_int, wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
        ]
        get_username.restype = ctypes.c_ubyte
        # NameSamCompatible produces a form accepted by Windows credential APIs.
        buffer = ctypes.create_unicode_buffer(512)
        size = wintypes.ULONG(len(buffer))
        if get_username(2, buffer, ctypes.byref(size)) and buffer.value:
            return buffer.value
    except (AttributeError, OSError):
        pass

    # A local fallback is useful on unusual/domain-disconnected configurations.
    try:
        advapi = ctypes.WinDLL("advapi32.dll", use_last_error=True)
        get_user = advapi.GetUserNameW
        get_user.argtypes = [wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
        get_user.restype = wintypes.BOOL
        fallback = ctypes.create_unicode_buffer(256)
        fallback_size = wintypes.DWORD(len(fallback))
        if get_user(fallback, ctypes.byref(fallback_size)) and fallback.value:
            return fallback.value
    except (AttributeError, OSError):
        pass
    return ""


def _pack_username_for_credential_prompt(credui, username: str):
    """Create a temporary CredUI input blob that prefills only the account name."""
    if not username:
        return None
    try:
        pack = credui.CredPackAuthenticationBufferW
        pack.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.LPVOID, ctypes.POINTER(wintypes.DWORD),
        ]
        pack.restype = wintypes.BOOL
        size = wintypes.DWORD(0)
        ctypes.set_last_error(0)
        if pack(0, username, "", None, ctypes.byref(size)) or not size.value:
            return None
        if ctypes.get_last_error() not in (122, 234):  # insufficient buffer / more data
            return None
        packed = ctypes.create_string_buffer(size.value)
        if not pack(0, username, "", packed, ctypes.byref(size)):
            ctypes.memset(ctypes.addressof(packed), 0, ctypes.sizeof(packed))
            return None
        return packed
    except (AttributeError, OSError):
        return None


def _resolve_windows_logon_account(username: str, domain: str) -> tuple[str, str]:
    """Normalize CredUI account fields for LogonUserW.

    CredUI may return DOMAIN\\user as a single username with an empty domain.
    For a local SAM account with no explicit domain, LogonUserW must be given
    the local computer domain ('.') rather than the caller's default domain.
    """
    username = username or ""
    domain = domain or ""
    if not domain and "\\" in username:
        domain, username = username.split("\\", 1)
    if not domain:
        domain = "."
    return username, domain


class WindowsSecureCredentialPresenter:
    """Re-authenticate the current Windows account using the OS secure prompt.

    CREDUIWIN_SECURE_PROMPT requests that Windows display the credential dialog
    on the secure desktop. Credentials are used only for LogonUser verification,
    then the returned authentication buffer is zeroed and freed.
    """

    # CREDUIWIN_GENERIC cannot be combined with CREDUIWIN_SECURE_PROMPT.
    CREDUIWIN_SECURE_PROMPT = 0x00001000
    LOGON32_LOGON_INTERACTIVE = 2
    LOGON32_PROVIDER_DEFAULT = 0
    TOKEN_QUERY = 0x0008
    TOKEN_USER_CLASS = 1

    def __init__(self):
        if sys.platform != "win32":
            raise OSError("Windows secure credential consent is available only on Windows")

    def preflight(self) -> None:
        # Refuse service/session-0 execution: this broker must own an interactive desktop.
        ctypes.WinDLL("credui.dll", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        kernel.GetCurrentProcessId.argtypes = []
        kernel.GetCurrentProcessId.restype = wintypes.DWORD
        kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel.ProcessIdToSessionId.restype = wintypes.BOOL
        session = wintypes.DWORD()
        if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(), ctypes.byref(session)) or session.value == 0:
            raise PlatformConsentUnavailable("NativeRelay broker must run in an interactive Windows session")
        ctypes.WinDLL("advapi32.dll", use_last_error=True)

    def present(self, identity: ConsumerIdentity, request: NetworkIdentityRequest) -> bool:
        if not identity.user_id.startswith("sid:") or "/session:" not in identity.user_id:
            raise PlatformConsentUnavailable("caller identity is missing its authenticated Windows SID/session; credential prompt was not launched")
        credui = ctypes.WinDLL("credui.dll", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32.dll", use_last_error=True)
        ole32 = ctypes.WinDLL("ole32.dll", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True)

        prompt = credui.CredUIPromptForWindowsCredentialsW
        prompt.argtypes = [
            ctypes.POINTER(_CREDUI_INFO), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
            wintypes.LPVOID, wintypes.ULONG, ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.ULONG), ctypes.POINTER(wintypes.BOOL), wintypes.DWORD,
        ]
        prompt.restype = wintypes.DWORD
        unpack = credui.CredUnPackAuthenticationBufferW
        unpack.argtypes = [
            wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
            wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
            wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
            wintypes.LPWSTR, ctypes.POINTER(wintypes.ULONG),
        ]
        unpack.restype = wintypes.BOOL
        free = _configure_credential_buffer_free(ole32)
        advapi.LogonUserW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi.LogonUserW.restype = wintypes.BOOL
        advapi.GetTokenInformation.argtypes = [
            wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        advapi.GetTokenInformation.restype = wintypes.BOOL
        advapi.ConvertSidToStringSidW.argtypes = [
            wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR),
        ]
        advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        kernel.GetCurrentProcessId.argtypes = []
        kernel.GetCurrentProcessId.restype = wintypes.DWORD
        kernel.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel.ProcessIdToSessionId.restype = wintypes.BOOL
        kernel.LocalFree.argtypes = [wintypes.HLOCAL]
        kernel.LocalFree.restype = wintypes.HLOCAL

        kinds = ", ".join(sorted(request.kinds))
        interfaces = ", ".join(sorted(request.interfaces)) or "all interfaces"
        access_level = (
            "Pseudonymous network identity tokens (raw addresses are not disclosed)"
            if request.permission == NETWORK_IDENTITY_TOKEN_READ_PERMISSION
            else "Raw IP/MAC address disclosure"
        )
        message = (
            "NativeRelay requires Windows account verification before granting "
            "network identity access.\n\n"
            f"Application: {identity.executable}\n"
            f"SHA-256: {identity.executable_sha256}\n"
            f"Process: PID {identity.pid} ({identity.process_instance})\n"
            f"User/session: {identity.user_id}\n"
            f"Access level: {access_level}\n"
            f"Permission: {request.permission}\n"
            f"Data: {kinds}\nInterfaces: {interfaces}\n"
            f"Duration: {request.ttl_seconds} seconds\n"
            f"Use: {'one read' if request.one_time else 'until expiry or revocation'}\n\n"
            "The current Windows account name is prefilled when available; you may edit it. "
            "Enter the account password to approve. If this account has no password, leave "
            "the password blank and submit. Windows Hello PIN and biometric verification "
            "are not supported by this NativeRelay release. Credentials are never saved."
        )
        info = _CREDUI_INFO(
            ctypes.sizeof(_CREDUI_INFO), None, message,
            "NativeRelay — Verify your identity", None,
        )
        auth_package = wintypes.DWORD()
        auth_buffer = wintypes.LPVOID()
        auth_size = wintypes.ULONG()
        save = wintypes.BOOL(False)
        # A packed username with an empty password prefills the account field
        # without supplying or persisting a secret. If Windows cannot resolve the
        # current account, keep the prompt usable for manual username entry.
        prefilled_username = _get_current_windows_username()
        input_buffer = _pack_username_for_credential_prompt(credui, prefilled_username)
        try:
            status = prompt(
                ctypes.byref(info), 0, ctypes.byref(auth_package),
                ctypes.cast(input_buffer, wintypes.LPVOID) if input_buffer is not None else None,
                ctypes.sizeof(input_buffer) if input_buffer is not None else 0,
                ctypes.byref(auth_buffer), ctypes.byref(auth_size), ctypes.byref(save),
                self.CREDUIWIN_SECURE_PROMPT,
            )
        finally:
            if input_buffer is not None:
                ctypes.memset(ctypes.addressof(input_buffer), 0, ctypes.sizeof(input_buffer))
        if status != 0:
            if status == 1223:  # ERROR_CANCELLED: the user explicitly dismissed the prompt.
                return False
            raise PlatformConsentUnavailable(f"Windows credential prompt failed before authentication (CredUI status {status})")
        if not auth_buffer:
            raise PlatformConsentUnavailable("Windows credential prompt returned no authentication buffer")

        token = wintypes.HANDLE()
        sid_ptr = wintypes.LPWSTR()
        password_buffer = None
        try:
            user_len = wintypes.ULONG(256)
            domain_len = wintypes.ULONG(256)
            password_len = wintypes.ULONG(1024)
            username = ctypes.create_unicode_buffer(user_len.value)
            domain = ctypes.create_unicode_buffer(domain_len.value)
            password_buffer = ctypes.create_unicode_buffer(password_len.value)
            ok = unpack(
                0, auth_buffer, auth_size.value,
                username, ctypes.byref(user_len),
                domain, ctypes.byref(domain_len),
                password_buffer, ctypes.byref(password_len),
            )
            if not ok:
                raise PlatformConsentUnavailable(
                    "Windows could not read the selected credential type. Use the Password option; "
                    "Windows Hello PIN and biometric sign-in are not supported yet."
                )
            logon_username, logon_domain = _resolve_windows_logon_account(
                username.value, domain.value
            )
            if not logon_username:
                raise PlatformConsentUnavailable("Windows returned an empty account name")
            if not advapi.LogonUserW(
                logon_username, logon_domain, ctypes.cast(password_buffer, wintypes.LPCWSTR),
                self.LOGON32_LOGON_INTERACTIVE, self.LOGON32_PROVIDER_DEFAULT,
                ctypes.byref(token),
            ):
                error = ctypes.get_last_error()
                if error == 1326:  # ERROR_LOGON_FAILURE
                    raise PlatformConsentUnavailable(
                        "Windows did not accept these account credentials. Check the username/password; "
                        "for an account without a password, submit with the password field blank. "
                        "Windows Hello PIN is not supported yet."
                    )
                raise PlatformConsentUnavailable(f"Windows account authentication failed (Windows error {error})")

            required = wintypes.DWORD()
            advapi.GetTokenInformation(token, self.TOKEN_USER_CLASS, None, 0, ctypes.byref(required))
            if not required.value:
                return False
            token_data = ctypes.create_string_buffer(required.value)
            if not advapi.GetTokenInformation(
                token, self.TOKEN_USER_CLASS, token_data, required.value, ctypes.byref(required)
            ):
                return False
            sid = ctypes.cast(token_data, ctypes.POINTER(ctypes.c_void_p))[0]
            if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_ptr)):
                return False
            authenticated_sid = ctypes.wstring_at(sid_ptr)
            if identity.user_id.split("/session:", 1)[0] != f"sid:{authenticated_sid}":
                return False
            broker_session = wintypes.DWORD()
            if not kernel.ProcessIdToSessionId(kernel.GetCurrentProcessId(), ctypes.byref(broker_session)):
                return False
            requested_session = identity.user_id.split("/session:", 1)[1]
            return requested_session.isdigit() and int(requested_session) == broker_session.value
        finally:
            if password_buffer is not None:
                ctypes.memset(password_buffer, 0, ctypes.sizeof(password_buffer))
            if token.value:
                kernel.CloseHandle(token)
            if sid_ptr.value:
                kernel.LocalFree(ctypes.cast(sid_ptr, wintypes.HLOCAL))
            if auth_buffer:
                # CredUIPromptForWindowsCredentials allocates this buffer with
                # the COM task allocator; clear it before releasing it.
                ctypes.memset(auth_buffer, 0, auth_size.value)
                free(auth_buffer)



class _AUTHORIZATION_ITEM(ctypes.Structure):
    _fields_ = [("name", ctypes.c_char_p), ("valueLength", ctypes.c_uint32),
                ("value", ctypes.c_void_p), ("flags", ctypes.c_uint32)]


class _AUTHORIZATION_RIGHTS(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32), ("items", ctypes.POINTER(_AUTHORIZATION_ITEM))]


class MacOSAuthorizationConsentPresenter:
    """Use Apple's Security Agent for admin authentication; never handle passwords."""
    _RIGHT = b"system.privilege.admin"

    def __init__(self):
        if sys.platform != "darwin":
            raise OSError("macOS consent is available only on macOS")
        self._security = None

    def _load(self):
        if self._security is None:
            try:
                lib = ctypes.CDLL("/System/Library/Frameworks/Security.framework/Security")
                lib.AuthorizationCreate.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                    ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
                lib.AuthorizationCreate.restype = ctypes.c_int32
                lib.AuthorizationCopyRights.argtypes = [ctypes.c_void_p,
                    ctypes.POINTER(_AUTHORIZATION_RIGHTS), ctypes.POINTER(_AUTHORIZATION_RIGHTS),
                    ctypes.c_uint32, ctypes.c_void_p]
                lib.AuthorizationCopyRights.restype = ctypes.c_int32
                lib.AuthorizationFree.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                lib.AuthorizationFree.restype = ctypes.c_int32
                self._security = lib
            except (AttributeError, OSError) as exc:
                raise PlatformConsentUnavailable("macOS Authorization Services is unavailable") from exc
        return self._security

    def preflight(self):
        self._load()

    def present(self, identity: ConsumerIdentity, request: NetworkIdentityRequest) -> bool:
        if sys.platform != "darwin" or identity.pid <= 0 or not identity.user_id.startswith("uid:"):
            return False
        try:
            if int(identity.user_id.removeprefix("uid:")) != os.getuid():
                return False
        except (ValueError, AttributeError):
            return False
        if request.permission == NETWORK_IDENTITY_TOKEN_READ_PERMISSION:
            level = "pseudonymous network identity tokens"
        elif request.permission == NETWORK_IDENTITY_READ_PERMISSION:
            level = "raw IP/MAC address disclosure"
        else:
            return False
        prompt = (f"NativeRelay needs administrator authorization to grant {level} "
                  f"to {identity.executable}. Data: {', '.join(sorted(request.kinds))}; "
                  f"interfaces: {', '.join(sorted(request.interfaces)) or 'all'}; "
                  f"duration: {request.ttl_seconds} seconds.").encode("utf-8")
        prompt_buf = ctypes.create_string_buffer(prompt)
        prompt_item = _AUTHORIZATION_ITEM(b"prompt", len(prompt),
            ctypes.cast(prompt_buf, ctypes.c_void_p), 0)
        env = _AUTHORIZATION_RIGHTS(1, ctypes.pointer(prompt_item))
        right_item = _AUTHORIZATION_ITEM(self._RIGHT, 0, None, 0)
        rights = _AUTHORIZATION_RIGHTS(1, ctypes.pointer(right_item))
        lib = self._load()
        auth = ctypes.c_void_p()
        status = lib.AuthorizationCreate(None, None, 0, ctypes.byref(auth))
        if status != 0 or not auth.value:
            raise PlatformConsentUnavailable(f"AuthorizationCreate failed ({status})")
        try:
            # InteractionAllowed | ExtendRights | DestroyRights
            status = lib.AuthorizationCopyRights(auth, ctypes.byref(rights),
                ctypes.byref(env), 0x1 | 0x2 | 0x4, None)
            return status == 0
        finally:
            lib.AuthorizationFree(auth, 0)



def create_platform_consent_presenter():
    system = sys.platform
    if system == "win32":
        return WindowsSecureCredentialPresenter()
    if system.startswith("linux"):
        return PolkitConsentPresenter()
    if system == "darwin":
        return MacOSAuthorizationConsentPresenter()
    raise PlatformConsentUnavailable("platform-authenticated consent is not supported on this OS")
