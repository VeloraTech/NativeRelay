"""Trusted consent orchestration and NativeRelay-owned local consent UI.

The presenter runs only inside the NativeRelay broker host. It is not a CLI
prompt and no requesting process can provide a presenter or approval value.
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


class TkConsentPresenter:
    """Modal NativeRelay-owned desktop consent window.

    The window is intentionally explicit, defaults to denial, and times out.
    It is an application-owned trusted surface, not an OS secure-desktop prompt:
    same-user malware capable of drawing windows can still attempt UI spoofing.
    """

    def __init__(self, *, timeout_seconds: int = 120) -> None:
        if type(timeout_seconds) is not int or not 10 <= timeout_seconds <= 300:
            raise ValueError("consent timeout must be between 10 and 300 seconds")
        self._timeout_seconds = timeout_seconds

    def preflight(self) -> None:
        """Fail before opening the broker listener if a desktop UI cannot start."""
        import tkinter as tk

        root = tk.Tk()
        root.withdraw()
        root.update_idletasks()
        root.destroy()

    def present(self, identity: ConsumerIdentity, request: NetworkIdentityRequest) -> bool:
        import tkinter as tk
        from tkinter import ttk

        decision = {"approved": False}
        root = tk.Tk()
        root.title("NativeRelay — Network Identity Permission")
        root.resizable(False, False)
        root.attributes("-topmost", True)
        root.protocol("WM_DELETE_WINDOW", root.destroy)

        outer = ttk.Frame(root, padding=20)
        outer.grid(sticky="nsew")
        ttk.Label(
            outer, text="Sensitive permission request",
            font=("TkDefaultFont", 14, "bold"),
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))
        ttk.Label(
            outer,
            text=("An application is asking NativeRelay to disclose raw network "
                  "identity information. Review the requester and scope carefully."),
            wraplength=480, justify="left",
        ).grid(row=1, column=0, sticky="w", pady=(0, 14))

        details = (
            ("Application", identity.executable),
            ("Application SHA-256", identity.executable_sha256),
            ("Process", f"PID {identity.pid} · {identity.process_instance}"),
            ("User / session", identity.user_id),
            ("Permission", request.permission),
            ("Identifier kinds", ", ".join(sorted(request.kinds))),
            ("Interfaces", ", ".join(sorted(request.interfaces)) or "All interfaces"),
            ("Duration", f"{request.ttl_seconds} seconds"),
            ("Use limit", "One use" if request.one_time else "Until expiry or revocation"),
        )
        panel = ttk.Frame(outer)
        panel.grid(row=2, column=0, sticky="ew")
        for index, (label, value) in enumerate(details):
            ttk.Label(panel, text=label, font=("TkDefaultFont", 9, "bold")).grid(
                row=index, column=0, sticky="nw", padx=(0, 14), pady=3
            )
            ttk.Label(panel, text=value, wraplength=350, justify="left").grid(
                row=index, column=1, sticky="w", pady=3
            )

        ttk.Label(
            outer, text="If you do not recognize this application, choose Deny.",
            wraplength=480,
        ).grid(row=3, column=0, sticky="w", pady=(14, 10))

        buttons = ttk.Frame(outer)
        buttons.grid(row=4, column=0, sticky="e")

        def deny() -> None:
            decision["approved"] = False
            try:
                root.destroy()
            except tk.TclError:
                pass

        def approve() -> None:
            decision["approved"] = True
            root.destroy()

        ttk.Button(buttons, text="Deny", command=deny).grid(row=0, column=0, padx=(0, 8))
        ttk.Button(buttons, text="Allow this request", command=approve).grid(row=0, column=1)
        root.bind("<Escape>", lambda _event: deny())
        root.bind("<Return>", lambda _event: deny())
        root.after(self._timeout_seconds * 1000, deny)
        root.update_idletasks()
        width, height = root.winfo_reqwidth(), root.winfo_reqheight()
        x = max(0, (root.winfo_screenwidth() - width) // 2)
        y = max(0, (root.winfo_screenheight() - height) // 2)
        root.geometry(f"+{x}+{y}")
        root.grab_set()
        root.focus_force()
        root.mainloop()
        return decision["approved"]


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
            # Re-resolve after the human delay. This detects exit/PID reuse while
            # the dialog was open and binds approval to the still-live peer.
            current_identity = self._identity_provider.identify()
            if current_identity != observed_identity or approved is not True:
                return ConsentDecision(False, current_identity, request)
            return ConsentDecision(True, current_identity, request)
        except Exception:
            return ConsentDecision(False, identity, request)
