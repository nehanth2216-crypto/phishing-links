"""Internal-only client for the optional isolated sandbox worker.

CRITICAL INVARIANT: This module talks exclusively to ``settings.sandbox_url``
(the isolated Docker worker). It NEVER fetches user-submitted URLs directly.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from app.config import Settings


@dataclass(frozen=True)
class SandboxResult:
    status: str  # disabled | unavailable | timeout | blocked_ssrf | ok
    signals_applied: bool = False
    redirect_count: int = 0
    cross_domain_redirect: bool = False
    has_password_input: bool = False
    external_form_action: bool = False
    final_host: str | None = None
    page_title: str | None = None
    detail: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "signals_applied": self.signals_applied,
        }

    def to_admin_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "signals_applied": self.signals_applied,
            "redirect_count": self.redirect_count,
            "cross_domain_redirect": self.cross_domain_redirect,
            "has_password_input": self.has_password_input,
            "external_form_action": self.external_form_action,
            "final_host": self.final_host,
            "page_title": self.page_title,
            "detail": self.detail,
        }


class SandboxClient:
    """Thin client calling only the internal sandbox container API."""

    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self._enabled = settings.enable_sandbox_fetch
        self._base_url = settings.sandbox_url.rstrip("/")
        self._token = settings.sandbox_internal_token
        self._timeout = settings.sandbox_timeout_seconds
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._token:
            headers["X-Sandbox-Token"] = self._token
        return headers

    def inspect_url(self, normalized_url: str) -> SandboxResult:
        if not self._enabled:
            return SandboxResult(status="disabled")

        try:
            with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
                resp = client.post(
                    f"{self._base_url}/inspect",
                    json={"url": normalized_url},
                    headers=self._headers(),
                )
        except httpx.TimeoutException:
            return SandboxResult(status="timeout", detail="Sandbox worker timed out.")
        except httpx.HTTPError:
            return SandboxResult(status="unavailable", detail="Sandbox worker unreachable.")

        if resp.status_code == 403:
            return SandboxResult(status="blocked_ssrf", detail="Target blocked by sandbox SSRF policy.")
        if resp.status_code != 200:
            return SandboxResult(status="unavailable", detail=f"Sandbox returned HTTP {resp.status_code}.")

        try:
            data = resp.json()
        except ValueError:
            return SandboxResult(status="unavailable", detail="Sandbox returned invalid JSON.")

        status = str(data.get("status", "ok"))
        if status == "blocked_ssrf":
            return SandboxResult(status="blocked_ssrf", detail=str(data.get("detail", "Blocked by SSRF policy.")))
        if status != "ok":
            return SandboxResult(status="unavailable", detail=str(data.get("detail", status)))

        return SandboxResult(
            status="ok",
            signals_applied=True,
            redirect_count=int(data.get("redirect_count", 0)),
            cross_domain_redirect=bool(data.get("cross_domain_redirect", False)),
            has_password_input=bool(data.get("has_password_input", False)),
            external_form_action=bool(data.get("external_form_action", False)),
            final_host=data.get("final_host"),
            page_title=(str(data["page_title"])[:160] if data.get("page_title") else None),
        )

    def probe_health(self) -> dict[str, Any]:
        if not self._enabled:
            return {"enabled": False, "status": "disabled"}
        try:
            with httpx.Client(timeout=2.5, transport=self._transport) as client:
                resp = client.get(f"{self._base_url}/health", headers=self._headers())
            if resp.status_code == 200:
                return {"enabled": True, "status": "ok"}
            return {"enabled": True, "status": "unavailable"}
        except httpx.HTTPError:
            return {"enabled": True, "status": "unavailable"}
