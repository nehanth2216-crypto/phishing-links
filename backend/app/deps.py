"""FastAPI dependencies enforcing strict API-key vs. admin-session separation."""

from __future__ import annotations

from collections.abc import Generator
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AdminSession, AdminUser, ApiKey
from app.security import (
    ensure_utc,
    extract_key_prefix,
    hash_session_token,
    utc_now,
    verify_api_key_hash,
    verify_csrf_token,
)
from app.service import AppState


class ApiError(HTTPException):
    """HTTPException carrying a structured error code for the uniform error envelope."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, detail={"code": code, "message": message}, headers=headers)


@dataclass(frozen=True)
class AdminContext:
    user: AdminUser
    session: AdminSession


def get_app_state(request: Request) -> AppState:
    return request.app.state.plc_state


def get_db(request: Request) -> Generator[Session, None, None]:
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def get_client_ip(request: Request, state: AppState = Depends(get_app_state)) -> str:
    if state.settings.trust_proxy_headers:
        forwarded = request.headers.get("X-Forwarded-For", "").strip()
        if forwarded:
            return forwarded.split(",")[0].strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return "unknown"


def require_api_key(
    request: Request,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
) -> ApiKey:
    """Authenticate extension endpoints strictly via ``X-API-Key`` (ignores cookies)."""
    raw_key = request.headers.get("X-API-Key", "").strip()
    if not raw_key:
        raise ApiError(
            status.HTTP_401_UNAUTHORIZED,
            "missing_api_key",
            "An X-API-Key header is required for this endpoint.",
        )
    prefix = extract_key_prefix(raw_key)
    if prefix is None:
        raise ApiError(status.HTTP_401_UNAUTHORIZED, "invalid_api_key", "Invalid API key.")

    api_key = db.scalar(select(ApiKey).where(ApiKey.key_prefix == prefix))
    if (
        api_key is None
        or not api_key.is_active
        or api_key.revoked_at is not None
        or not verify_api_key_hash(raw_key, api_key.key_hash, state.settings.api_key_pepper)
    ):
        raise ApiError(status.HTTP_401_UNAUTHORIZED, "invalid_api_key", "Invalid or revoked API key.")

    api_key.last_used_at = utc_now()
    db.commit()
    return api_key


def require_admin_session(
    request: Request,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
) -> AdminContext:
    """Authenticate admin endpoints strictly via revocable session cookie (ignores API keys)."""
    raw_token = request.cookies.get(state.settings.session_cookie_name, "").strip()
    if not raw_token:
        raise ApiError(
            status.HTTP_401_UNAUTHORIZED,
            "admin_auth_required",
            "Admin sign-in is required.",
        )
    token_hash = hash_session_token(raw_token)
    session_row = db.scalar(select(AdminSession).where(AdminSession.token_hash == token_hash))
    now = utc_now()
    if session_row is None or session_row.revoked_at is not None or ensure_utc(session_row.expires_at) <= now:
        raise ApiError(
            status.HTTP_401_UNAUTHORIZED,
            "session_expired",
            "Admin session is invalid or expired.",
        )
    user = db.get(AdminUser, session_row.admin_user_id)
    if user is None or not user.is_active:
        raise ApiError(status.HTTP_401_UNAUTHORIZED, "user_disabled", "Admin account is disabled.")
    return AdminContext(user=user, session=session_row)


def require_admin_csrf(
    request: Request,
    ctx: AdminContext = Depends(require_admin_session),
) -> AdminContext:
    """Enforce ``X-CSRF-Token`` matching the active admin session on mutations."""
    provided = request.headers.get("X-CSRF-Token")
    if not verify_csrf_token(provided, ctx.session.csrf_token):
        raise ApiError(
            status.HTTP_403_FORBIDDEN,
            "csrf_failed",
            "Missing or invalid CSRF token.",
        )
    return ctx
