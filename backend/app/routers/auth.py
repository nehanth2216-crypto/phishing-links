"""Admin authentication routes (Argon2id + revocable hashed server-side sessions + CSRF)."""

from __future__ import annotations

from datetime import timedelta
import secrets

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import (
    AdminContext,
    ApiError,
    get_app_state,
    get_client_ip,
    get_db,
    require_admin_csrf,
)
from app.models import AdminSession, AdminUser
from app.schemas import AdminUserDTO, AuthMeResponse, LoginRequest
from app.security import (
    ensure_utc,
    generate_csrf_token,
    generate_session_token,
    hash_password,
    hash_session_token,
    record_audit_log,
    utc_now,
    verify_password,
)
from app.service import AppState

router = APIRouter(prefix="/api/v1/admin/auth", tags=["admin-auth"])
_LOOPBACK_IPS = frozenset({"127.0.0.1", "::1", "testclient"})

# Dummy Argon2id hash to reduce timing side-channels on unknown usernames.
_DUMMY_HASH = hash_password("dummy-non-login-password-padding")


def _user_dto(user: AdminUser) -> AdminUserDTO:
    return AdminUserDTO(
        id=user.id,
        username=user.username,
        email=user.email,
        role=user.role,
        last_login_at=user.last_login_at,
    )


@router.post("/login", response_model=AuthMeResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    client_ip: str = Depends(get_client_ip),
) -> AuthMeResponse:
    allowed, retry_after = state.login_limiter.check(
        f"login:{client_ip}", state.settings.login_rate_limit_per_ip_per_min
    )
    if not allowed:
        raise ApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many login attempts. Please wait and try again.",
            headers={"Retry-After": str(retry_after)},
        )

    username = payload.username.strip().lower()
    user = db.scalar(select(AdminUser).where(AdminUser.username == username))
    now = utc_now()

    if user is None:
        verify_password(payload.password, _DUMMY_HASH)
        record_audit_log(
            db,
            action="auth.login_failed",
            target_type="admin_user",
            admin_username=username,
            details={"reason": "unknown_user"},
            ip_address=client_ip,
        )
        db.commit()
        raise ApiError(status.HTTP_401_UNAUTHORIZED, "invalid_credentials", "Invalid username or password.")

    if not user.is_active:
        raise ApiError(status.HTTP_401_UNAUTHORIZED, "invalid_credentials", "Invalid username or password.")

    if user.locked_until is not None and ensure_utc(user.locked_until) > now:
        raise ApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "account_locked",
            "Account temporarily locked after repeated failed sign-in attempts.",
            headers={"Retry-After": "60"},
        )

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_count += 1
        if user.failed_login_count >= state.settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=state.settings.login_lockout_minutes)
            user.failed_login_count = 0
        record_audit_log(
            db,
            action="auth.login_failed",
            target_type="admin_user",
            target_id=user.id,
            admin_user_id=user.id,
            admin_username=user.username,
            details={"reason": "bad_password"},
            ip_address=client_ip,
        )
        db.commit()
        raise ApiError(status.HTTP_401_UNAUTHORIZED, "invalid_credentials", "Invalid username or password.")

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now

    raw_token = generate_session_token()
    csrf_token = generate_csrf_token()
    session_row = AdminSession(
        admin_user_id=user.id,
        token_hash=hash_session_token(raw_token),
        csrf_token=csrf_token,
        ip_address=client_ip,
        user_agent=(request.headers.get("User-Agent", "")[:255]),
        expires_at=now + timedelta(hours=state.settings.session_ttl_hours),
    )
    db.add(session_row)
    record_audit_log(
        db,
        action="auth.login",
        target_type="admin_session",
        target_id=session_row.id,
        admin_user_id=user.id,
        admin_username=user.username,
        ip_address=client_ip,
    )
    db.commit()

    response.set_cookie(
        key=state.settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=state.settings.session_cookie_secure,
        samesite="strict",
        max_age=state.settings.session_ttl_hours * 3600,
        path="/",
    )
    response.headers["Cache-Control"] = "no-store"
    return AuthMeResponse(user=_user_dto(user), csrf_token=csrf_token)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    response: Response,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> None:
    ctx.session.revoked_at = utc_now()
    record_audit_log(
        db,
        action="auth.logout",
        target_type="admin_session",
        target_id=ctx.session.id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        ip_address=client_ip,
    )
    db.commit()
    response.delete_cookie(key=state.settings.session_cookie_name, path="/")


@router.get("/me", response_model=AuthMeResponse)
def me(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    client_ip: str = Depends(get_client_ip),
) -> AuthMeResponse:
    response.headers["Cache-Control"] = "no-store"
    raw_token = request.cookies.get(state.settings.session_cookie_name, "").strip()
    now = utc_now()

    if raw_token:
        token_hash = hash_session_token(raw_token)
        session_row = db.scalar(select(AdminSession).where(AdminSession.token_hash == token_hash))
        if session_row is not None and session_row.revoked_at is None and ensure_utc(session_row.expires_at) > now:
            user = db.get(AdminUser, session_row.admin_user_id)
            if user is not None and user.is_active:
                is_auto = (
                    state.settings.env == "dev"
                    and state.settings.dev_auto_login
                    and client_ip in _LOOPBACK_IPS
                )
                return AuthMeResponse(user=_user_dto(user), csrf_token=session_row.csrf_token, auto_login=is_auto)

    # Strictly opt-in local-dev direct open: never allowed in prod, never allowed from non-loopback IPs.
    # Still issues a real hashed server-side session + CSRF token so mutations remain CSRF-protected.
    if state.settings.env == "dev" and state.settings.dev_auto_login and client_ip in _LOOPBACK_IPS:
        user = db.scalar(select(AdminUser).where(AdminUser.is_active.is_(True)).order_by(AdminUser.created_at))
        if user is None:
            user = AdminUser(
                username="local-admin",
                password_hash=hash_password(secrets.token_urlsafe(32)),
                role="admin",
                is_active=True,
            )
            db.add(user)
            db.flush()

        new_raw_token = generate_session_token()
        csrf_token = generate_csrf_token()
        session_row = AdminSession(
            admin_user_id=user.id,
            token_hash=hash_session_token(new_raw_token),
            csrf_token=csrf_token,
            ip_address=client_ip,
            user_agent=(request.headers.get("User-Agent", "")[:255]),
            expires_at=now + timedelta(hours=state.settings.session_ttl_hours),
        )
        db.add(session_row)
        record_audit_log(
            db,
            action="auth.dev_auto_login",
            target_type="admin_session",
            target_id=session_row.id,
            admin_user_id=user.id,
            admin_username=user.username,
            details={"loopback_only": True},
            ip_address=client_ip,
        )
        db.commit()

        response.set_cookie(
            key=state.settings.session_cookie_name,
            value=new_raw_token,
            httponly=True,
            secure=state.settings.session_cookie_secure,
            samesite="strict",
            max_age=state.settings.session_ttl_hours * 3600,
            path="/",
        )
        return AuthMeResponse(user=_user_dto(user), csrf_token=csrf_token, auto_login=True)

    raise ApiError(status.HTTP_401_UNAUTHORIZED, "admin_auth_required", "Admin sign-in is required.")
