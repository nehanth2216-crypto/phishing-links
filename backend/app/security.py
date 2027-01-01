"""Authentication, hashing, CSRF, and structured audit-log helpers.

Enforces strict separation:
- Extension endpoints accept hashed ``X-API-Key`` credentials only (never cookies).
- Admin endpoints accept revocable hashed session cookies + CSRF only (never API keys).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import secrets
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from sqlalchemy.orm import Session

from app.models import AdminAuditLog

_PASSWORD_HASHER = PasswordHasher()
_API_KEY_PREFIX_TAG = "plk_"
_SENSITIVE_DETAIL_KEYS = frozenset(
    {"password", "password_hash", "token", "token_hash", "plaintext_key", "api_key", "secret", "csrf_token"}
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def hash_password(password: str) -> str:
    """Hash an admin password with Argon2id."""
    if not password or len(password) < 8:
        raise ValueError("Admin password must be at least 8 characters.")
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _PASSWORD_HASHER.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError):
        return False


def generate_api_key(pepper: str) -> tuple[str, str, str]:
    """Generate ``(plaintext_key, key_prefix, key_hash)``."""
    prefix_body = secrets.token_hex(4)  # 8 hex chars
    prefix = f"{_API_KEY_PREFIX_TAG}{prefix_body}"
    secret_part = secrets.token_urlsafe(32)
    plaintext = f"{prefix}_{secret_part}"
    return plaintext, prefix, hash_api_key(plaintext, pepper)


def extract_key_prefix(raw_key: str) -> str | None:
    if not raw_key or not raw_key.startswith(_API_KEY_PREFIX_TAG):
        return None
    parts = raw_key.split("_", 2)
    if len(parts) != 3 or not parts[1]:
        return None
    return f"{parts[0]}_{parts[1]}"


def hash_api_key(raw_key: str, pepper: str) -> str:
    return hmac.new(pepper.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_api_key_hash(raw_key: str, stored_hash: str, pepper: str) -> bool:
    computed = hash_api_key(raw_key, pepper)
    return hmac.compare_digest(computed, stored_hash)


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_csrf_token() -> str:
    return secrets.token_urlsafe(24)


def verify_csrf_token(provided: str | None, expected: str) -> bool:
    if not provided or not expected:
        return False
    return hmac.compare_digest(provided, expected)


def _scrub_sensitive(data: dict[str, Any]) -> dict[str, Any]:
    cleaned: dict[str, Any] = {}
    for key, val in data.items():
        if key.lower() in _SENSITIVE_DETAIL_KEYS:
            cleaned[key] = "[REDACTED]"
        elif isinstance(val, dict):
            cleaned[key] = _scrub_sensitive(val)
        else:
            cleaned[key] = val
    return cleaned


def record_audit_log(
    db: Session,
    *,
    action: str,
    target_type: str,
    target_id: str | None = None,
    admin_user_id: str | None = None,
    admin_username: str = "",
    details: dict[str, Any] | None = None,
    ip_address: str = "",
) -> AdminAuditLog:
    entry = AdminAuditLog(
        admin_user_id=admin_user_id,
        admin_username=admin_username,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details_json=_scrub_sensitive(details or {}),
        ip_address=ip_address,
    )
    db.add(entry)
    return entry
