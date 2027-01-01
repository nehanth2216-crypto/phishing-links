"""Unit tests for password hashing, API key hashing, CSRF verification, and prod config checks."""

from __future__ import annotations

import pytest

from app.config import Settings
from app.security import (
    extract_key_prefix,
    generate_api_key,
    hash_password,
    verify_api_key_hash,
    verify_csrf_token,
    verify_password,
)


def test_argon2id_password_hashing() -> None:
    pw_hash = hash_password("StrongAdminPass!123")
    assert pw_hash.startswith("$argon2id$")
    assert verify_password("StrongAdminPass!123", pw_hash) is True
    assert verify_password("wrong-password", pw_hash) is False


def test_api_key_generation_and_constant_time_verify() -> None:
    pepper = "a" * 32
    plaintext, prefix, key_hash = generate_api_key(pepper)
    assert plaintext.startswith(f"{prefix}_")
    assert extract_key_prefix(plaintext) == prefix
    assert plaintext != key_hash
    assert verify_api_key_hash(plaintext, key_hash, pepper) is True
    assert verify_api_key_hash(plaintext + "x", key_hash, pepper) is False
    assert verify_api_key_hash(plaintext, key_hash, "b" * 32) is False


def test_csrf_and_prod_settings_fail_closed() -> None:
    assert verify_csrf_token("abc", "abc") is True
    assert verify_csrf_token("abc", "abd") is False
    assert verify_csrf_token(None, "abc") is False

    with pytest.raises(ValueError, match="Wildcard CORS"):
        Settings(cors_origins="*")

    prod_bad = Settings(env="prod")
    with pytest.raises(ValueError, match="API_KEY_PEPPER"):
        prod_bad.validate_for_startup()

    prod_sbx_bad = Settings(env="prod", api_key_pepper="x" * 32, enable_sandbox_fetch=True, sandbox_internal_token="short")
    with pytest.raises(ValueError, match="SANDBOX_INTERNAL_TOKEN"):
        prod_sbx_bad.validate_for_startup()

    prod_placeholder = Settings(env="prod", api_key_pepper="replace-with-strong-random-32-byte-secret")
    with pytest.raises(ValueError, match="API_KEY_PEPPER"):
        prod_placeholder.validate_for_startup()

    prod_auto_login = Settings(env="prod", api_key_pepper="x" * 32, dev_auto_login=True)
    with pytest.raises(ValueError, match="DEV_AUTO_LOGIN"):
        prod_auto_login.validate_for_startup()
