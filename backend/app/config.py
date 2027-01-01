"""Application configuration loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_DEV_PEPPER = "dev-only-change-me-pepper-not-for-production"


class Settings(BaseSettings):
    """Typed runtime configuration with fail-closed production secret checks."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: Literal["dev", "test", "prod"] = "dev"
    database_url: str = Field(default=f"sqlite:///{(REPO_ROOT / 'data' / 'phishing_checker.db').as_posix()}")
    model_store_dir: Path = Field(default=REPO_ROOT / "model_store")
    admin_ui_dist_dir: Path = Field(default=REPO_ROOT / "admin-ui" / "dist")

    # Auth & secrets
    api_key_pepper: str = Field(default=_DEFAULT_DEV_PEPPER)
    session_cookie_name: str = "plc_admin_session"
    session_cookie_secure: bool = False
    session_ttl_hours: int = Field(default=12, ge=1, le=168)
    max_failed_logins: int = Field(default=5, ge=3, le=20)
    login_lockout_minutes: int = Field(default=15, ge=1, le=120)
    dev_auto_login: bool = False

    # CORS (explicit origins only — never '*' with credentials)
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8000,http://127.0.0.1:8000"

    # Cache
    redis_url: str = ""
    cache_ttl_seconds: int = Field(default=300, ge=10, le=86400)
    cache_max_entries: int = Field(default=10000, ge=100, le=500000)

    # Rate limits
    rate_limit_per_ip_per_min: int = Field(default=180, ge=1, le=10000)
    login_rate_limit_per_ip_per_min: int = Field(default=20, ge=1, le=1000)
    trust_proxy_headers: bool = False

    # Optional isolated sandbox worker (disabled by default)
    enable_sandbox_fetch: bool = False
    sandbox_url: str = "http://sandbox:8090"
    sandbox_internal_token: str = ""
    sandbox_timeout_seconds: float = Field(default=8.0, ge=1.0, le=20.0)

    @field_validator("cors_origins")
    @classmethod
    def _reject_wildcard_cors(cls, value: str) -> str:
        items = [item.strip() for item in value.split(",") if item.strip()]
        if "*" in items:
            raise ValueError("Wildcard CORS origin '*' is not permitted when credentials are enabled.")
        return value

    def parsed_cors_origins(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    def validate_for_startup(self) -> None:
        if self.env == "prod":
            if self.dev_auto_login:
                raise ValueError("DEV_AUTO_LOGIN must be false when ENV=prod.")
            pepper_lower = self.api_key_pepper.strip().lower()
            if (
                not pepper_lower
                or self.api_key_pepper == _DEFAULT_DEV_PEPPER
                or len(self.api_key_pepper) < 24
                or pepper_lower.startswith(("replace-with-", "change-me", "changeme", "your-"))
            ):
                raise ValueError("API_KEY_PEPPER must be set to a strong random secret (>=24 chars) when ENV=prod.")
            if self.enable_sandbox_fetch and len(self.sandbox_internal_token) < 24:
                raise ValueError("SANDBOX_INTERNAL_TOKEN (>=24 chars) is required when ENABLE_SANDBOX_FETCH=true in prod.")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
