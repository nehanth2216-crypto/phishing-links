"""Integration tests for /api/v1/health, /api/v1/check, auth separation, rate limits, and cache overrides."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from app.config import Settings
from app.main import create_app
from app.models import AdminUser, ApiKey
from app.security import generate_api_key, hash_password

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture()
def api_env(tmp_path: Path):
    db_path = tmp_path / "test.db"
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{db_path.as_posix()}",
        model_store_dir=REPO_ROOT / "model_store",
        api_key_pepper="test-pepper-at-least-24-chars-long",
        enable_sandbox_fetch=False,
        rate_limit_per_ip_per_min=100,
    )
    app = create_app(settings, auto_create_schema=True)
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            admin = AdminUser(
                username="admin",
                password_hash=hash_password("AdminPass!123"),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            db.flush()
            raw_key, prefix, key_hash = generate_api_key(settings.api_key_pepper)
            key_row = ApiKey(
                name="Test Extension",
                key_prefix=prefix,
                key_hash=key_hash,
                rate_limit_per_min=20,
                is_active=True,
                created_by=admin.id,
            )
            db.add(key_row)
            db.commit()
        yield client, app, raw_key, "AdminPass!123"


def test_health_check_and_auth_separation(api_env) -> None:
    client, _app, raw_key, admin_pw = api_env
    h = client.get("/api/v1/health")
    assert h.status_code == 200
    body = h.json()
    assert body["status"] == "ok"
    assert body["active_model"]["version"] == "v1.1.0-realfeed"
    assert body["active_model"]["is_starter"] is False
    assert body["sandbox"]["status"] == "disabled"

    # Missing API key rejected.
    r = client.post("/api/v1/check", json={"url": "https://example.com/"})
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "missing_api_key"

    # API key cannot access admin endpoints.
    assert client.get("/api/v1/admin/overview", headers={"X-API-Key": raw_key}).status_code == 401

    # Admin session cookie alone cannot call /api/v1/check.
    login = client.post("/api/v1/admin/auth/login", json={"username": "admin", "password": admin_pw})
    assert login.status_code == 200
    assert client.post("/api/v1/check", json={"url": "https://example.com/"}).status_code == 401


def test_check_caches_and_rule_overrides_invalidate_immediately(api_env) -> None:
    client, _app, raw_key, admin_pw = api_env
    login = client.post("/api/v1/admin/auth/login", json={"username": "admin", "password": admin_pw})
    csrf = login.json()["csrf_token"]

    # First check hits ML model; second hits cache.
    url = "https://www.google.com/search?q=phishing"
    r1 = client.post("/api/v1/check", json={"url": url}, headers={"X-API-Key": raw_key})
    assert r1.status_code == 200
    assert r1.json()["verdict"] == "allow"
    assert r1.json()["cached"] is False
    assert r1.json()["source"] == "hybrid"
    assert "features" not in r1.json()

    r2 = client.post("/api/v1/check", json={"url": url}, headers={"X-API-Key": raw_key})
    assert r2.status_code == 200
    assert r2.json()["cached"] is True
    assert r2.json()["source"] == "cache"

    # Add blocklist rule for domain -> MUST immediately override cache AND ML model.
    create_rule = client.post(
        "/api/v1/admin/rules",
        json={"list_type": "block", "match_type": "domain", "pattern": "www.google.com", "note": "Test override"},
        headers={"X-CSRF-Token": csrf},
    )
    assert create_rule.status_code == 201
    rule_id = create_rule.json()["id"]

    r3 = client.post("/api/v1/check", json={"url": url}, headers={"X-API-Key": raw_key})
    assert r3.status_code == 200
    assert r3.json()["verdict"] == "block"
    assert r3.json()["source"] == "blocklist"
    assert r3.json()["cached"] is False

    # Delete rule -> cache was invalidated, returns fresh ML allow verdict.
    assert client.delete(f"/api/v1/admin/rules/{rule_id}", headers={"X-CSRF-Token": csrf}).status_code == 204
    r4 = client.post("/api/v1/check", json={"url": url}, headers={"X-API-Key": raw_key})
    assert r4.status_code == 200
    assert r4.json()["verdict"] == "allow"
    assert r4.json()["source"] == "hybrid"
    assert r4.json()["cached"] is False


def test_rate_limit_returns_429_with_retry_after(tmp_path: Path) -> None:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{(tmp_path / 'rl.db').as_posix()}",
        model_store_dir=REPO_ROOT / "model_store",
        api_key_pepper="test-pepper-at-least-24-chars-long",
        rate_limit_per_ip_per_min=100,
    )
    app = create_app(settings, auto_create_schema=True)
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            raw_key, prefix, key_hash = generate_api_key(settings.api_key_pepper)
            db.add(
                ApiKey(
                    name="Tight Key",
                    key_prefix=prefix,
                    key_hash=key_hash,
                    rate_limit_per_min=2,
                    is_active=True,
                )
            )
            db.commit()

        headers = {"X-API-Key": raw_key}
        assert client.post("/api/v1/check", json={"url": "https://example.com/1"}, headers=headers).status_code == 200
        assert client.post("/api/v1/check", json={"url": "https://example.com/2"}, headers=headers).status_code == 200
        r3 = client.post("/api/v1/check", json={"url": "https://example.com/3"}, headers=headers)
        assert r3.status_code == 429
        assert int(r3.headers["Retry-After"]) >= 1
        assert r3.json()["error"]["code"] == "rate_limited"


def test_public_scan_and_extension_zip_download(api_env) -> None:
    client, _app, _raw_key, admin_pw = api_env
    # Block www.google.com in admin allow/blocklist -> public-scan MUST NOT leak admin rule overrides!
    csrf = client.post("/api/v1/admin/auth/login", json={"username": "admin", "password": admin_pw}).json()["csrf_token"]
    client.post(
        "/api/v1/admin/rules",
        json={"list_type": "block", "match_type": "domain", "pattern": "www.google.com", "note": "Private rule"},
        headers={"X-CSRF-Token": csrf},
    )

    pub = client.post("/api/v1/public-scan", json={"url": "https://www.google.com/"})
    assert pub.status_code == 200
    body = pub.json()
    assert body["verdict"] == "allow"
    assert body["prediction"] == "SAFE"
    assert body["source"] == "hybrid"
    assert "features" not in body
    assert "contributions" not in body
    assert 0 <= body["risk_score_100"] <= 100

    phish = client.post(
        "/api/v1/public-scan",
        json={"url": "https://paypa1-secure.login-check.top/verify?next=https%3A%2F%2Fevil.example"},
    )
    assert phish.status_code == 200
    assert phish.json()["verdict"] in {"warn", "block"}
    assert phish.json()["reasons"]

    meta = client.get("/api/v1/extension/meta")
    assert meta.status_code == 200
    assert meta.json()["available"] is True
    assert meta.json()["sha256"]

    dl = client.get("/api/v1/extension/download")
    assert dl.status_code == 200
    assert dl.headers["Content-Type"] == "application/zip"
    assert dl.headers["X-Archive-SHA256"] == meta.json()["sha256"]
    assert dl.content[:2] == b"PK"
