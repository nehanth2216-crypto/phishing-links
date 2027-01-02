"""Integration tests for admin auth/CSRF, rules CSV import/export, API key lifecycle, model switching, and audit logs."""

from __future__ import annotations

import io
from pathlib import Path
import shutil

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import AdminUser
from app.registry import ModelRegistry
from app.security import hash_password

REPO_ROOT = Path(__file__).resolve().parents[2]


def _setup_app(tmp_path: Path):
    store = tmp_path / "model_store"
    shutil.copytree(REPO_ROOT / "model_store", store)
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{(tmp_path / 'admin.db').as_posix()}",
        model_store_dir=store,
        api_key_pepper="test-pepper-at-least-24-chars-long",
    )
    app = create_app(settings, auto_create_schema=True)
    return app, store


def test_admin_csrf_api_keys_rules_csv_and_audit(tmp_path: Path) -> None:
    app, _store = _setup_app(tmp_path)
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            db.add(AdminUser(username="admin", password_hash=hash_password("AdminPass!123"), is_active=True))
            db.commit()

        login = client.post("/api/v1/admin/auth/login", json={"username": "admin", "password": "AdminPass!123"})
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]

        # Mutating admin route without CSRF header MUST fail 403.
        no_csrf = client.post("/api/v1/admin/api-keys", json={"name": "Front Desk"})
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "csrf_failed"

        # Create API key returns plaintext ONCE; list endpoint never exposes plaintext or hash.
        created = client.post(
            "/api/v1/admin/api-keys",
            json={"name": "Front Desk", "rate_limit_per_min": 60},
            headers={"X-CSRF-Token": csrf},
        )
        assert created.status_code == 201
        assert "no-store" in created.headers.get("Cache-Control", "")
        raw_key = created.json()["plaintext_key"]
        key_id = created.json()["id"]

        listed = client.get("/api/v1/admin/api-keys")
        assert listed.status_code == 200
        assert "plaintext_key" not in listed.json()[0]
        assert "key_hash" not in listed.json()[0]

        # Key works, then stops working after revoke.
        assert client.post("/api/v1/check", json={"url": "https://example.com/"}, headers={"X-API-Key": raw_key}).status_code == 200
        assert client.post(f"/api/v1/admin/api-keys/{key_id}/revoke", headers={"X-CSRF-Token": csrf}).status_code == 200
        assert client.post("/api/v1/check", json={"url": "https://example.com/"}, headers={"X-API-Key": raw_key}).status_code == 401

        # CSV rule import & export (including formula neutralization check).
        csv_body = "list_type,match_type,pattern,note\nblock,domain,phish-test.top,=cmd|calc\nallow,domain,safe-firm.com,Vendor\n"
        imp = client.post(
            "/api/v1/admin/rules/import",
            files={"file": ("rules.csv", io.BytesIO(csv_body.encode("utf-8")), "text/csv")},
            headers={"X-CSRF-Token": csrf},
        )
        assert imp.status_code == 200
        assert imp.json()["created"] == 2
        assert imp.json()["errors"] == []

        exp = client.get("/api/v1/admin/rules/export")
        assert exp.status_code == 200
        assert "'=cmd|calc" in exp.text

        # Overview and verdict detail include admin-only technical details.
        ov = client.get("/api/v1/admin/overview")
        assert ov.status_code == 200
        assert ov.json()["counts"]["total"] >= 1

        verdicts = client.get("/api/v1/admin/verdicts?page=1&page_size=10").json()
        vid = verdicts["items"][0]["id"]
        detail = client.get(f"/api/v1/admin/verdicts/{vid}")
        assert detail.status_code == 200
        assert "technical_details" in detail.json()
        assert "features" in detail.json()["technical_details"]

        # Audit logs recorded actions without secrets.
        logs = client.get("/api/v1/admin/audit-logs").json()["items"]
        actions = {entry["action"] for entry in logs}
        assert {"auth.login", "api_key.create", "api_key.revoke", "rule.import"}.issubset(actions)
        assert raw_key not in str(logs)

        # Logout revokes session server-side.
        assert client.post("/api/v1/admin/auth/logout", headers={"X-CSRF-Token": csrf}).status_code == 204
        assert client.get("/api/v1/admin/auth/me").status_code == 401


def test_model_activate_and_rollback_flushes_verdict_cache(tmp_path: Path) -> None:
    app, store = _setup_app(tmp_path)
    registry = ModelRegistry(store)
    base_model, base_meta = registry.load_active_model()
    registry.register_candidate(
        base_model,
        "v1.1.0-cand",
        base_meta.metrics,
        {"kind": "test"},
        is_starter=False,
        notes="Test candidate",
    )

    with TestClient(app) as client:
        with app.state.session_factory() as db:
            db.add(AdminUser(username="admin", password_hash=hash_password("AdminPass!123"), is_active=True))
            db.commit()
        csrf = client.post("/api/v1/admin/auth/login", json={"username": "admin", "password": "AdminPass!123"}).json()["csrf_token"]

        # Seed verdict cache.
        app.state.plc_state.cache.set(base_meta.version, "abc123", "example.com", "example.com", {"verdict": "allow"})
        assert app.state.plc_state.cache.stats()["entries"] == 1

        cmp_resp = client.get("/api/v1/admin/models/compare?candidate=v1.1.0-cand")
        assert cmp_resp.status_code == 200
        assert cmp_resp.json()["candidate"]["status"] == "candidate"

        act = client.post("/api/v1/admin/models/v1.1.0-cand/activate", headers={"X-CSRF-Token": csrf})
        assert act.status_code == 200
        assert act.json()["status"] == "active"
        assert app.state.plc_state.cache.stats()["entries"] == 0

        rb = client.post(f"/api/v1/admin/models/{base_meta.version}/rollback", headers={"X-CSRF-Token": csrf})
        assert rb.status_code == 200
        assert rb.json()["version"] == base_meta.version
        assert rb.json()["status"] == "active"


def test_dev_auto_login_loopback_only_and_keeps_csrf(tmp_path: Path) -> None:
    store = tmp_path / "model_store"
    shutil.copytree(REPO_ROOT / "model_store", store)
    settings = Settings(
        env="dev",
        dev_auto_login=True,
        database_url=f"sqlite:///{(tmp_path / 'autologin.db').as_posix()}",
        model_store_dir=store,
        api_key_pepper="test-pepper-at-least-24-chars-long",
    )
    app = create_app(settings, auto_create_schema=True)
    with TestClient(app) as client:
        me = client.get("/api/v1/admin/auth/me")
        assert me.status_code == 200
        body = me.json()
        assert body["auto_login"] is True
        csrf = body["csrf_token"]
        assert csrf

        # CSRF protection stays enforced even in local direct-open mode.
        assert client.post("/api/v1/admin/api-keys", json={"name": "Blocked"}).status_code == 403
        ok = client.post("/api/v1/admin/api-keys", json={"name": "Allowed"}, headers={"X-CSRF-Token": csrf})
        assert ok.status_code == 201

    # Non-loopback client IP must NOT be auto-signed in even when DEV_AUTO_LOGIN=true.
    settings_proxy = Settings(
        env="dev",
        dev_auto_login=True,
        trust_proxy_headers=True,
        database_url=f"sqlite:///{(tmp_path / 'autologin.db').as_posix()}",
        model_store_dir=store,
        api_key_pepper="test-pepper-at-least-24-chars-long",
    )
    app_proxy = create_app(settings_proxy, auto_create_schema=True)
    with TestClient(app_proxy) as client:
        blocked = client.get("/api/v1/admin/auth/me", headers={"X-Forwarded-For": "203.0.113.10"})
        assert blocked.status_code == 401
