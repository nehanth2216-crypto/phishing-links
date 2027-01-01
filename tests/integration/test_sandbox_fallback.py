"""Integration tests for graceful sandbox-off / unreachable fallback and signal fusion."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import httpx

from app.config import Settings
from app.main import create_app
from app.models import ApiKey
from app.sandbox_client import SandboxClient
from app.security import generate_api_key

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_client_with_transport(tmp_path: Path, db_name: str, transport: httpx.BaseTransport, enabled: bool = True):
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{(tmp_path / db_name).as_posix()}",
        model_store_dir=REPO_ROOT / "model_store",
        api_key_pepper="test-pepper-at-least-24-chars-long",
        enable_sandbox_fetch=enabled,
        sandbox_url="http://sandbox.internal:8090",
        sandbox_internal_token="tok-123456789012345678901234",
    )
    sbx = SandboxClient(settings, transport=transport)
    app = create_app(settings, sandbox_client=sbx, auto_create_schema=True)
    return app, settings


def test_unreachable_sandbox_falls_back_gracefully_without_caching_error(tmp_path: Path) -> None:
    def fail_transport(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("sandbox down")

    app, settings = _make_client_with_transport(tmp_path, "sbx_down.db", httpx.MockTransport(fail_transport))
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            raw_key, prefix, key_hash = generate_api_key(settings.api_key_pepper)
            db.add(ApiKey(name="Ext", key_prefix=prefix, key_hash=key_hash, rate_limit_per_min=60, is_active=True))
            db.commit()

        resp = client.post(
            "/api/v1/check",
            json={"url": "https://www.google.com/"},
            headers={"X-API-Key": raw_key},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == "allow"
        assert body["source"] == "hybrid"
        assert body["sandbox"] == {"status": "unavailable", "signals_applied": False}
        # Transient sandbox error must not poison the cache.
        assert app.state.plc_state.cache.stats()["entries"] == 0


def test_sandbox_signals_fuse_and_escalate_risk(tmp_path: Path) -> None:
    def ok_transport(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "status": "ok",
                "redirect_count": 2,
                "cross_domain_redirect": True,
                "has_password_input": True,
                "external_form_action": False,
                "final_host": "evil-login.example",
                "page_title": "Sign In",
            },
        )

    app, settings = _make_client_with_transport(tmp_path, "sbx_ok.db", httpx.MockTransport(ok_transport))
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            raw_key, prefix, key_hash = generate_api_key(settings.api_key_pepper)
            db.add(ApiKey(name="Ext", key_prefix=prefix, key_hash=key_hash, rate_limit_per_min=60, is_active=True))
            db.commit()

        resp = client.post(
            "/api/v1/check",
            json={"url": "https://neutral-portal.example/start"},
            headers={"X-API-Key": raw_key},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["verdict"] == "block"
        assert body["source"] == "hybrid+sandbox"
        assert body["sandbox"] == {"status": "ok", "signals_applied": True}
        assert any("password" in r.lower() for r in body["reasons"])
