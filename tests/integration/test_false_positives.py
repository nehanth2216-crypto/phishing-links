"""Integration tests for the false-positive reporting and admin triage workflow."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models import AdminUser, ApiKey
from app.security import generate_api_key, hash_password

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_false_positive_approve_allowlist_and_confirm_phishing(tmp_path: Path) -> None:
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{(tmp_path / 'fp.db').as_posix()}",
        model_store_dir=REPO_ROOT / "model_store",
        api_key_pepper="test-pepper-at-least-24-chars-long",
    )
    app = create_app(settings, auto_create_schema=True)
    with TestClient(app) as client:
        with app.state.session_factory() as db:
            db.add(AdminUser(username="admin", password_hash=hash_password("AdminPass!123"), is_active=True))
            raw_key, prefix, key_hash = generate_api_key(settings.api_key_pepper)
            db.add(ApiKey(name="Ext", key_prefix=prefix, key_hash=key_hash, rate_limit_per_min=60, is_active=True))
            db.commit()

        # Check a risky-looking URL (gets blocked by starter model).
        risky_url = "https://paypa1-secure.login-check.top/verify"
        chk = client.post("/api/v1/check", json={"url": risky_url}, headers={"X-API-Key": raw_key})
        assert chk.status_code == 200
        assert chk.json()["verdict"] in {"warn", "block"}
        verdict_id = chk.json()["verdict_id"]

        # Submit FP report from extension.
        rep = client.post(
            "/api/v1/reports",
            json={"verdict_id": verdict_id, "url": risky_url, "note": "Vendor portal test"},
            headers={"X-API-Key": raw_key},
        )
        assert rep.status_code == 201
        report_id = rep.json()["report_id"]

        # Admin resolves via approve_allowlist -> creates allow rule, invalidates cache, sets admin_label='benign'.
        csrf = client.post("/api/v1/admin/auth/login", json={"username": "admin", "password": "AdminPass!123"}).json()["csrf_token"]
        resolved = client.post(
            f"/api/v1/admin/reports/{report_id}/resolve",
            json={"action": "approve_allowlist", "match_type": "domain", "note": "Confirmed legit"},
            headers={"X-CSRF-Token": csrf},
        )
        assert resolved.status_code == 200
        assert resolved.json()["status"] == "approved_allowlist"
        assert resolved.json()["created_rule_id"] is not None

        # Subsequent check immediately returns allowlist allow.
        after = client.post("/api/v1/check", json={"url": risky_url}, headers={"X-API-Key": raw_key})
        assert after.status_code == 200
        assert after.json()["verdict"] == "allow"
        assert after.json()["source"] == "allowlist"

        # Verdict admin_label updated for retraining feedback loop.
        detail = client.get(f"/api/v1/admin/verdicts/{verdict_id}").json()
        assert detail["admin_label"] == "benign"

        # Second report confirmed as phishing.
        bad_url = "https://micros0ft-auth.verify.top/login"
        bad_chk = client.post("/api/v1/check", json={"url": bad_url}, headers={"X-API-Key": raw_key}).json()
        rep2 = client.post(
            "/api/v1/reports",
            json={"verdict_id": bad_chk["verdict_id"], "url": bad_url, "note": "Checking"},
            headers={"X-API-Key": raw_key},
        ).json()
        res2 = client.post(
            f"/api/v1/admin/reports/{rep2['report_id']}/resolve",
            json={"action": "confirm_phishing", "note": "Confirmed spoof"},
            headers={"X-CSRF-Token": csrf},
        )
        assert res2.status_code == 200
        assert res2.json()["status"] == "confirmed_phishing"
        assert client.get(f"/api/v1/admin/verdicts/{bad_chk['verdict_id']}").json()["admin_label"] == "phishing"
