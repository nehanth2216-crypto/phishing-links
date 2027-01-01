"""Integration & unit tests for the hybrid ML + rule-based phishing detector.

Verifies the real FastAPI prediction endpoints (/api/v1/public-scan and
/api/v1/check) across:
  - All 6 user-reported demo phishing URLs using reserved .invalid domains
  - 2 supplemental simulated phishing fixtures (distinctly noted)
  - Legitimate URLs (Google, Microsoft, GitHub)
  - Neutral reserved .invalid URLs (must remain SAFE)
  - Ambiguous / suspicious URLs (shortener, plain HTTP login)
  - IP-based and obfuscated IP URLs
  - Punycode / IDN homograph URLs
  - Malformed URLs and empty inputs
  - Consistent response fields between website and extension APIs
  - High-confidence rule safety floor when ML probability is artificially low
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import numpy as np
import pytest

from app.config import Settings
from app.detector import analyze_url_offline, classify_score_100
from app.features import FEATURE_NAMES
from app.main import create_app
from app.models import AdminUser, ApiKey
from app.registry import ModelRegistry
from app.security import generate_api_key, hash_password
from app.url_normalizer import normalize_url

REPO_ROOT = Path(__file__).resolve().parents[2]

# Exact 6 demo phishing URLs provided in the bug report.
REPORTED_PHISHING_DEMO_URLS = (
    "http://gmail-session-expired.invalid/login",
    "http://sbi-secure-login.invalid/verify",
    "http://axisbank-kyc-update.invalid/customer",
    "http://paypal-account-verify.invalid/login",
    "http://amazon-delivery-fee.invalid/payment",
    "http://otp-verification.invalid/confirm",
)

# 2 supplemental Indian banking simulation fixtures.
SUPPLEMENTAL_PHISHING_DEMO_URLS = (
    "http://hdfcbank-alert-verify.invalid/signin",
    "http://icicibank-card-blocked.invalid/update",
)


@pytest.fixture()
def live_api(tmp_path: Path):
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{(tmp_path / 'hybrid.db').as_posix()}",
        model_store_dir=REPO_ROOT / "model_store",
        api_key_pepper="test-pepper-at-least-24-chars-long",
        enable_sandbox_fetch=False,
        rate_limit_per_ip_per_min=200,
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
            db.add(
                ApiKey(
                    name="Hybrid Test Extension",
                    key_prefix=prefix,
                    key_hash=key_hash,
                    rate_limit_per_min=200,
                    is_active=True,
                    created_by=admin.id,
                )
            )
            db.commit()
        yield client, raw_key


@pytest.mark.parametrize("url", REPORTED_PHISHING_DEMO_URLS + SUPPLEMENTAL_PHISHING_DEMO_URLS)
def test_demo_phishing_invalid_urls_classified_as_phishing(live_api, url: str) -> None:
    client, raw_key = live_api

    pub_resp = client.post("/api/v1/public-scan", json={"url": url})
    assert pub_resp.status_code == 200
    pub = pub_resp.json()

    ext_resp = client.post("/api/v1/check", json={"url": url}, headers={"X-API-Key": raw_key})
    assert ext_resp.status_code == 200
    ext = ext_resp.json()

    for body in (pub, ext):
        assert body["original_url"] == url
        assert body["prediction"] == "PHISHING", f"{url} -> {body}"
        assert body["verdict"] == "block"
        assert body["risk_level"] == "HIGH"
        assert 70 <= body["risk_score_100"] <= 100
        assert body["domain_status"] == "reserved_invalid"
        assert body["is_simulated_domain"] is True
        assert body["security_indicators"]
        assert body["reasons"]
        assert "ml_confidence" in body and 0.0 <= body["ml_confidence"] <= 1.0
        assert body["feature_analysis"]["is_simulated_domain"] is True
        assert body["score_breakdown"]["final_score_100"] == body["risk_score_100"]
        for reason in body["reasons"]:
            for feat in FEATURE_NAMES:
                assert feat not in reason

    # Website public scanner and extension API MUST agree exactly.
    assert pub["prediction"] == ext["prediction"]
    assert pub["verdict"] == ext["verdict"]
    assert pub["risk_score_100"] == ext["risk_score_100"]
    assert pub["ml_confidence"] == ext["ml_confidence"]
    assert pub["rule_score_100"] == ext["rule_score_100"]


@pytest.mark.parametrize(
    "url",
    (
        "https://www.google.com",
        "https://www.microsoft.com",
        "https://github.com/login",
    ),
)
def test_legitimate_urls_return_safe(live_api, url: str) -> None:
    client, raw_key = live_api
    pub = client.post("/api/v1/public-scan", json={"url": url}).json()
    ext = client.post("/api/v1/check", json={"url": url}, headers={"X-API-Key": raw_key}).json()
    for body in (pub, ext):
        assert body["prediction"] == "SAFE", f"{url} -> {body}"
        assert body["verdict"] == "allow"
        assert body["risk_level"] == "LOW"
        assert 0 <= body["risk_score_100"] <= 29
        assert body["is_simulated_domain"] is False


@pytest.mark.parametrize(
    "url",
    (
        "https://harmless-demo.invalid/about",
        "http://team-notes.invalid/docs",
    ),
)
def test_neutral_invalid_domains_are_not_flagged_as_phishing(live_api, url: str) -> None:
    client, _raw_key = live_api
    body = client.post("/api/v1/public-scan", json={"url": url}).json()
    assert body["prediction"] == "SAFE"
    assert body["risk_score_100"] <= 29
    assert body["domain_status"] == "reserved_invalid"
    assert body["is_simulated_domain"] is True
    assert any(i["id"] == "reserved_simulation_domain" for i in body["security_indicators"])


@pytest.mark.parametrize(
    "url",
    (
        "https://bit.ly/3xY9zQa",
        "http://example-firm.com/login",
    ),
)
def test_ambiguous_urls_return_suspicious(live_api, url: str) -> None:
    client, _raw_key = live_api
    body = client.post("/api/v1/public-scan", json={"url": url}).json()
    assert body["prediction"] == "SUSPICIOUS", f"{url} -> {body}"
    assert body["verdict"] == "warn"
    assert body["risk_level"] == "MEDIUM"
    assert 30 <= body["risk_score_100"] <= 69


@pytest.mark.parametrize(
    "url",
    (
        "http://198.51.100.45:8080/microsoft/login",
        "http://0xc633642a/login/verify",
        "https://p\u0430ypal-verify.xyz/signin",
        "https://xn--pypal-4ve.com/login",
    ),
)
def test_ip_and_punycode_phishing_urls(live_api, url: str) -> None:
    client, _raw_key = live_api
    body = client.post("/api/v1/public-scan", json={"url": url}).json()
    assert body["prediction"] == "PHISHING", f"{url} -> {body}"
    assert body["risk_score_100"] >= 70


@pytest.mark.parametrize(
    ("bad_url", "expected_status"),
    (
        ("", 422),
        ("   ", 400),
        ("not-a-valid-url", 400),
        ("ftp://example.com/file", 400),
        ("javascript:alert(1)", 400),
    ),
)
def test_malformed_and_empty_urls_rejected(live_api, bad_url: str, expected_status: int) -> None:
    client, _raw_key = live_api
    r = client.post("/api/v1/public-scan", json={"url": bad_url})
    assert r.status_code == expected_status
    assert "error" in r.json()


def test_score_range_boundaries() -> None:
    assert classify_score_100(0) == ("allow", "SAFE", "LOW")
    assert classify_score_100(29) == ("allow", "SAFE", "LOW")
    assert classify_score_100(30) == ("warn", "SUSPICIOUS", "MEDIUM")
    assert classify_score_100(69) == ("warn", "SUSPICIOUS", "MEDIUM")
    assert classify_score_100(70) == ("block", "PHISHING", "HIGH")
    assert classify_score_100(100) == ("block", "PHISHING", "HIGH")


def test_low_ml_probability_cannot_override_high_confidence_phishing_signals() -> None:
    """Verify the rule floor catches phishing even if an ML model outputs near-zero probability."""
    real_model, meta = ModelRegistry(REPO_ROOT / "model_store").load_active_model()

    class _ZeroProbModel:
        learning_rate = real_model.learning_rate
        estimators_ = real_model.estimators_

        def _raw_predict_init(self, x):
            return real_model._raw_predict_init(x)  # noqa: SLF001

        def decision_function(self, x):
            return real_model.decision_function(x)

        def predict_proba(self, x):
            return np.tile(np.array([[0.9999, 0.0001]]), (len(x), 1))

    for url in REPORTED_PHISHING_DEMO_URLS:
        res = analyze_url_offline(normalize_url(url), _ZeroProbModel(), meta)
        assert res.prediction == "PHISHING", f"Floor failed for {url}: {res.risk_score_100}"
        assert res.risk_score_100 >= 75
        assert res.score_breakdown["floor_applied"] == "high_confidence_multi_signal"
