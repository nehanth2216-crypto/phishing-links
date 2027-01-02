"""Unit tests for exact additive tree-path explanations and plain-English output."""

from __future__ import annotations

import re

import pytest

from app.explainer import compute_tree_contributions, explain_prediction
from app.features import FEATURE_NAMES, extract_features
from app.registry import ModelRegistry

_RAW_ASSIGN_RE = re.compile(r"\b[a-z_]{3,}\s*=\s*-?\d")


@pytest.fixture(scope="module")
def starter_model_and_meta():
    registry = ModelRegistry()
    return registry.load_model("v1.0.0-starter")


@pytest.fixture(scope="module")
def active_model_and_meta():
    registry = ModelRegistry()
    return registry.load_active_model()


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com/search?q=security",
        "https://login.microsoftonline.com/common/oauth2/authorize",
        "https://paypa1-secure.login-check.top/verify?next=https%3A%2F%2Fevil.example",
        "http://198.51.100.45:8080/microsoft/login",
        "https://p\u0430ypal-verify.xyz/signin",
        "https://microsoft.com@auth-check.top/reset",
        "https://bit.ly/9aBc123",
    ],
)
def test_contributions_sum_exactly_to_raw_margin(active_model_and_meta, url: str) -> None:
    model, _meta = active_model_and_meta
    feats = extract_features(url)
    bias, raw_margin, contribs = compute_tree_contributions(model, feats.vector)
    reconstructed = bias + sum(contribs.values())
    assert reconstructed == pytest.approx(raw_margin, abs=1e-4)


@pytest.mark.parametrize(
    "url",
    [
        "https://paypa1-secure.login-check.top/verify?next=https%3A%2F%2Fevil.example",
        "http://198.51.100.45:8080/microsoft/login",
        "https://p\u0430ypal-verify.xyz/signin",
        "https://microsoft.com@auth-check.top/reset",
        "http://0xc633642a/login/verify",
    ],
)
def test_user_reasons_are_plain_english_with_no_feature_names(starter_model_and_meta, url: str) -> None:
    model, meta = starter_model_and_meta
    feats = extract_features(url)
    score = float(model.predict_proba([feats.vector])[0, 1])
    verdict = "block" if score >= meta.block_threshold else ("warn" if score >= meta.warn_threshold else "allow")
    assert verdict in {"warn", "block"}, f"Expected risky verdict for {url}, got {score}"

    explanation = explain_prediction(model, feats, verdict)
    assert explanation.reasons
    for reason in explanation.reasons:
        assert not _RAW_ASSIGN_RE.search(reason), f"Raw assignment leaked: {reason}"
        for feat_name in FEATURE_NAMES:
            assert feat_name not in reason, f"Raw feature name {feat_name} leaked in: {reason}"

    for span in explanation.highlights:
        assert 0 <= span.start < span.end <= len(feats.normalized.display_url)


def test_official_domain_allow_message(active_model_and_meta) -> None:
    model, meta = active_model_and_meta
    feats = extract_features("https://accounts.google.com/signin")
    score = float(model.predict_proba([feats.vector])[0, 1])
    assert score < meta.warn_threshold
    explanation = explain_prediction(model, feats, "allow")
    assert "google.com" in explanation.reasons[0]
    assert explanation.highlights == ()
