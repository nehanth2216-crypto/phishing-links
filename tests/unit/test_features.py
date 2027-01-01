"""Unit tests for offline URL feature extraction across all feature families."""

from __future__ import annotations

import math

from app.features import FEATURE_NAMES, extract_features


def test_vector_shape_and_finite_values() -> None:
    feats = extract_features("https://example.com/hello?x=1&y=2")
    assert len(feats.vector) == len(FEATURE_NAMES) == 39
    assert all(math.isfinite(v) for v in feats.vector)
    assert feats.values["query_param_count"] == 2.0


def test_official_brand_domains_exempt_from_impersonation_scores() -> None:
    for url, expected_dom in (
        ("https://login.microsoftonline.com/common/oauth2/authorize", "microsoftonline.com"),
        ("https://accounts.google.com/signin/v2/identifier", "google.com"),
        ("https://www.paypal.com/signin", "paypal.com"),
        ("https://signin.aws.amazon.com/console", "amazon.com"),
    ):
        feats = extract_features(url)
        assert feats.values["is_official_brand_domain"] == 1.0, url
        assert feats.matched_official_domain == expected_dom, url
        assert feats.values["brand_lookalike_score"] == 0.0, url
        assert feats.values["brand_in_subdomain_or_path"] == 0.0, url


def test_shared_hosting_subdomain_is_not_official_brand() -> None:
    feats = extract_features("https://github-verify.github.io/login")
    assert feats.values["is_official_brand_domain"] == 0.0


def test_brand_typosquats_and_homoglyphs_detected() -> None:
    for url, brand in (
        ("https://paypa1.com/login", "PayPal"),
        ("https://payapl.com/verify", "PayPal"),
        ("https://rnicrosoft.com/auth", "Microsoft"),
        ("https://micros0ft-login.top/reset", "Microsoft"),
    ):
        feats = extract_features(url)
        assert feats.values["is_official_brand_domain"] == 0.0
        assert feats.values["brand_lookalike_score"] >= 0.80, url
        assert feats.matched_brand == brand, url

    # Benign lookalike dictionary word and ordinary ASCII digit domain avoid false flags.
    maple = extract_features("https://maple-bakery.com/about")
    assert maple.values["brand_lookalike_score"] == 0.0

    studio = extract_features("https://studio7.com/work")
    assert studio.values["confusable_char_count"] == 0.0


def test_mixed_script_punycode_and_confusables() -> None:
    # Cyrillic 'а' (\u0430) mixed into Latin "paypal"
    feats = extract_features("https://p\u0430ypal.com/signin")
    assert feats.values["is_punycode"] == 1.0
    assert feats.values["has_non_ascii_idn"] == 1.0
    assert feats.values["has_mixed_script_label"] == 1.0
    assert feats.values["confusable_char_count"] >= 1.0
    assert feats.values["brand_lookalike_score"] == 1.0
    assert feats.matched_brand == "PayPal"


def test_brand_in_subdomain_high_risk_tld_and_entropy() -> None:
    phish = extract_features("https://paypal.com.verify-account.top/login")
    assert phish.values["brand_in_subdomain_or_path"] == 1.0
    assert phish.values["is_high_risk_tld"] == 1.0
    assert phish.values["auth_token_count_host"] >= 1.0
    assert phish.values["subdomain_depth"] == 2.0

    # Skeletonized lookalike inside a subdomain (paypa1 -> paypal) must also trigger.
    sub_leet = extract_features("https://paypa1-secure.login-check.top/verify")
    assert sub_leet.values["brand_in_subdomain_or_path"] == 1.0
    assert sub_leet.matched_brand == "PayPal"

    random_feats = extract_features("https://x9k2m7q4z8p1w5r3.top/")
    simple_feats = extract_features("https://oakridge.com/")
    assert random_feats.values["registrable_label_entropy"] > simple_feats.values["registrable_label_entropy"]


def test_ip_userinfo_ports_http_auth_and_path_signals() -> None:
    v4 = extract_features("http://198.51.100.12:8080/login")
    assert v4.values["is_ipv4_literal"] == 1.0
    assert v4.values["has_non_standard_port"] == 1.0
    assert v4.values["is_plain_http_with_auth_token"] == 1.0

    v6 = extract_features("https://[2001:db8::9]:80/auth")
    assert v6.values["is_ipv6_literal"] == 1.0
    assert v6.values["has_scheme_port_mismatch"] == 1.0

    obf = extract_features("http://0xc633640c/signin")
    assert obf.values["is_obfuscated_ip"] == 1.0

    at_url = extract_features("https://microsoft.com@evil.top//%6C%6F%67%69%6E")
    assert at_url.values["has_at_symbol"] == 1.0
    assert at_url.values["double_slash_in_path"] == 1.0
    assert at_url.values["percent_encoded_count"] == 5.0


def test_shortener_and_redirect_param_with_span() -> None:
    short = extract_features("https://bit.ly/3xY9zQa")
    assert short.values["is_url_shortener"] == 1.0

    redir = extract_features("https://auth-check.top/go?next=https%3A%2F%2Fevil.example%2Flogin")
    assert redir.values["has_redirect_param"] == 1.0
    assert redir.redirect_param_span is not None
    frag = redir.normalized.display_url[redir.redirect_param_span[0] : redir.redirect_param_span[1]]
    assert frag.startswith("next=")
