"""Unit tests for deterministic URL normalization and validation."""

from __future__ import annotations

import pytest

from app.url_normalizer import (
    MAX_URL_LENGTH,
    URLValidationError,
    defang_url,
    normalize_url,
)


def test_strips_fragment_lowercases_and_removes_default_ports() -> None:
    norm = normalize_url("HTTPS://Example.COM:443/Path/Sub/../Final?a=1%2f2#section")
    assert norm.scheme == "https"
    assert norm.host == "example.com"
    assert norm.port is None
    assert norm.explicit_port == 443
    assert norm.path == "/Path/Final"
    assert norm.query == "a=1%2F2"
    assert norm.normalized_url == "https://example.com/Path/Final?a=1%2F2"
    assert "#" not in norm.normalized_url


def test_http_default_port_stripped_and_scheme_mismatch_preserved() -> None:
    http_80 = normalize_url("http://example.com:80")
    assert http_80.port is None
    assert http_80.normalized_url == "http://example.com/"

    https_80 = normalize_url("https://example.com:80/login")
    assert https_80.port == 80
    assert https_80.explicit_port == 80
    assert https_80.normalized_url == "https://example.com:80/login"


def test_trailing_dot_and_idna_punycode_consistency() -> None:
    a = normalize_url("https://m\u00fcnchen.de./info")
    b = normalize_url("https://xn--mnchen-3ya.de/info")
    assert a.host == b.host == "xn--mnchen-3ya.de"
    assert a.unicode_host == b.unicode_host == "m\u00fcnchen.de"
    assert a.url_sha256 == b.url_sha256


def test_multipart_public_suffix_extraction() -> None:
    uk = normalize_url("https://login.evil.co.uk/verify")
    assert uk.subdomain == "login"
    assert uk.registrable_domain == "evil.co.uk"
    assert uk.tld == "co.uk"

    gh = normalize_url("https://phish.github.io/form")
    assert gh.subdomain == ""
    assert gh.registrable_domain == "phish.github.io"
    assert gh.tld == "github.io"


def test_userinfo_at_symbol_separates_real_host() -> None:
    norm = normalize_url("https://microsoft.com@evil-login.top/signin")
    assert norm.has_at_symbol is True
    assert norm.has_userinfo is True
    assert norm.userinfo == "microsoft.com"
    assert norm.host == "evil-login.top"
    assert norm.rule_target_url == "https://evil-login.top/signin"
    assert "@" in norm.display_url
    assert norm.userinfo_span is not None
    assert norm.display_url[norm.userinfo_span[0] : norm.userinfo_span[1]] == "microsoft.com@"

    empty_ui = normalize_url("https://@evil.example/")
    assert empty_ui.has_at_symbol is True
    assert empty_ui.host == "evil.example"


@pytest.mark.parametrize(
    ("raw", "expected_host", "ip_ver", "obfuscated"),
    [
        ("http://198.51.100.42/login", "198.51.100.42", 4, False),
        ("http://[2001:db8::1]:8080/auth", "2001:db8::1", 6, False),
        ("http://3325256746/verify", "198.51.100.42", 4, True),
        ("http://0xc633642a/verify", "198.51.100.42", 4, True),
        ("http://0306.063.100.42/verify", "198.51.100.42", 4, True),
        ("http://127.1/admin", "127.0.0.1", 4, True),
    ],
)
def test_ip_and_obfuscated_ipv4_literals(
    raw: str, expected_host: str, ip_ver: int, obfuscated: bool
) -> None:
    norm = normalize_url(raw)
    assert norm.is_ip_literal is True
    assert norm.host == expected_host
    assert norm.ip_version == ip_ver
    assert norm.is_obfuscated_ip is obfuscated


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///C:/Windows/System32/drivers/etc/hosts",
        "chrome://settings",
        "about:blank",
        "ftp://example.com/file",
        "https://example.com/a\r\nb",
        "https://example.com/a\x00b",
        "https://trusted.com\\@evil.com/",
        "https://example.com:99999/",
        "https://example.com:abc/",
        "https://.example.com/",
        "https://xn--invalid-punycode-999999999.com/",
        "https://example.com/" + ("a" * MAX_URL_LENGTH),
    ],
)
def test_rejects_unsafe_or_malformed_urls(bad_url: str) -> None:
    with pytest.raises(URLValidationError):
        normalize_url(bad_url)


def test_defang_url() -> None:
    assert defang_url("https://evil.example.top/login") == "hxxps://evil[.]example[.]top/login"
    assert defang_url("http://198.51.100.4/a.php") == "hxxp://198[.]51[.]100[.]4/a.php"
