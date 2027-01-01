"""Unit tests for allow/block rule normalization, precedence, and tie-breaking."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from app.rules import match_rule, normalize_rule_pattern
from app.url_normalizer import normalize_url


@dataclass
class _Rule:
    id: str
    list_type: str
    match_type: str
    pattern: str
    is_active: bool = True


def test_normalize_rule_patterns() -> None:
    pat, scope = normalize_rule_pattern("block", "exact_url", "HTTPS://Evil.COM:443/a/../b#frag")
    assert pat == "https://evil.com/b"
    assert scope == "evil.com"

    pat, scope = normalize_rule_pattern("allow", "domain", "Login.Example.COM.")
    assert pat == "login.example.com"
    assert scope == "login.example.com"

    pat, scope = normalize_rule_pattern("block", "wildcard_subdomain", "*.Phish.TOP")
    assert pat == "*.phish.top"
    assert scope == "phish.top"


@pytest.mark.parametrize(
    ("mt", "bad_pattern"),
    [
        ("domain", "https://example.com/"),
        ("domain", "*.example.com"),
        ("wildcard_subdomain", "example.com"),
        ("wildcard_subdomain", "*.com"),
        ("wildcard_subdomain", "*.*.example.com"),
        ("wildcard_subdomain", "*.192.0.2.1"),
        ("exact_url", "javascript:alert(1)"),
    ],
)
def test_rejects_invalid_rule_patterns(mt: str, bad_pattern: str) -> None:
    with pytest.raises(ValueError):
        normalize_rule_pattern("block", mt, bad_pattern)


def test_precedence_and_block_wins_ties() -> None:
    rules = [
        _Rule("w-allow", "allow", "wildcard_subdomain", "*.example.com"),
        _Rule("w-block", "block", "wildcard_subdomain", "*.example.com"),
        _Rule("d-allow", "allow", "domain", "portal.example.com"),
        _Rule("d-block", "block", "domain", "bad.example.com"),
        _Rule("e-allow", "allow", "exact_url", "https://bad.example.com/safe"),
    ]

    # Equal specificity wildcard tie -> block wins.
    sub = match_rule(normalize_url("https://other.example.com/"), rules)
    assert sub is not None and sub.id == "w-block"

    # Wildcard *.example.com must NOT match bare example.com.
    assert match_rule(normalize_url("https://example.com/"), rules) is None

    # More specific domain allow overrides wildcard block.
    portal = match_rule(normalize_url("https://portal.example.com/login"), rules)
    assert portal is not None and portal.id == "d-allow"

    # More specific exact_url allow overrides domain block.
    carveout = match_rule(normalize_url("https://bad.example.com/safe"), rules)
    assert carveout is not None and carveout.id == "e-allow"

    # Other paths on bad.example.com remain blocked.
    blocked = match_rule(normalize_url("https://bad.example.com/login"), rules)
    assert blocked is not None and blocked.id == "d-block"

    # Inactive rule is ignored.
    inactive_only = [_Rule("off", "block", "domain", "example.com", is_active=False)]
    assert match_rule(normalize_url("https://example.com/"), inactive_only) is None
