"""Allow/block rule normalization, precedence matching, and targeted cache invalidation.

Precedence invariant:
  1. ``exact_url`` > ``domain`` > ``wildcard_subdomain``
  2. At equal specificity, ``block`` wins ties over ``allow``.
  3. ``*.example.com`` matches ``sub.example.com`` and ``a.b.example.com``,
     never bare ``example.com``.
"""

from __future__ import annotations

from collections.abc import Iterable
import hashlib
from typing import Protocol

from app.cache import VerdictCache
from app.url_normalizer import NormalizedURL, URLValidationError, normalize_url

VALID_LIST_TYPES = frozenset({"allow", "block"})
VALID_MATCH_TYPES = frozenset({"exact_url", "domain", "wildcard_subdomain"})

_SPECIFICITY_RANK = {
    "wildcard_subdomain": 1,
    "domain": 2,
    "exact_url": 3,
}
_LIST_TIE_RANK = {
    "allow": 0,
    "block": 1,
}


class RuleLike(Protocol):
    id: str
    list_type: str
    match_type: str
    pattern: str
    is_active: bool


def normalize_rule_pattern(list_type: str, match_type: str, raw_pattern: str) -> tuple[str, str]:
    """Validate and canonicalize a rule pattern. Returns ``(pattern, host_scope)``."""
    lt = list_type.strip().lower()
    mt = match_type.strip().lower()
    if lt not in VALID_LIST_TYPES:
        raise ValueError(f"Invalid list_type {list_type!r}. Expected 'allow' or 'block'.")
    if mt not in VALID_MATCH_TYPES:
        raise ValueError(
            f"Invalid match_type {match_type!r}. Expected 'exact_url', 'domain', or 'wildcard_subdomain'."
        )
    text = raw_pattern.strip()
    if not text:
        raise ValueError("Rule pattern cannot be empty.")

    if mt == "exact_url":
        try:
            norm = normalize_url(text)
        except URLValidationError as exc:
            raise ValueError(f"Invalid exact_url pattern: {exc}") from exc
        return norm.rule_target_url, norm.host

    if mt == "domain":
        if "://" in text or "/" in text or "*" in text or "?" in text or "#" in text:
            raise ValueError("Domain rules must be a bare hostname without scheme, path, or wildcard.")
        try:
            norm = normalize_url(f"https://{text}/")
        except URLValidationError as exc:
            raise ValueError(f"Invalid domain pattern: {exc}") from exc
        return norm.host, norm.host

    # wildcard_subdomain
    if not text.startswith("*.") or "://" in text or "/" in text or "?" in text or "#" in text:
        raise ValueError("Wildcard rules must use the form '*.example.com'.")
    base = text[2:]
    if "*" in base or "." not in base:
        raise ValueError("Wildcard rules must target a valid multi-label domain (e.g. '*.example.com').")
    try:
        norm = normalize_url(f"https://{base}/")
    except URLValidationError as exc:
        raise ValueError(f"Invalid wildcard domain base: {exc}") from exc
    if norm.is_ip_literal:
        raise ValueError("Wildcard rules cannot be applied to IP addresses.")
    return f"*.{norm.host}", norm.host


def match_rule(norm: NormalizedURL, rules: Iterable[RuleLike]) -> RuleLike | None:
    """Return the highest-precedence matching active rule, with block winning ties."""
    best_rule: RuleLike | None = None
    best_score: tuple[int, int] = (-1, -1)

    for rule in rules:
        if not rule.is_active:
            continue
        matched = False
        if rule.match_type == "exact_url":
            matched = norm.rule_target_url == rule.pattern
        elif rule.match_type == "domain":
            matched = norm.host == rule.pattern
        elif rule.match_type == "wildcard_subdomain":
            base = rule.pattern[2:] if rule.pattern.startswith("*.") else rule.pattern
            matched = norm.host.endswith(f".{base}")

        if not matched:
            continue
        score = (_SPECIFICITY_RANK.get(rule.match_type, 0), _LIST_TIE_RANK.get(rule.list_type, 0))
        if score > best_score:
            best_score = score
            best_rule = rule

    return best_rule


def invalidate_cache_for_rule(cache: VerdictCache, match_type: str, pattern: str) -> int:
    """Immediately invalidate cached verdicts affected by a rule mutation."""
    if match_type == "exact_url":
        url_sha = hashlib.sha256(pattern.encode("utf-8")).hexdigest()
        return cache.invalidate_exact_url(url_sha)
    if match_type == "domain":
        return cache.invalidate_domain(pattern)
    if match_type == "wildcard_subdomain":
        base = pattern[2:] if pattern.startswith("*.") else pattern
        return cache.invalidate_wildcard_subdomain(base)
    return 0
