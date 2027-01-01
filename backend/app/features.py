"""Offline lexical, structural, brand-lookalike, and IDN URL feature extractor.

Schema version ``v1`` produces a deterministic vector of 39 numeric features
with zero network calls, relying exclusively on bundled catalogs in ``app/data``.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
import json
import math
from pathlib import Path
import re
import unicodedata
from urllib.parse import parse_qsl, unquote

from app.url_normalizer import DEFAULT_PORTS, NormalizedURL, normalize_url

FEATURE_SCHEMA_VERSION = "v1"

FEATURE_NAMES: tuple[str, ...] = (
    # Lengths & ratios
    "url_len",
    "host_len",
    "path_len",
    "query_len",
    "digit_ratio_url",
    "digit_ratio_host",
    "special_char_ratio",
    "uppercase_ratio_raw",
    "subdomain_depth",
    "max_label_len",
    "hyphen_count_host",
    "query_param_count",
    "percent_encoded_count",
    "double_slash_in_path",
    # Shannon entropy
    "host_entropy",
    "registrable_label_entropy",
    "path_entropy",
    "url_entropy",
    # Suspicious tokens
    "auth_token_count_host",
    "auth_token_count_path_query",
    "has_http_token_in_host",
    "is_plain_http_with_auth_token",
    # Brand lookalikes & official exemptions
    "is_official_brand_domain",
    "brand_lookalike_score",
    "brand_in_subdomain_or_path",
    # TLD risk
    "is_high_risk_tld",
    "tld_len",
    # IP / obfuscated hosts
    "is_ipv4_literal",
    "is_ipv6_literal",
    "is_obfuscated_ip",
    # Userinfo & ports
    "has_at_symbol",
    "has_non_standard_port",
    "has_scheme_port_mismatch",
    # Punycode / IDN / mixed scripts
    "is_punycode",
    "has_non_ascii_idn",
    "has_mixed_script_label",
    "confusable_char_count",
    # Shorteners & redirects
    "is_url_shortener",
    "has_redirect_param",
)

_DATA_DIR = Path(__file__).resolve().parent / "data"
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_SHORT_EXACT_BRAND_TOKENS = frozenset({"sbi", "pnb"})
_PERCENT_TOKEN_RE = re.compile(r"%[0-9a-fA-F]{2}")
_EMBEDDED_URL_RE = re.compile(r"(?:https?://|//)[a-z0-9.-]+\.[a-z]{2,}", re.IGNORECASE)
_SPECIAL_CHARS = frozenset("-_@?=&#%;:,.!$~*()+'")


@dataclass(frozen=True)
class _BrandCatalog:
    official_domains: frozenset[str]
    token_to_brand: dict[str, str]


@dataclass(frozen=True)
class _StaticCatalogs:
    brands: _BrandCatalog
    high_risk_tlds: frozenset[str]
    url_shorteners: frozenset[str]
    auth_tokens: frozenset[str]
    redirect_params: frozenset[str]
    skeleton_map: dict[str, str]
    digraph_map: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ExtractedFeatures:
    """Numeric feature vector plus auxiliary context for plain-English reasons."""

    normalized: NormalizedURL
    values: dict[str, float]
    vector: tuple[float, ...]
    matched_brand: str | None
    matched_official_domain: str | None
    redirect_param_span: tuple[int, int] | None


@lru_cache(maxsize=1)
def _load_catalogs() -> _StaticCatalogs:
    brands_raw = json.loads((_DATA_DIR / "brand_domains.json").read_text(encoding="utf-8"))
    official_domains: set[str] = set()
    token_to_brand: dict[str, str] = {}
    for entry in brands_raw["brands"]:
        name = entry["name"]
        for dom in entry["official_domains"]:
            official_domains.add(dom.lower())
        for tok in entry["tokens"]:
            token_to_brand[tok.lower()] = name

    tlds_raw = json.loads((_DATA_DIR / "tlds.json").read_text(encoding="utf-8"))
    conf_raw = json.loads((_DATA_DIR / "confusables.json").read_text(encoding="utf-8"))

    return _StaticCatalogs(
        brands=_BrandCatalog(
            official_domains=frozenset(official_domains),
            token_to_brand=token_to_brand,
        ),
        high_risk_tlds=frozenset(t.lower() for t in tlds_raw["high_risk_tlds"]),
        url_shorteners=frozenset(s.lower() for s in tlds_raw["url_shorteners"]),
        auth_tokens=frozenset(t.lower() for t in tlds_raw["auth_tokens"]),
        redirect_params=frozenset(p.lower() for p in tlds_raw["redirect_params"]),
        skeleton_map=dict(conf_raw["skeleton_map"]),
        digraph_map=tuple(conf_raw["digraph_map"].items()),
    )


def shannon_entropy(text: str) -> float:
    """Compute base-2 Shannon entropy of a string."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _to_skeleton(text: str, catalogs: _StaticCatalogs) -> tuple[str, int]:
    """Map Unicode homoglyphs and leet digits to an ASCII skeleton.

    Returns ``(skeleton_text, confusable_char_count)``.
    """
    nfkc = unicodedata.normalize("NFKC", text).lower()
    out: list[str] = []
    confusables = 0
    for ch in nfkc:
        mapped = catalogs.skeleton_map.get(ch)
        if mapped is not None:
            out.append(mapped)
            if ch != mapped and ord(ch) > 127:
                confusables += 1
        else:
            out.append(ch)
    skeleton = "".join(out)
    for digraph, replacement in catalogs.digraph_map:
        if digraph in skeleton:
            skeleton = skeleton.replace(digraph, replacement)
    return skeleton, confusables


def _levenshtein_and_damerau(a: str, b: str) -> tuple[int, int]:
    """Return ``(levenshtein_distance, optimal_string_alignment_distance)``."""
    la, lb = len(a), len(b)
    if a == b:
        return 0, 0
    if not la or not lb:
        return max(la, lb), max(la, lb)

    lev = [[0] * (lb + 1) for _ in range(la + 1)]
    osa = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        lev[i][0] = i
        osa[i][0] = i
    for j in range(lb + 1):
        lev[0][j] = j
        osa[0][j] = j

    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            lev[i][j] = min(lev[i - 1][j] + 1, lev[i][j - 1] + 1, lev[i - 1][j - 1] + cost)
            osa[i][j] = min(osa[i - 1][j] + 1, osa[i][j - 1] + 1, osa[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                osa[i][j] = min(osa[i][j], osa[i - 2][j - 2] + 1)

    return lev[la][lb], osa[la][lb]


def _char_script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    if "HEBREW" in name:
        return "HEBREW"
    if "ARABIC" in name:
        return "ARABIC"
    if "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name:
        return "CJK"
    if "DEVANAGARI" in name:
        return "DEVANAGARI"
    return "OTHER"


def _has_mixed_script_label(unicode_host: str) -> bool:
    for label in unicode_host.split("."):
        scripts = {s for s in (_char_script(ch) for ch in label) if s is not None}
        if len(scripts) > 1:
            return True
    return False


def _match_official_domain(host: str, is_ip_literal: bool, catalogs: _StaticCatalogs) -> str | None:
    if is_ip_literal:
        return None
    for official in catalogs.brands.official_domains:
        if host == official or host.endswith(f".{official}"):
            return official
    return None


def _registrable_label(norm: NormalizedURL) -> str:
    if norm.is_ip_literal or not norm.registrable_domain:
        return norm.host
    if norm.tld and norm.registrable_domain.endswith(f".{norm.tld}"):
        return norm.registrable_domain[: -(len(norm.tld) + 1)]
    return norm.registrable_domain.split(".", 1)[0]


def _score_brand_impersonation(
    norm: NormalizedURL,
    catalogs: _StaticCatalogs,
    official_domain: str | None,
) -> tuple[float, float, str | None, int]:
    """Compute ``(brand_lookalike_score, brand_in_sub_or_path, brand_name, host_confusables)``."""
    unicode_host_no_tld = norm.unicode_host
    if norm.tld and not norm.is_ip_literal and norm.unicode_host.endswith(f".{norm.tld}"):
        unicode_host_no_tld = norm.unicode_host[: -(len(norm.tld) + 1)]

    _, host_confusables = _to_skeleton(unicode_host_no_tld, catalogs)
    if official_domain is not None or norm.is_ip_literal:
        return 0.0, 0.0, None, host_confusables

    # Decode registrable label in Unicode to catch IDN homoglyphs (e.g., Cyrillic "аpple").
    reg_unicode = norm.unicode_host
    if norm.tld and norm.unicode_host.endswith(f".{norm.tld}"):
        prefix = norm.unicode_host[: -(len(norm.tld) + 1)]
        reg_unicode = prefix.rsplit(".", 1)[-1]

    reg_tokens = [
        t for t in _TOKEN_SPLIT_RE.split(_to_skeleton(reg_unicode, catalogs)[0])
        if len(t) >= 4 or t in _SHORT_EXACT_BRAND_TOKENS
    ]
    raw_reg_tokens = [
        t for t in re.split(r"[-._]", reg_unicode)
        if len(t) >= 4 or t.lower() in _SHORT_EXACT_BRAND_TOKENS
    ]

    best_score = 0.0
    matched_brand: str | None = None

    # Compare both whole registrable label (sans hyphens) and individual hyphenated tokens.
    candidates: set[tuple[str, str]] = set()
    for raw_tok in raw_reg_tokens:
        skel, _ = _to_skeleton(raw_tok, catalogs)
        candidates.add((raw_tok, skel))
    joined_raw = reg_unicode.replace("-", "")
    if joined_raw:
        joined_skel, _ = _to_skeleton(joined_raw, catalogs)
        candidates.add((joined_raw, joined_skel))
    for skel in reg_tokens:
        candidates.add((skel, skel))

    for raw_tok, skel_tok in candidates:
        for brand_tok, brand_name in catalogs.brands.token_to_brand.items():
            if len(brand_tok) < 4:
                # Allow exact hyphen/label matches only for curated short bank acronyms (e.g., sbi-secure-login).
                if brand_tok in _SHORT_EXACT_BRAND_TOKENS and raw_tok.lower() == brand_tok:
                    if best_score < 1.0:
                        best_score = 1.0
                        matched_brand = brand_name
                continue
            if skel_tok == brand_tok:
                if best_score < 1.0:
                    best_score = 1.0
                    matched_brand = brand_name
                continue
            # Also catch brand embedded directly inside an unhyphenated label (e.g. paypalverify.top).
            if len(brand_tok) >= 5 and brand_tok in skel_tok and len(skel_tok) > len(brand_tok):
                score = 0.92
                if score > best_score:
                    best_score = score
                    matched_brand = brand_name
                continue

            if len(brand_tok) < 5 or abs(len(skel_tok) - len(brand_tok)) > 2:
                continue
            lev, osa = _levenshtein_and_damerau(skel_tok, brand_tok)
            max_len = max(len(skel_tok), len(brand_tok))
            sim = 1.0 - (osa / max_len)
            is_transposition = osa == 1 and lev == 2
            is_indel = abs(len(skel_tok) - len(brand_tok)) == 1 and osa == 1
            is_long_close_sub = len(brand_tok) >= 7 and osa <= 1
            has_confusable_shift = raw_tok != skel_tok and osa <= 1
            if (is_transposition or is_indel or is_long_close_sub or has_confusable_shift) and sim >= 0.78:
                if sim > best_score:
                    best_score = sim
                    matched_brand = brand_name

    # Check brand tokens in subdomain (skeletonized to catch paypa1/pаypal/rnicrosoft)
    # and exact word tokens in path of a non-official host.
    sub_skeleton, _ = _to_skeleton(norm.subdomain.lower(), catalogs)
    sub_tokens = {t for t in _TOKEN_SPLIT_RE.split(sub_skeleton) if len(t) >= 4}
    sub_tokens.update(t for t in _TOKEN_SPLIT_RE.split(norm.subdomain.lower()) if len(t) >= 4)
    path_tokens = {t for t in _TOKEN_SPLIT_RE.split(unquote(norm.path).lower()) if len(t) >= 4}
    combined_tokens = sub_tokens | path_tokens

    raw_sub_tokens = {t for t in _TOKEN_SPLIT_RE.split(norm.subdomain.lower()) if t}
    raw_path_tokens = {t for t in _TOKEN_SPLIT_RE.split(unquote(norm.path).lower()) if t}
    brand_in_sub_or_path = 0.0
    for brand_tok, brand_name in catalogs.brands.token_to_brand.items():
        if len(brand_tok) < 4:
            if brand_tok in _SHORT_EXACT_BRAND_TOKENS and (brand_tok in raw_sub_tokens or brand_tok in raw_path_tokens):
                brand_in_sub_or_path = 1.0
                if matched_brand is None:
                    matched_brand = brand_name
                break
            continue
        if brand_tok in combined_tokens:
            brand_in_sub_or_path = 1.0
            if matched_brand is None:
                matched_brand = brand_name
            break

    return round(best_score, 4), brand_in_sub_or_path, matched_brand, host_confusables


def _count_auth_tokens(text: str, auth_tokens: frozenset[str]) -> int:
    tokens = [t for t in _TOKEN_SPLIT_RE.split(text.lower()) if t]
    # Also check hyphenated pairs like "log-in" / "sign-in".
    hits = sum(1 for tok in tokens if tok in auth_tokens)
    lower = text.lower()
    for compound in ("log-in", "sign-in"):
        if compound in lower:
            hits += 1
    return hits


def _detect_redirect_param(norm: NormalizedURL, redirect_params: frozenset[str]) -> tuple[bool, tuple[int, int] | None]:
    if not norm.query or norm.query_span is None:
        return False, None
    pairs = parse_qsl(norm.query, keep_blank_values=True)
    for key, val in pairs:
        if key.lower() not in redirect_params:
            continue
        decoded = unquote(unquote(val))
        if _EMBEDDED_URL_RE.search(decoded) or decoded.lower().startswith(("http:", "https:")):
            # Locate the parameter substring inside display_url for UI highlighting.
            marker = f"{key}="
            idx = norm.display_url.lower().find(marker.lower(), norm.query_span[0])
            if idx != -1:
                end = norm.display_url.find("&", idx)
                span = (idx, len(norm.display_url) if end == -1 else end)
            else:
                span = norm.query_span
            return True, span
    return False, None


def extract_features(url_or_normalized: str | NormalizedURL) -> ExtractedFeatures:
    """Extract the v1 offline feature vector from a raw or already-normalized URL."""
    norm = url_or_normalized if isinstance(url_or_normalized, NormalizedURL) else normalize_url(url_or_normalized)
    catalogs = _load_catalogs()

    url_str = norm.normalized_url
    host = norm.host
    path_and_query = f"{norm.path}?{norm.query}" if norm.query else norm.path
    reg_label = _registrable_label(norm)

    url_len = float(len(url_str))
    host_len = float(len(host))
    path_len = float(len(norm.path))
    query_len = float(len(norm.query))

    digits_url = sum(ch.isdigit() for ch in url_str)
    digits_host = sum(ch.isdigit() for ch in host)
    special_url = sum(ch in _SPECIAL_CHARS for ch in url_str)
    alpha_raw = [ch for ch in norm.raw_url if ch.isalpha()]
    upper_raw = sum(ch.isupper() for ch in alpha_raw)

    labels = host.split(".") if (not norm.is_ip_literal and host) else []
    subdomain_depth = float(len(norm.subdomain.split("."))) if norm.subdomain else 0.0
    max_label_len = float(max((len(lbl) for lbl in labels), default=len(host)))
    hyphen_count_host = float(host.count("-"))
    query_param_count = float(len(parse_qsl(norm.query, keep_blank_values=True))) if norm.query else 0.0
    percent_encoded_count = float(len(_PERCENT_TOKEN_RE.findall(norm.raw_url)))
    double_slash_in_path = 1.0 if "//" in norm.raw_path else 0.0

    host_entropy = round(shannon_entropy(host), 4)
    reg_label_entropy = round(shannon_entropy(reg_label), 4)
    path_entropy = round(shannon_entropy(norm.path), 4)
    url_entropy = round(shannon_entropy(url_str), 4)

    auth_host = float(_count_auth_tokens(host, catalogs.auth_tokens))
    auth_pq = float(_count_auth_tokens(unquote(path_and_query), catalogs.auth_tokens))
    has_http_token_in_host = 1.0 if ("http" in host.lower() or "https" in host.lower()) else 0.0
    is_plain_http_with_auth = 1.0 if (norm.scheme == "http" and (auth_host + auth_pq) > 0) else 0.0

    official_domain = _match_official_domain(host, norm.is_ip_literal, catalogs)
    brand_score, brand_sub_path, matched_brand, host_confusables = _score_brand_impersonation(
        norm, catalogs, official_domain
    )

    is_high_risk_tld = 1.0 if norm.tld in catalogs.high_risk_tlds else 0.0
    tld_len = float(len(norm.tld))

    is_ipv4 = 1.0 if (norm.ip_version == 4 and not norm.is_obfuscated_ip) else 0.0
    is_ipv6 = 1.0 if norm.ip_version == 6 else 0.0
    is_obf_ip = 1.0 if norm.is_obfuscated_ip else 0.0

    has_at = 1.0 if norm.has_at_symbol else 0.0
    has_non_std_port = 1.0 if norm.port is not None else 0.0
    has_scheme_port_mismatch = 1.0 if (
        (norm.scheme == "https" and norm.explicit_port == DEFAULT_PORTS["http"])
        or (norm.scheme == "http" and norm.explicit_port == DEFAULT_PORTS["https"])
    ) else 0.0

    is_punycode = 1.0 if any(lbl.startswith("xn--") for lbl in labels) else 0.0
    has_non_ascii_idn = 1.0 if any(ord(ch) > 127 for ch in norm.unicode_host) else 0.0
    has_mixed_script = 1.0 if _has_mixed_script_label(norm.unicode_host) else 0.0
    confusable_count = float(host_confusables if official_domain is None else 0)

    is_shortener = 1.0 if norm.registrable_domain in catalogs.url_shorteners else 0.0
    has_redirect, redirect_span = _detect_redirect_param(norm, catalogs.redirect_params)

    values: dict[str, float] = {
        "url_len": url_len,
        "host_len": host_len,
        "path_len": path_len,
        "query_len": query_len,
        "digit_ratio_url": round(digits_url / max(len(url_str), 1), 4),
        "digit_ratio_host": round(digits_host / max(len(host), 1), 4),
        "special_char_ratio": round(special_url / max(len(url_str), 1), 4),
        "uppercase_ratio_raw": round(upper_raw / max(len(alpha_raw), 1), 4),
        "subdomain_depth": subdomain_depth,
        "max_label_len": max_label_len,
        "hyphen_count_host": hyphen_count_host,
        "query_param_count": query_param_count,
        "percent_encoded_count": percent_encoded_count,
        "double_slash_in_path": double_slash_in_path,
        "host_entropy": host_entropy,
        "registrable_label_entropy": reg_label_entropy,
        "path_entropy": path_entropy,
        "url_entropy": url_entropy,
        "auth_token_count_host": auth_host,
        "auth_token_count_path_query": auth_pq,
        "has_http_token_in_host": has_http_token_in_host,
        "is_plain_http_with_auth_token": is_plain_http_with_auth,
        "is_official_brand_domain": 1.0 if official_domain is not None else 0.0,
        "brand_lookalike_score": brand_score,
        "brand_in_subdomain_or_path": brand_sub_path,
        "is_high_risk_tld": is_high_risk_tld,
        "tld_len": tld_len,
        "is_ipv4_literal": is_ipv4,
        "is_ipv6_literal": is_ipv6,
        "is_obfuscated_ip": is_obf_ip,
        "has_at_symbol": has_at,
        "has_non_standard_port": has_non_std_port,
        "has_scheme_port_mismatch": has_scheme_port_mismatch,
        "is_punycode": is_punycode,
        "has_non_ascii_idn": has_non_ascii_idn,
        "has_mixed_script_label": has_mixed_script,
        "confusable_char_count": confusable_count,
        "is_url_shortener": is_shortener,
        "has_redirect_param": 1.0 if has_redirect else 0.0,
    }

    vector = tuple(values[name] for name in FEATURE_NAMES)
    return ExtractedFeatures(
        normalized=norm,
        values=values,
        vector=vector,
        matched_brand=matched_brand,
        matched_official_domain=official_domain,
        redirect_param_span=redirect_span,
    )
