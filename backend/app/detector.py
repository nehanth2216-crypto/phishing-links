"""Hybrid URL phishing detector combining calibrated ML probability with security rules.

Shared single source of truth used by both ``POST /api/v1/check`` (extension /
admin console) and ``POST /api/v1/public-scan`` (public landing scanner).

Verdict thresholds (0-100 integer scale):
  -  0-29 : SAFE       (verdict='allow', risk_level='LOW')
  - 30-69 : SUSPICIOUS (verdict='warn',  risk_level='MEDIUM')
  - 70-100: PHISHING   (verdict='block', risk_level='HIGH')

All analysis is strictly offline: zero DNS lookups, zero HTTP requests, and
zero page crawling against user-submitted URLs.
"""

from __future__ import annotations

from dataclasses import dataclass
import logging
import math
from typing import Any, Literal

from app.explainer import Explanation, explain_prediction
from app.features import ExtractedFeatures, extract_features
from app.registry import ModelMetadata
from app.url_normalizer import NormalizedURL

logger = logging.getLogger("plc.detector")

SAFE_MAX = 29
SUSPICIOUS_MAX = 69
RESERVED_SIMULATION_TLDS = frozenset({"invalid", "test", "example"})

PredictionLabel = Literal["SAFE", "SUSPICIOUS", "PHISHING"]
RiskLevel = Literal["LOW", "MEDIUM", "HIGH"]
DomainStatus = Literal["official_brand", "reserved_invalid", "ip_literal", "standard"]
VerdictCode = Literal["allow", "warn", "block"]


@dataclass(frozen=True)
class SecurityIndicator:
    """Structured security heuristic signal for transparency and UI display."""

    id: str
    category: str
    severity: Literal["high", "medium", "low", "info"]
    weight: int
    title: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "severity": self.severity,
            "weight": self.weight,
            "title": self.title,
            "description": self.description,
        }


@dataclass(frozen=True)
class HybridAnalysis:
    """Full hybrid analysis result combining ML prediction and security heuristics."""

    extracted: ExtractedFeatures
    explanation: Explanation
    verdict: VerdictCode
    prediction: PredictionLabel
    risk_level: RiskLevel
    risk_score: float
    risk_score_100: int
    ml_confidence: float
    ml_score_100: int
    rule_score_100: int
    domain_status: DomainStatus
    is_simulated_domain: bool
    security_indicators: tuple[SecurityIndicator, ...]
    reasons: tuple[str, ...]
    highlights: list[dict[str, Any]]
    feature_analysis: dict[str, Any]
    score_breakdown: dict[str, Any]


def classify_score_100(score_100: int) -> tuple[VerdictCode, PredictionLabel, RiskLevel]:
    """Map integer 0-100 risk score to unified verdict, label, and level."""
    clamped = max(0, min(100, int(score_100)))
    if clamped <= SAFE_MAX:
        return "allow", "SAFE", "LOW"
    if clamped <= SUSPICIOUS_MAX:
        return "warn", "SUSPICIOUS", "MEDIUM"
    return "block", "PHISHING", "HIGH"


def apply_platt_calibration(raw_prob: float, meta: ModelMetadata | None) -> float:
    """Apply optional Platt sigmoid scaling stored in model metadata metrics."""
    p = min(max(float(raw_prob), 1e-6), 1.0 - 1e-6)
    if meta is None:
        return round(p, 4)
    cal = meta.metrics.get("calibration")
    if not isinstance(cal, dict) or cal.get("method") != "platt_sigmoid":
        return round(p, 4)
    coef = cal.get("coef")
    intercept = cal.get("intercept")
    if not isinstance(coef, (int, float)) or not isinstance(intercept, (int, float)):
        return round(p, 4)
    logit = math.log(p / (1.0 - p))
    calibrated_logit = max(-30.0, min(30.0, float(coef) * logit + float(intercept)))
    cal_prob = 1.0 / (1.0 + math.exp(-calibrated_logit))
    return round(cal_prob, 4)


def _classify_domain_status(norm: NormalizedURL, vals: dict[str, float]) -> tuple[DomainStatus, bool]:
    if norm.is_ip_literal:
        return "ip_literal", False
    if vals["is_official_brand_domain"] >= 0.5:
        return "official_brand", False
    if norm.tld in RESERVED_SIMULATION_TLDS:
        return "reserved_invalid", True
    return "standard", False


def evaluate_security_rules(
    extracted: ExtractedFeatures,
    domain_status: DomainStatus,
    is_simulated_domain: bool,
) -> tuple[list[SecurityIndicator], int, int]:
    """Run multi-signal offline security rules without single-keyword false positives.

    Returns ``(indicators, rule_score_100, strong_family_count)``.
    """
    vals = extracted.values
    norm = extracted.normalized
    brand = extracted.matched_brand
    indicators: list[SecurityIndicator] = []
    strong_families: set[str] = set()

    is_official = domain_status == "official_brand"
    auth_host = int(vals["auth_token_count_host"])
    auth_pq = int(vals["auth_token_count_path_query"])
    hyphen_host = int(vals["hyphen_count_host"])
    brand_score = float(vals["brand_lookalike_score"])
    brand_sub_path = vals["brand_in_subdomain_or_path"] >= 0.5
    plain_http_auth = vals["is_plain_http_with_auth_token"] >= 0.5
    high_risk_tld = vals["is_high_risk_tld"] >= 0.5
    is_ip = vals["is_ipv4_literal"] >= 0.5 or vals["is_ipv6_literal"] >= 0.5
    is_obf_ip = vals["is_obfuscated_ip"] >= 0.5
    has_at = vals["has_at_symbol"] >= 0.5
    has_redirect = vals["has_redirect_param"] >= 0.5
    mixed_script = vals["has_mixed_script_label"] >= 0.5 or vals["confusable_char_count"] >= 1.0
    is_punycode = vals["is_punycode"] >= 0.5
    deep_sub = vals["subdomain_depth"] >= 3.0
    has_encoding_obf = vals["percent_encoded_count"] >= 3.0 or vals["double_slash_in_path"] >= 0.5
    has_port_issue = vals["has_scheme_port_mismatch"] >= 0.5 or vals["has_non_standard_port"] >= 0.5
    is_shortener = vals["is_url_shortener"] >= 0.5
    http_in_host = vals["has_http_token_in_host"] >= 0.5

    # Always add informational notice for RFC 2606 reserved simulation domains (.invalid/.test/.example).
    if is_simulated_domain:
        indicators.append(
            SecurityIndicator(
                id="reserved_simulation_domain",
                category="domain_status",
                severity="info",
                weight=0,
                title=f"Reserved .{norm.tld} domain",
                description=(
                    f"This address uses the reserved '.{norm.tld}' domain, which does not resolve on the public "
                    "internet. It is analyzed strictly by its URL characteristics and is not treated as a verified live site."
                ),
            )
        )

    # Structural spoofing tricks that override even official-looking brand prefixes.
    if has_at:
        strong_families.add("userinfo_at")
        indicators.append(
            SecurityIndicator(
                id="userinfo_at_symbol",
                category="obfuscation",
                severity="high",
                weight=35,
                title="Hidden destination before '@'",
                description="This link uses an '@' symbol to disguise where your browser will actually go.",
            )
        )

    if is_obf_ip:
        strong_families.add("ip_host")
        indicators.append(
            SecurityIndicator(
                id="obfuscated_ip_host",
                category="host",
                severity="high",
                weight=40,
                title="Obfuscated numeric IP address",
                description="This link hides a numeric internet address using encoded formatting.",
            )
        )
    elif is_ip:
        if auth_host + auth_pq > 0 or norm.scheme == "http":
            strong_families.add("ip_host")
            indicators.append(
                SecurityIndicator(
                    id="raw_ip_host",
                    category="host",
                    severity="high",
                    weight=32,
                    title="Numeric IP address host",
                    description="This link points straight to a numeric internet address instead of a trusted domain name.",
                )
            )
        else:
            indicators.append(
                SecurityIndicator(
                    id="raw_ip_host",
                    category="host",
                    severity="medium",
                    weight=24,
                    title="Numeric IP address host",
                    description="This link uses a numeric internet address rather than a named website.",
                )
            )

    if mixed_script:
        strong_families.add("homoglyph")
        indicators.append(
            SecurityIndicator(
                id="unicode_homoglyph",
                category="idn",
                severity="high",
                weight=40,
                title="Look-alike characters detected",
                description="This address swaps or mixes alphabet characters to imitate a legitimate website name.",
            )
        )
    elif is_punycode and not is_official:
        indicators.append(
            SecurityIndicator(
                id="punycode_host",
                category="idn",
                severity="medium",
                weight=18,
                title="Encoded international domain",
                description="This website name uses encoded international text that can obscure the real spelling.",
            )
        )

    # Skip auth/brand penalties on verified official brand domains unless deceptive tricks above occurred.
    if not is_official:
        if brand_score >= 0.78:
            strong_families.add("brand_impersonation")
            brand_label = brand or "a well-known brand"
            indicators.append(
                SecurityIndicator(
                    id="brand_impersonation",
                    category="brand",
                    severity="high",
                    weight=42,
                    title=f"Possible {brand_label} impersonation",
                    description=(
                        f"The website name closely resembles {brand_label} on an unofficial domain, "
                        "a common tactic in credential-stealing links."
                    ),
                )
            )
        elif brand_sub_path:
            strong_families.add("brand_impersonation")
            brand_label = brand or "a well-known brand"
            indicators.append(
                SecurityIndicator(
                    id="brand_in_subdomain_or_path",
                    category="brand",
                    severity="high",
                    weight=30,
                    title=f"{brand_label} used in wrong part of address",
                    description=f"This link places {brand_label} inside a subdomain or path of an unrelated website.",
                )
            )

        if auth_host >= 2:
            strong_families.add("multi_auth_host")
            indicators.append(
                SecurityIndicator(
                    id="multiple_auth_keywords_host",
                    category="keywords",
                    severity="high",
                    weight=30,
                    title="Multiple sign-in or urgency words in domain",
                    description=(
                        "The website name combines multiple account, verification, payment, or urgency terms "
                        "frequently used in phishing links."
                    ),
                )
            )
        elif auth_host == 1:
            indicators.append(
                SecurityIndicator(
                    id="single_auth_keyword_host",
                    category="keywords",
                    severity="low",
                    weight=12,
                    title="Account or sign-in wording in domain",
                    description="The website name contains sign-in or security-related wording.",
                )
            )

        has_context_cue = auth_host >= 1 or brand_score >= 0.78 or brand_sub_path or high_risk_tld or norm.scheme == "http"
        if auth_pq >= 2:
            strong_families.add("auth_path")
            indicators.append(
                SecurityIndicator(
                    id="multiple_auth_keywords_path",
                    category="keywords",
                    severity="medium",
                    weight=18,
                    title="Multiple account/payment terms in path",
                    description="The link path requests multiple sign-in, verification, or payment steps.",
                )
            )
        elif auth_pq == 1 and has_context_cue:
            indicators.append(
                SecurityIndicator(
                    id="auth_keyword_path_contextual",
                    category="keywords",
                    severity="medium",
                    weight=12,
                    title="Sign-in or payment path on flagged address",
                    description="This link leads to a sign-in, verification, or payment page alongside other warning signs.",
                )
            )

        if plain_http_auth:
            strong_families.add("plain_http_auth")
            indicators.append(
                SecurityIndicator(
                    id="plain_http_with_auth",
                    category="transport",
                    severity="medium",
                    weight=18,
                    title="Unencrypted HTTP login or account link",
                    description="This link asks for sign-in, verification, or payment details over unencrypted HTTP.",
                )
            )

        if high_risk_tld:
            indicators.append(
                SecurityIndicator(
                    id="high_risk_tld",
                    category="domain",
                    severity="medium",
                    weight=18,
                    title="High-risk domain ending",
                    description="This website uses a domain ending commonly abused for short-lived scam pages.",
                )
            )

        if http_in_host:
            indicators.append(
                SecurityIndicator(
                    id="http_token_in_host",
                    category="obfuscation",
                    severity="medium",
                    weight=20,
                    title="Misleading 'http' text inside domain",
                    description="The website name contains 'http' wording that can confuse readers about the real address.",
                )
            )

        if hyphen_host >= 2:
            indicators.append(
                SecurityIndicator(
                    id="multiple_hyphens_host",
                    category="structure",
                    severity="medium",
                    weight=14,
                    title="Multiple hyphens in website name",
                    description="This website name chains multiple hyphens, a frequent pattern in look-alike phishing domains.",
                )
            )
        elif hyphen_host == 1 and (auth_host >= 1 or brand_score >= 0.78):
            indicators.append(
                SecurityIndicator(
                    id="hyphenated_auth_host",
                    category="structure",
                    severity="low",
                    weight=6,
                    title="Hyphenated account-themed domain",
                    description="This website name pairs a hyphenated structure with sign-in or brand wording.",
                )
            )

        if deep_sub:
            strong_families.add("deep_subdomain")
            indicators.append(
                SecurityIndicator(
                    id="excessive_subdomains",
                    category="structure",
                    severity="medium",
                    weight=18,
                    title="Excessive nested subdomains",
                    description="This link chains several extra prefixes before the actual website name.",
                )
            )

        if has_encoding_obf:
            indicators.append(
                SecurityIndicator(
                    id="url_obfuscation",
                    category="obfuscation",
                    severity="medium",
                    weight=14,
                    title="Encoded or obfuscated URL path",
                    description="This link uses unusual encoding or extra slashes that obscure its path.",
                )
            )

        if vals["url_len"] >= 100.0 or vals["host_len"] >= 38.0:
            indicators.append(
                SecurityIndicator(
                    id="suspicious_url_length",
                    category="structure",
                    severity="low",
                    weight=10,
                    title="Unusually long URL or host",
                    description="This link is longer than typical addresses, which can hide the true destination.",
                )
            )

        if vals["registrable_label_entropy"] >= 3.45 and len(norm.registrable_domain) >= 14:
            indicators.append(
                SecurityIndicator(
                    id="high_randomness_host",
                    category="structure",
                    severity="low",
                    weight=12,
                    title="Random-looking domain name",
                    description="This website name looks randomly generated rather than a normal organization name.",
                )
            )

        # Compound credential-lure escalation when multiple independent auth signals co-occur
        # (catches generic lures like http://otp-verification.invalid/confirm with no brand name).
        if auth_host >= 2 and auth_pq >= 1 and plain_http_auth:
            strong_families.add("compound_credential_lure")
            indicators.append(
                SecurityIndicator(
                    id="compound_credential_lure",
                    category="keywords",
                    severity="high",
                    weight=16,
                    title="Coordinated credential-theft pattern",
                    description=(
                        "This link combines unencrypted HTTP, multiple sign-in or verification words in the domain, "
                        "and a matching action path."
                    ),
                )
            )

    if has_redirect:
        strong_families.add("redirect_param")
        indicators.append(
            SecurityIndicator(
                id="redirect_parameter",
                category="redirect",
                severity="medium",
                weight=22,
                title="Embedded redirect destination",
                description="This link contains a parameter that can bounce you onward to a different website.",
            )
        )

    if has_port_issue:
        indicators.append(
            SecurityIndicator(
                id="unusual_port",
                category="transport",
                severity="medium",
                weight=16,
                title="Non-standard network port",
                description="This link connects over an unusual port rather than standard web ports.",
            )
        )

    if is_shortener:
        indicators.append(
            SecurityIndicator(
                id="url_shortener",
                category="redirect",
                severity="medium",
                weight=30,
                title="Shortened destination URL",
                description="This link uses a URL shortener, so the final destination cannot be confirmed offline.",
            )
        )

    raw_weight = sum(ind.weight for ind in indicators)
    rule_score_100 = min(100, raw_weight)
    return indicators, rule_score_100, len(strong_families)


def _build_feature_analysis_summary(
    extracted: ExtractedFeatures,
    domain_status: DomainStatus,
    is_simulated_domain: bool,
) -> dict[str, Any]:
    """Build clean human-readable summary flags (no raw ML vector names or entropy floats)."""
    vals = extracted.values
    return {
        "domain_status": domain_status,
        "is_simulated_domain": is_simulated_domain,
        "uses_https": extracted.normalized.scheme == "https",
        "matched_brand": extracted.matched_brand,
        "brand_impersonation_detected": vals["brand_lookalike_score"] >= 0.78 or vals["brand_in_subdomain_or_path"] >= 0.5,
        "suspicious_keyword_count": int(vals["auth_token_count_host"] + vals["auth_token_count_path_query"]),
        "subdomain_count": int(vals["subdomain_depth"]),
        "hyphen_count_in_domain": int(vals["hyphen_count_host"]),
        "uses_ip_address": vals["is_ipv4_literal"] >= 0.5 or vals["is_ipv6_literal"] >= 0.5 or vals["is_obfuscated_ip"] >= 0.5,
        "uses_punycode_or_homoglyph": vals["is_punycode"] >= 0.5 or vals["has_mixed_script_label"] >= 0.5 or vals["confusable_char_count"] >= 1.0,
        "uses_at_symbol": vals["has_at_symbol"] >= 0.5,
        "uses_high_risk_ending": vals["is_high_risk_tld"] >= 0.5,
        "uses_url_shortener": vals["is_url_shortener"] >= 0.5,
        "has_redirect_link": vals["has_redirect_param"] >= 0.5,
        "url_length": int(vals["url_len"]),
    }


def _merge_reasons(
    verdict: VerdictCode,
    explanation: Explanation,
    indicators: list[SecurityIndicator],
    is_simulated_domain: bool,
    norm: NormalizedURL,
) -> tuple[str, ...]:
    if verdict == "allow":
        base = list(explanation.reasons)
        if is_simulated_domain:
            base.append(
                f"Note: '.{norm.tld}' is a reserved non-resolving domain with no phishing indicators found in the address itself."
            )
        return tuple(base[:4])

    # Prioritize high-severity rule descriptions, then ML explanation sentences.
    ordered: list[str] = []
    severity_rank = {"high": 0, "medium": 1, "low": 2, "info": 3}
    for ind in sorted((i for i in indicators if i.severity != "info"), key=lambda i: (severity_rank[i.severity], -i.weight)):
        if ind.description not in ordered:
            ordered.append(ind.description)
        if len(ordered) >= 4:
            break

    for sentence in explanation.reasons:
        if len(ordered) >= 4:
            break
        if sentence not in ordered:
            ordered.append(sentence)

    if is_simulated_domain:
        sim_note = (
            f"Note: '.{norm.tld}' is a reserved simulation domain; this verdict is based on phishing indicators in the URL structure."
        )
        if len(ordered) < 4:
            ordered.append(sim_note)
        else:
            ordered[-1] = sim_note

    if not ordered:
        ordered.append("Several details of this link resemble patterns often used in phishing websites.")
    return tuple(ordered)


def analyze_url_offline(
    norm: NormalizedURL,
    model: Any,
    meta: ModelMetadata,
) -> HybridAnalysis:
    """Execute complete offline hybrid ML + security-rule URL analysis."""
    extracted = extract_features(norm)
    raw_ml_prob = float(model.predict_proba([extracted.vector])[0, 1])
    ml_confidence = apply_platt_calibration(raw_ml_prob, meta)
    ml_score_100 = int(round(ml_confidence * 100))

    domain_status, is_simulated_domain = _classify_domain_status(norm, extracted.values)
    indicators, rule_score_100, strong_family_count = evaluate_security_rules(
        extracted, domain_status, is_simulated_domain
    )

    # Combine calibrated ML probability with security rule score.
    # High-confidence multi-signal phishing indicators cannot be silently overridden by a low ML score.
    floor_applied = "none"
    if domain_status == "official_brand" and rule_score_100 == 0:
        final_score_100 = ml_score_100
        formula = "official_domain_ml_only"
    elif domain_status == "reserved_invalid" and rule_score_100 == 0:
        # RFC 2606 .invalid/.test/.example TLDs never appear in real public feeds;
        # avoid out-of-distribution ML guesses when zero security indicators fire.
        final_score_100 = min(int(round(0.55 * ml_score_100 + 0.45 * rule_score_100)), 20)
        floor_applied = "reserved_tld_no_indicators_cap"
        formula = "min(0.55*ml + 0.45*rules, 20)"
    else:
        blended = int(round(0.55 * ml_score_100 + 0.45 * rule_score_100))
        if strong_family_count >= 2 and rule_score_100 >= 70:
            final_score_100 = max(blended, rule_score_100, 75)
            floor_applied = "high_confidence_multi_signal"
            formula = "max(0.55*ml + 0.45*rules, rules, 75)"
        elif rule_score_100 >= 40:
            weighted_floor = int(round(0.75 * rule_score_100 + 0.25 * ml_score_100))
            final_score_100 = max(blended, weighted_floor)
            floor_applied = "moderate_rule_floor"
            formula = "max(0.55*ml + 0.45*rules, 0.75*rules + 0.25*ml)"
        else:
            final_score_100 = blended
            formula = "0.55*ml + 0.45*rules"

    final_score_100 = max(0, min(100, final_score_100))
    risk_score = round(final_score_100 / 100.0, 4)
    verdict, prediction, risk_level = classify_score_100(final_score_100)

    explanation = explain_prediction(model, extracted, verdict)
    reasons = _merge_reasons(verdict, explanation, indicators, is_simulated_domain, norm)
    highlights = [h.to_dict() for h in explanation.highlights]
    feature_analysis = _build_feature_analysis_summary(extracted, domain_status, is_simulated_domain)
    score_breakdown = {
        "formula": formula,
        "ml_score_100": ml_score_100,
        "ml_confidence_raw": round(raw_ml_prob, 4),
        "rule_score_100": rule_score_100,
        "strong_signal_families": strong_family_count,
        "floor_applied": floor_applied,
        "final_score_100": final_score_100,
    }

    logger.debug(
        "Hybrid URL analysis host=%s pred=%s score=%d ml=%d rules=%d simulated=%s",
        norm.host,
        prediction,
        final_score_100,
        ml_score_100,
        rule_score_100,
        is_simulated_domain,
    )

    return HybridAnalysis(
        extracted=extracted,
        explanation=explanation,
        verdict=verdict,
        prediction=prediction,
        risk_level=risk_level,
        risk_score=risk_score,
        risk_score_100=final_score_100,
        ml_confidence=ml_confidence,
        ml_score_100=ml_score_100,
        rule_score_100=rule_score_100,
        domain_status=domain_status,
        is_simulated_domain=is_simulated_domain,
        security_indicators=tuple(indicators),
        reasons=reasons,
        highlights=highlights,
        feature_analysis=feature_analysis,
        score_breakdown=score_breakdown,
    )
