"""Exact additive tree-path explainer and plain-English reason generator.

Computes Saabas per-feature log-odds contributions across all boosted trees in
a scikit-learn ``GradientBoostingClassifier``. Ensures:
  1. ``bias + sum(contributions.values()) == model.decision_function(X)[0]``
  2. User-facing ``reasons`` contain plain sentences with zero raw feature names
     or numeric scores; raw values remain admin-only.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier

from app.features import FEATURE_NAMES, ExtractedFeatures

MAX_USER_REASONS = 4

# Maps features to user-facing plain-English group IDs so similar signals don't repeat.
_FEATURE_GROUP: dict[str, str] = {
    "brand_lookalike_score": "brand_lookalike",
    "brand_in_subdomain_or_path": "brand_path",
    "has_mixed_script_label": "homoglyph",
    "confusable_char_count": "homoglyph",
    "is_punycode": "punycode",
    "has_non_ascii_idn": "punycode",
    "is_obfuscated_ip": "ip_host",
    "is_ipv4_literal": "ip_host",
    "is_ipv6_literal": "ip_host",
    "has_at_symbol": "at_symbol",
    "has_non_standard_port": "port",
    "has_scheme_port_mismatch": "port",
    "is_plain_http_with_auth_token": "plain_http_auth",
    "auth_token_count_host": "auth_words_host",
    "auth_token_count_path_query": "auth_words_path",
    "has_http_token_in_host": "http_in_host",
    "is_high_risk_tld": "risky_tld",
    "is_url_shortener": "shortener",
    "has_redirect_param": "redirect",
    "host_entropy": "random_host",
    "registrable_label_entropy": "random_host",
    "subdomain_depth": "deep_subdomain",
    "hyphen_count_host": "hyphens",
    "digit_ratio_host": "digits_host",
    "digit_ratio_url": "digits_url",
    "url_len": "long_url",
    "host_len": "long_host",
    "path_len": "long_path",
    "query_len": "long_query",
    "max_label_len": "long_label",
    "percent_encoded_count": "encoding",
    "double_slash_in_path": "double_slash",
    "special_char_ratio": "special_chars",
    "uppercase_ratio_raw": "uppercase",
    "query_param_count": "many_params",
    "path_entropy": "random_path",
    "url_entropy": "random_url",
    "tld_len": "unusual_tld_len",
    "is_official_brand_domain": "official_brand",
}

# Only emit a plain-English warning for a feature when its extracted value indicates the risk cue.
_POSITIVE_ONLY_CHECK = {
    "brand_lookalike_score": lambda v: v >= 0.78,
    "brand_in_subdomain_or_path": lambda v: v >= 0.5,
    "has_mixed_script_label": lambda v: v >= 0.5,
    "confusable_char_count": lambda v: v >= 1.0,
    "is_punycode": lambda v: v >= 0.5,
    "has_non_ascii_idn": lambda v: v >= 0.5,
    "is_obfuscated_ip": lambda v: v >= 0.5,
    "is_ipv4_literal": lambda v: v >= 0.5,
    "is_ipv6_literal": lambda v: v >= 0.5,
    "has_at_symbol": lambda v: v >= 0.5,
    "has_non_standard_port": lambda v: v >= 0.5,
    "has_scheme_port_mismatch": lambda v: v >= 0.5,
    "is_plain_http_with_auth_token": lambda v: v >= 0.5,
    "auth_token_count_host": lambda v: v >= 1.0,
    "auth_token_count_path_query": lambda v: v >= 1.0,
    "has_http_token_in_host": lambda v: v >= 0.5,
    "is_high_risk_tld": lambda v: v >= 0.5,
    "is_url_shortener": lambda v: v >= 0.5,
    "has_redirect_param": lambda v: v >= 0.5,
    "host_entropy": lambda v: v >= 3.6,
    "registrable_label_entropy": lambda v: v >= 3.3,
    "subdomain_depth": lambda v: v >= 3.0,
    "hyphen_count_host": lambda v: v >= 2.0,
    "digit_ratio_host": lambda v: v >= 0.25,
    "url_len": lambda v: v >= 90.0,
    "host_len": lambda v: v >= 35.0,
    "max_label_len": lambda v: v >= 25.0,
    "percent_encoded_count": lambda v: v >= 3.0,
    "double_slash_in_path": lambda v: v >= 0.5,
    "query_param_count": lambda v: v >= 5.0,
}


@dataclass(frozen=True)
class HighlightSpan:
    """Character range in ``display_url`` for highlighting suspicious parts."""

    start: int
    end: int
    part: str
    label: str

    def to_dict(self) -> dict[str, Any]:
        return {"start": self.start, "end": self.end, "part": self.part, "label": self.label}


@dataclass(frozen=True)
class Explanation:
    """Structured explanation separating plain user text from technical admin details."""

    bias: float
    raw_margin: float
    contributions: dict[str, float]
    reasons: tuple[str, ...]
    highlights: tuple[HighlightSpan, ...]


def compute_tree_contributions(
    model: GradientBoostingClassifier,
    vector: tuple[float, ...],
    feature_names: tuple[str, ...] = FEATURE_NAMES,
) -> tuple[float, float, dict[str, float]]:
    """Compute exact additive decision-path contributions for one binary sample.

    Returns ``(bias, raw_margin, contributions_by_feature)``.
    """
    x_row = np.asarray(vector, dtype=np.float64).reshape(1, -1)
    init_raw = float(model._raw_predict_init(x_row)[0, 0])  # noqa: SLF001
    lr = float(model.learning_rate)

    bias = init_raw
    contribs = np.zeros(len(feature_names), dtype=np.float64)

    for stage in model.estimators_:
        tree = stage[0].tree_
        node = 0
        bias += lr * float(tree.value[node, 0, 0])
        while tree.feature[node] != -2:  # -2 == TREE_UNDEFINED (leaf node)
            feat_idx = int(tree.feature[node])
            threshold = float(tree.threshold[node])
            child = int(tree.children_left[node] if x_row[0, feat_idx] <= threshold else tree.children_right[node])
            delta = float(tree.value[child, 0, 0]) - float(tree.value[node, 0, 0])
            contribs[feat_idx] += lr * delta
            node = child

    raw_margin = float(model.decision_function(x_row)[0])
    contrib_map = {name: round(float(val), 6) for name, val in zip(feature_names, contribs)}
    return float(bias), raw_margin, contrib_map


def _render_group_sentence(group: str, extracted: ExtractedFeatures) -> str | None:
    brand = extracted.matched_brand
    templates: dict[str, str] = {
        "brand_lookalike": (
            f"The website address looks very similar to {brand}, which is often used to impersonate trusted services."
            if brand
            else "The website address closely mimics a well-known brand name."
        ),
        "brand_path": (
            f"This link mentions {brand} inside an unrelated website address."
            if brand
            else "This link places a familiar brand name inside an unrelated website address."
        ),
        "homoglyph": "This address mixes or swaps look-alike characters to disguise the real website name.",
        "punycode": "This address uses encoded international characters that can hide what the site really says.",
        "ip_host": "This link points directly to a numeric internet address instead of a named website.",
        "at_symbol": "This link contains an '@' symbol, a trick that can hide the real destination website.",
        "port": "This link connects through an unusual network port rather than standard web ports.",
        "plain_http_auth": "This link mentions signing in or account details over an unencrypted connection.",
        "auth_words_host": "The website name uses urgent sign-in or account wording commonly seen in scam links.",
        "auth_words_path": "This link points to a sign-in or payment request on an unfamiliar website.",
        "http_in_host": "The website name includes 'http' wording, which can trick readers about where it leads.",
        "risky_tld": "This website ends in an uncommon domain ending frequently seen in scam links.",
        "shortener": "This link uses a shortening service that hides the true destination.",
        "redirect": "This link appears to bounce you onward to another website address.",
        "random_host": "The website name looks randomly generated rather than a typical company name.",
        "deep_subdomain": "This link chains many extra prefixes before the real website name, which can be misleading.",
        "hyphens": "The website name uses several hyphens, a common tactic in look-alike addresses.",
        "digits_host": "The website name mixes an unusual number of digits into the address.",
        "long_url": "This link is unusually long, which is often used to push the real address out of view.",
        "long_host": "The website name is unusually long and complex compared to normal sites.",
        "long_label": "Part of this website address is unusually long and hard to read at a glance.",
        "encoding": "This link hides parts of its address using encoded characters.",
        "double_slash": "This link contains extra slashes inside its path that can look confusing.",
    }
    return templates.get(group)


def _build_highlights(extracted: ExtractedFeatures) -> tuple[HighlightSpan, ...]:
    norm = extracted.normalized
    vals = extracted.values
    spans: list[HighlightSpan] = []

    if vals["has_at_symbol"] >= 0.5 and norm.userinfo_span is not None:
        spans.append(HighlightSpan(*norm.userinfo_span, part="userinfo", label="Hidden prefix before '@'"))
    if vals["is_ipv4_literal"] >= 0.5 or vals["is_ipv6_literal"] >= 0.5 or vals["is_obfuscated_ip"] >= 0.5:
        spans.append(HighlightSpan(*norm.host_span, part="host", label="Numeric internet address"))
    elif vals["has_mixed_script_label"] >= 0.5 or vals["is_punycode"] >= 0.5:
        spans.append(HighlightSpan(*norm.host_span, part="host", label="Encoded or look-alike characters"))
    elif vals["brand_lookalike_score"] >= 0.78:
        label = f"Look-alike for {extracted.matched_brand}" if extracted.matched_brand else "Look-alike brand name"
        spans.append(HighlightSpan(*norm.host_span, part="host", label=label))
    elif vals["is_url_shortener"] >= 0.5:
        spans.append(HighlightSpan(*norm.host_span, part="host", label="Link shortener"))
    elif vals["brand_in_subdomain_or_path"] >= 0.5 and norm.subdomain:
        sub_end = norm.host_span[0] + len(norm.subdomain)
        label = f"Mentions {extracted.matched_brand} in subdomain" if extracted.matched_brand else "Brand name in subdomain"
        spans.append(HighlightSpan(norm.host_span[0], sub_end, part="subdomain", label=label))
    elif vals["subdomain_depth"] >= 3.0 and norm.subdomain:
        sub_end = norm.host_span[0] + len(norm.subdomain)
        spans.append(HighlightSpan(norm.host_span[0], sub_end, part="subdomain", label="Many nested prefixes"))

    if vals["is_high_risk_tld"] >= 0.5 and norm.tld_span is not None:
        spans.append(HighlightSpan(*norm.tld_span, part="tld", label="Uncommon domain ending"))
    if vals["has_redirect_param"] >= 0.5 and extracted.redirect_param_span is not None:
        spans.append(HighlightSpan(*extracted.redirect_param_span, part="query", label="Redirect destination"))

    return tuple(spans)


def explain_prediction(
    model: GradientBoostingClassifier,
    extracted: ExtractedFeatures,
    verdict: str,
    max_reasons: int = MAX_USER_REASONS,
) -> Explanation:
    """Produce exact additive contributions plus plain-English user reasons and highlights."""
    bias, raw_margin, contrib_map = compute_tree_contributions(model, extracted.vector)

    if verdict == "allow":
        if extracted.values["is_official_brand_domain"] >= 0.5 and extracted.matched_official_domain:
            reasons: tuple[str, ...] = (
                f"This link matches the official {extracted.matched_official_domain} website address.",
            )
        else:
            reasons = ("This link did not show common phishing warning signs.",)
        return Explanation(
            bias=bias,
            raw_margin=raw_margin,
            contributions=contrib_map,
            reasons=reasons,
            highlights=(),
        )

    # Aggregate positive contributions by plain-English group, gated by actual cue presence.
    group_scores: dict[str, float] = {}
    for feat_name, contrib in contrib_map.items():
        if contrib <= 0.0:
            continue
        group = _FEATURE_GROUP.get(feat_name)
        if not group or group == "official_brand":
            continue
        checker = _POSITIVE_ONLY_CHECK.get(feat_name)
        if checker is not None and not checker(extracted.values[feat_name]):
            continue
        sentence = _render_group_sentence(group, extracted)
        if sentence is None:
            continue
        group_scores[group] = group_scores.get(group, 0.0) + contrib

    ranked_groups = sorted(group_scores.items(), key=lambda item: item[1], reverse=True)
    sentences: list[str] = []
    for group, _score in ranked_groups:
        sentence = _render_group_sentence(group, extracted)
        if sentence and sentence not in sentences:
            sentences.append(sentence)
        if len(sentences) >= max_reasons:
            break

    # Guarantee at least one clear plain-English message for warn/block verdicts.
    if not sentences:
        if extracted.values["brand_lookalike_score"] >= 0.78:
            fallback = _render_group_sentence("brand_lookalike", extracted)
            sentences.append(fallback or "This link closely resembles a known brand.")
        else:
            sentences.append("Several details of this link resemble patterns often used in phishing websites.")

    return Explanation(
        bias=bias,
        raw_margin=raw_margin,
        contributions=contrib_map,
        reasons=tuple(sentences),
        highlights=_build_highlights(extracted),
    )
