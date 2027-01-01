"""Core check orchestration, model hot-swapping, and registry-to-DB synchronization."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cache import VerdictCache
from app.config import Settings
from app.detector import analyze_url_offline, classify_score_100
from app.models import ApiKey, ListRule, ModelVersion, Verdict
from app.rate_limit import SlidingWindowRateLimiter
from app.registry import ModelMetadata, ModelRegistry
from app.rules import match_rule
from app.sandbox_client import SandboxClient, SandboxResult
from app.url_normalizer import normalize_url


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    normalized = ts.replace("Z", "+00:00")
    return datetime.fromisoformat(normalized).astimezone(timezone.utc)


class AppState:
    """Thread-safe container holding runtime services and active ML model."""

    def __init__(
        self,
        settings: Settings,
        registry: ModelRegistry,
        cache: VerdictCache,
        sandbox_client: SandboxClient,
    ) -> None:
        self.settings = settings
        self.registry = registry
        self.cache = cache
        self.sandbox_client = sandbox_client
        self.rate_limiter = SlidingWindowRateLimiter(window_seconds=60.0)
        self.login_limiter = SlidingWindowRateLimiter(window_seconds=60.0)
        self._model_lock = threading.RLock()
        self._active_model: Any | None = None
        self._active_meta: ModelMetadata | None = None

    def load_active_model(self) -> tuple[Any, ModelMetadata]:
        with self._model_lock:
            model, meta = self.registry.load_active_model()
            self._active_model = model
            self._active_meta = meta
            return model, meta

    def get_active_model(self) -> tuple[Any, ModelMetadata]:
        with self._model_lock:
            if self._active_model is None or self._active_meta is None:
                return self.load_active_model()
            return self._active_model, self._active_meta

    def get_active_meta_safe(self) -> ModelMetadata | None:
        with self._model_lock:
            if self._active_meta is not None:
                return self._active_meta
        return self.registry.get_active_metadata()

    def reload_after_switch(self) -> ModelMetadata:
        """Atomically reload active model and flush all cached verdicts."""
        with self._model_lock:
            model, meta = self.registry.load_active_model()
            self._active_model = model
            self._active_meta = meta
            self.cache.flush_all()
            return meta


def sync_model_registry_to_db(db: Session, registry: ModelRegistry) -> None:
    """Mirror ``model_store/`` metadata into ``model_versions`` cleanly."""
    disk_models = registry.list_models()
    if not disk_models:
        return
    existing = {row.version: row for row in db.scalars(select(ModelVersion)).all()}

    # First demote any active DB row that is no longer active on disk (satisfies single-active unique index).
    disk_active_ver = next((m.version for m in disk_models if m.status == "active"), None)
    for row in existing.values():
        if row.status == "active" and row.version != disk_active_ver:
            row.status = "archived"
    db.flush()

    for meta in disk_models:
        row = existing.get(meta.version)
        if row is None:
            row = ModelVersion(
                version=meta.version,
                status=meta.status,
                is_starter=meta.is_starter,
                algorithm=meta.algorithm,
                artifact_path=meta.artifact_path,
                artifact_sha256=meta.artifact_sha256,
                feature_schema_version=meta.feature_schema_version,
                warn_threshold=meta.warn_threshold,
                block_threshold=meta.block_threshold,
                training_sources_json=meta.training_sources,
                metrics_json=meta.metrics,
                created_at=_parse_iso(meta.created_at) or datetime.now(timezone.utc),
                activated_at=_parse_iso(meta.activated_at),
                notes=meta.notes,
            )
            db.add(row)
        else:
            row.status = meta.status
            row.is_starter = meta.is_starter
            row.artifact_sha256 = meta.artifact_sha256
            row.warn_threshold = meta.warn_threshold
            row.block_threshold = meta.block_threshold
            row.training_sources_json = meta.training_sources
            row.metrics_json = meta.metrics
            row.activated_at = _parse_iso(meta.activated_at)
            row.notes = meta.notes
    db.commit()


def _fuse_sandbox_signals(
    score: float,
    reasons: list[str],
    sandbox: SandboxResult,
) -> tuple[float, list[str], bool]:
    """Conservatively combine optional sandbox signals with the ML risk score."""
    if not sandbox.signals_applied:
        return score, reasons, False

    bumped = score
    updated_reasons = list(reasons)
    applied = False

    if sandbox.cross_domain_redirect and sandbox.has_password_input:
        bumped = max(bumped + 0.35, 0.80)
        msg = "This link redirects to a different website that asks for a password."
        if msg not in updated_reasons:
            updated_reasons.insert(0, msg)
        applied = True
    elif sandbox.external_form_action and sandbox.has_password_input:
        bumped = max(bumped + 0.35, 0.80)
        msg = "This page displays a password form that submits details to a different website."
        if msg not in updated_reasons:
            updated_reasons.insert(0, msg)
        applied = True
    elif sandbox.cross_domain_redirect and sandbox.redirect_count >= 2:
        bumped = min(1.0, bumped + 0.15)
        msg = "This link bounces through multiple websites before opening."
        if msg not in updated_reasons:
            updated_reasons.append(msg)
        applied = True

    return min(1.0, round(bumped, 4)), updated_reasons[:4], applied


def check_url(
    db: Session,
    state: AppState,
    raw_url: str,
    *,
    api_key: ApiKey | None,
    client_ip: str,
    deep_scan: bool = False,
) -> dict[str, Any]:
    """Execute full check pipeline: normalize -> rules -> cache -> ML -> optional sandbox."""
    start = time.perf_counter()
    norm = normalize_url(raw_url)
    active_meta = state.get_active_meta_safe()

    # 1. Allowlist / Blocklist rules ALWAYS override both cache and ML model.
    active_rules = db.scalars(select(ListRule).where(ListRule.is_active.is_(True))).all()
    matched = match_rule(norm, active_rules)
    if matched is not None:
        is_block = matched.list_type == "block"
        verdict_val = "block" if is_block else "allow"
        source_val = "blocklist" if is_block else "allowlist"
        score_val = 1.0 if is_block else 0.0
        reason_text = (
            "Your IT administrator has blocked this website or link."
            if is_block
            else "Your IT administrator has approved this website or link."
        )
        latency_ms = int((time.perf_counter() - start) * 1000)
        row = Verdict(
            normalized_url=norm.normalized_url,
            url_hash=norm.url_sha256,
            host=norm.host,
            registrable_domain=norm.registrable_domain,
            verdict=verdict_val,
            risk_score=score_val,
            source=source_val,
            matched_rule_id=matched.id,
            model_version=active_meta.version if active_meta else None,
            is_starter_model=active_meta.is_starter if active_meta else False,
            plain_reasons_json=[reason_text],
            highlights_json=[],
            features_json={},
            contributions_json={},
            sandbox_json={"status": "disabled", "signals_applied": False},
            api_key_id=api_key.id if api_key else None,
            client_ip=client_ip,
            cache_hit=False,
            latency_ms=latency_ms,
        )
        db.add(row)
        db.commit()
        return {
            "verdict_id": row.id,
            "original_url": norm.raw_url,
            "normalized_url": row.normalized_url,
            "host": norm.host,
            "verdict": verdict_val,
            "prediction": "PHISHING" if is_block else "SAFE",
            "risk_score": score_val,
            "risk_score_100": 100 if is_block else 0,
            "risk_level": "HIGH" if is_block else "LOW",
            "ml_confidence": None,
            "ml_score_100": None,
            "rule_score_100": 100 if is_block else 0,
            "domain_status": "reserved_invalid" if norm.tld in {"invalid", "test", "example"} else ("ip_literal" if norm.is_ip_literal else "standard"),
            "is_simulated_domain": (not norm.is_ip_literal) and norm.tld in {"invalid", "test", "example"},
            "source": source_val,
            "cached": False,
            "reasons": [reason_text],
            "security_indicators": [],
            "feature_analysis": {},
            "score_breakdown": {"formula": f"admin_{source_val}_override", "final_score_100": 100 if is_block else 0},
            "highlights": [],
            "model_version": row.model_version,
            "is_starter_model": row.is_starter_model,
            "sandbox": {"status": "disabled", "signals_applied": False},
            "checked_at": row.created_at,
        }

    # 2. Load active model and check verdict cache.
    model, meta = state.get_active_model()
    if not deep_scan:
        cached = state.cache.get(meta.version, norm.url_sha256)
        if cached is not None:
            latency_ms = int((time.perf_counter() - start) * 1000)
            row = Verdict(
                normalized_url=norm.normalized_url,
                url_hash=norm.url_sha256,
                host=norm.host,
                registrable_domain=norm.registrable_domain,
                verdict=cached["verdict"],
                risk_score=cached["risk_score"],
                source="cache",
                matched_rule_id=None,
                model_version=meta.version,
                is_starter_model=meta.is_starter,
                plain_reasons_json=cached["reasons"],
                highlights_json=cached["highlights"],
                features_json=cached.get("_admin_features", {}),
                contributions_json=cached.get("_admin_contributions", {}),
                sandbox_json=cached.get("_admin_sandbox"),
                api_key_id=api_key.id if api_key else None,
                client_ip=client_ip,
                cache_hit=True,
                latency_ms=latency_ms,
            )
            db.add(row)
            db.commit()
            return {
                "verdict_id": row.id,
                "original_url": norm.raw_url,
                "normalized_url": row.normalized_url,
                "host": norm.host,
                "verdict": row.verdict,
                "prediction": cached.get("prediction") or classify_score_100(int(round(row.risk_score * 100)))[1],
                "risk_score": row.risk_score,
                "risk_score_100": int(cached.get("risk_score_100", round(row.risk_score * 100))),
                "risk_level": cached.get("risk_level") or classify_score_100(int(round(row.risk_score * 100)))[2],
                "ml_confidence": cached.get("ml_confidence"),
                "ml_score_100": cached.get("ml_score_100"),
                "rule_score_100": int(cached.get("rule_score_100", 0)),
                "domain_status": cached.get("domain_status", "standard"),
                "is_simulated_domain": bool(cached.get("is_simulated_domain", False)),
                "source": "cache",
                "cached": True,
                "reasons": cached["reasons"],
                "security_indicators": cached.get("security_indicators", []),
                "feature_analysis": cached.get("feature_analysis", {}),
                "score_breakdown": cached.get("score_breakdown", {}),
                "highlights": cached["highlights"],
                "model_version": meta.version,
                "is_starter_model": meta.is_starter,
                "sandbox": cached["sandbox"],
                "checked_at": row.created_at,
            }

    # 3. Hybrid ML + rule-based security analysis (offline, zero crawling).
    analysis = analyze_url_offline(norm, model, meta)
    extracted = analysis.extracted
    explanation = analysis.explanation
    score = analysis.risk_score
    score_100 = analysis.risk_score_100
    verdict_val = analysis.verdict
    prediction_val = analysis.prediction
    risk_level_val = analysis.risk_level
    reasons = list(analysis.reasons)
    highlights = analysis.highlights
    indicators_list = [ind.to_dict() for ind in analysis.security_indicators]
    score_breakdown = dict(analysis.score_breakdown)
    source_val = "hybrid"

    # 4. Optional isolated sandbox inspection (gracefully falls back if disabled/unreachable).
    sandbox_res = state.sandbox_client.inspect_url(norm.normalized_url)
    sandbox_applied = False
    if sandbox_res.status == "ok":
        score, reasons, sandbox_applied = _fuse_sandbox_signals(score, reasons, sandbox_res)
        if sandbox_applied:
            score_100 = int(round(score * 100))
            verdict_val, prediction_val, risk_level_val = classify_score_100(score_100)
            score_breakdown["sandbox_applied"] = True
            score_breakdown["final_score_100"] = score_100
            source_val = "hybrid+sandbox"

    sandbox_public = {
        "status": sandbox_res.status,
        "signals_applied": sandbox_applied,
    }
    sandbox_admin = sandbox_res.to_admin_dict()
    sandbox_admin["signals_applied"] = sandbox_applied

    # Avoid poisoning the cache with transient sandbox errors/timeouts.
    if sandbox_res.status in {"disabled", "ok", "blocked_ssrf"}:
        state.cache.set(
            meta.version,
            norm.url_sha256,
            norm.host,
            norm.registrable_domain,
            {
                "verdict": verdict_val,
                "prediction": prediction_val,
                "risk_score": score,
                "risk_score_100": score_100,
                "risk_level": risk_level_val,
                "ml_confidence": analysis.ml_confidence,
                "ml_score_100": analysis.ml_score_100,
                "rule_score_100": analysis.rule_score_100,
                "domain_status": analysis.domain_status,
                "is_simulated_domain": analysis.is_simulated_domain,
                "reasons": reasons,
                "security_indicators": indicators_list,
                "feature_analysis": analysis.feature_analysis,
                "score_breakdown": score_breakdown,
                "highlights": highlights,
                "sandbox": sandbox_public,
                "_admin_features": extracted.values,
                "_admin_contributions": explanation.contributions,
                "_admin_sandbox": sandbox_admin,
            },
        )

    latency_ms = int((time.perf_counter() - start) * 1000)
    row = Verdict(
        normalized_url=norm.normalized_url,
        url_hash=norm.url_sha256,
        host=norm.host,
        registrable_domain=norm.registrable_domain,
        verdict=verdict_val,
        risk_score=score,
        source=source_val,
        matched_rule_id=None,
        model_version=meta.version,
        is_starter_model=meta.is_starter,
        plain_reasons_json=reasons,
        highlights_json=highlights,
        features_json=extracted.values,
        contributions_json=explanation.contributions,
        sandbox_json=sandbox_admin,
        api_key_id=api_key.id if api_key else None,
        client_ip=client_ip,
        cache_hit=False,
        latency_ms=latency_ms,
    )
    db.add(row)
    db.commit()

    return {
        "verdict_id": row.id,
        "original_url": norm.raw_url,
        "normalized_url": row.normalized_url,
        "host": norm.host,
        "verdict": verdict_val,
        "prediction": prediction_val,
        "risk_score": score,
        "risk_score_100": score_100,
        "risk_level": risk_level_val,
        "ml_confidence": analysis.ml_confidence,
        "ml_score_100": analysis.ml_score_100,
        "rule_score_100": analysis.rule_score_100,
        "domain_status": analysis.domain_status,
        "is_simulated_domain": analysis.is_simulated_domain,
        "source": source_val,
        "cached": False,
        "reasons": reasons,
        "security_indicators": indicators_list,
        "feature_analysis": analysis.feature_analysis,
        "score_breakdown": score_breakdown,
        "highlights": highlights,
        "model_version": meta.version,
        "is_starter_model": meta.is_starter,
        "sandbox": sandbox_public,
        "checked_at": row.created_at,
    }
