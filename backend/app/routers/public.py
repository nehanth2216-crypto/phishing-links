"""Public/extension API routes: health, URL check, public landing scanner, FP reports, and extension ZIP."""

from __future__ import annotations

import hashlib
import io
import json
import threading
import zipfile

from fastapi import APIRouter, Depends, Response, status
from sqlalchemy.orm import Session

from app.config import REPO_ROOT
from app.db import check_db_health
from app.deps import ApiError, get_app_state, get_client_ip, get_db, require_api_key
from app.detector import analyze_url_offline
from app.models import ApiKey, FPReport, Verdict
from app.schemas import CheckRequest, CheckResponse, ReportCreateRequest, ReportCreateResponse
from app.service import AppState, check_url
from app.url_normalizer import URLValidationError, normalize_url

router = APIRouter(prefix="/api/v1", tags=["public"])

_EXT_DIST_DIR = REPO_ROOT / "extension" / "dist"
_ZIP_LOCK = threading.Lock()
_ZIP_CACHE: dict[str, object] = {"mtime": None, "bytes": None, "meta": None}


def _build_extension_bundle() -> tuple[bytes, dict] | tuple[None, None]:
    manifest_file = _EXT_DIST_DIR / "manifest.json"
    if not manifest_file.is_file():
        return None, None

    files = sorted(p for p in _EXT_DIST_DIR.rglob("*") if p.is_file())
    latest_mtime = max((p.stat().st_mtime for p in files), default=0.0)

    with _ZIP_LOCK:
        if _ZIP_CACHE["mtime"] == latest_mtime and _ZIP_CACHE["bytes"] is not None:
            return _ZIP_CACHE["bytes"], _ZIP_CACHE["meta"]  # type: ignore[return-value]

        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
        version = str(manifest.get("version", "0.1.0"))
        filename = f"linksentinel-ai-extension-v{version}.zip"

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for file_path in files:
                arcname = file_path.relative_to(_EXT_DIST_DIR).as_posix()
                info = zipfile.ZipInfo(arcname, date_time=(2027, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(info, file_path.read_bytes())

        raw = buf.getvalue()
        meta = {
            "available": True,
            "version": version,
            "filename": filename,
            "size_bytes": len(raw),
            "size_kb": round(len(raw) / 1024, 1),
            "file_count": len(files),
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
        _ZIP_CACHE["mtime"] = latest_mtime
        _ZIP_CACHE["bytes"] = raw
        _ZIP_CACHE["meta"] = meta
        return raw, meta


@router.get("/health")
def health(
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
) -> dict:
    db_ok = check_db_health(db)
    active_meta = state.get_active_meta_safe()
    sandbox = state.sandbox_client.probe_health()
    overall = "ok" if db_ok and active_meta is not None else "degraded"
    return {
        "status": overall,
        "database": "ok" if db_ok else "error",
        "cache": state.cache.backend_name,
        "active_model": (
            {"version": active_meta.version, "is_starter": active_meta.is_starter}
            if active_meta
            else None
        ),
        "sandbox": sandbox,
    }


@router.post("/public-scan")
def public_scan(
    payload: CheckRequest,
    state: AppState = Depends(get_app_state),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    """Rate-limited, URL-only ML preview scan for the public landing page.

    Does NOT expose internal allow/blocklist rules, raw feature values,
    sandbox fetching, or DB persistence. Extension traffic must use
    API-key-authenticated ``POST /api/v1/check``.
    """
    allowed, retry_after = state.rate_limiter.check(f"pubscan:ip:{client_ip}", 90)
    if not allowed:
        raise ApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many scans from this IP. Please wait a moment.",
            headers={"Retry-After": str(max(retry_after, 1))},
        )
    try:
        norm = normalize_url(payload.url)
    except URLValidationError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "invalid_url", str(exc)) from exc

    model, meta = state.get_active_model()
    analysis = analyze_url_offline(norm, model, meta)

    return {
        "original_url": norm.raw_url,
        "normalized_url": norm.normalized_url,
        "host": norm.host,
        "verdict": analysis.verdict,
        "prediction": analysis.prediction,
        "risk_score": analysis.risk_score,
        "risk_score_100": analysis.risk_score_100,
        "risk_level": analysis.risk_level,
        "ml_confidence": analysis.ml_confidence,
        "ml_score_100": analysis.ml_score_100,
        "rule_score_100": analysis.rule_score_100,
        "domain_status": analysis.domain_status,
        "is_simulated_domain": analysis.is_simulated_domain,
        "source": "hybrid",
        "reasons": list(analysis.reasons),
        "security_indicators": [ind.to_dict() for ind in analysis.security_indicators],
        "feature_analysis": analysis.feature_analysis,
        "score_breakdown": analysis.score_breakdown,
        "highlights": analysis.highlights,
        "model_version": meta.version,
        "is_starter_model": meta.is_starter,
    }


@router.get("/extension/meta")
def extension_meta() -> dict:
    _raw, meta = _build_extension_bundle()
    if meta is None:
        return {"available": False}
    return meta


@router.get("/extension/download")
def extension_download() -> Response:
    raw, meta = _build_extension_bundle()
    if raw is None or meta is None:
        raise ApiError(
            status.HTTP_404_NOT_FOUND,
            "bundle_unavailable",
            "Extension bundle has not been built yet.",
        )
    return Response(
        content=raw,
        media_type="application/zip",
        headers={
            "Content-Disposition": f'attachment; filename="{meta["filename"]}"',
            "X-Archive-SHA256": str(meta["sha256"]),
        },
    )


@router.post("/check", response_model=CheckResponse)
def check_link(
    payload: CheckRequest,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    api_key: ApiKey = Depends(require_api_key),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    # Enforce BOTH per-API-key and per-IP rate limits with Retry-After.
    allowed_key, retry_key = state.rate_limiter.check(f"key:{api_key.id}", api_key.rate_limit_per_min)
    allowed_ip, retry_ip = state.rate_limiter.check(
        f"ip:{client_ip}", state.settings.rate_limit_per_ip_per_min
    )
    if not allowed_key or not allowed_ip:
        retry_after = max(retry_key, retry_ip, 1)
        raise ApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many link checks. Please wait before trying again.",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        return check_url(
            db,
            state,
            payload.url,
            api_key=api_key,
            client_ip=client_ip,
            deep_scan=payload.context.deep_scan,
        )
    except URLValidationError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "invalid_url", str(exc)) from exc


@router.post("/reports", response_model=ReportCreateResponse, status_code=status.HTTP_201_CREATED)
def submit_false_positive_report(
    payload: ReportCreateRequest,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    api_key: ApiKey = Depends(require_api_key),
    client_ip: str = Depends(get_client_ip),
) -> ReportCreateResponse:
    allowed_key, retry_key = state.rate_limiter.check(f"report:key:{api_key.id}", 30)
    allowed_ip, retry_ip = state.rate_limiter.check(f"report:ip:{client_ip}", 60)
    if not allowed_key or not allowed_ip:
        raise ApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many reports submitted. Please try again later.",
            headers={"Retry-After": str(max(retry_key, retry_ip, 1))},
        )

    try:
        norm = normalize_url(payload.url)
    except URLValidationError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "invalid_url", str(exc)) from exc

    verdict_id: str | None = None
    if payload.verdict_id:
        existing = db.get(Verdict, payload.verdict_id)
        if existing is not None:
            verdict_id = existing.id

    report = FPReport(
        verdict_id=verdict_id,
        normalized_url=norm.normalized_url,
        registrable_domain=norm.registrable_domain,
        user_note=payload.note.strip()[:500],
        status="open",
        reported_by_api_key_id=api_key.id,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return ReportCreateResponse(report_id=report.id, status=report.status, created_at=report.created_at)
