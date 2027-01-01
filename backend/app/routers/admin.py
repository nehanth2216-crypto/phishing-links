"""IT-admin API routes: overview, verdicts, rules, FP triage, models, API keys, audit, sandbox."""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Depends, File, Query, Response, UploadFile, status
from sqlalchemy import desc, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.deps import (
    AdminContext,
    ApiError,
    get_app_state,
    get_client_ip,
    get_db,
    require_admin_csrf,
    require_admin_session,
)
from app.models import AdminAuditLog, ApiKey, FPReport, ListRule, Verdict
from app.registry import RegistryError
from app.rules import invalidate_cache_for_rule, normalize_rule_pattern
from app.url_normalizer import normalize_url
from app.schemas import (
    ApiKeyCreateRequest,
    ApiKeyCreateResponse,
    ApiKeyDTO,
    AuditLogDTO,
    HighlightSpanDTO,
    ReportDTO,
    ReportResolveRequest,
    RuleCreateRequest,
    RuleDTO,
    RuleImportResponse,
    RuleUpdateRequest,
    VerdictDetailDTO,
    VerdictSummaryDTO,
)
from app.security import generate_api_key, record_audit_log, utc_now
from app.service import AppState, sync_model_registry_to_db

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

_MAX_CSV_BYTES = 2 * 1024 * 1024
_MAX_CSV_ROWS = 2000


def _escape_csv_cell(value: str) -> str:
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{value}"
    return value


def _rule_dto(row: ListRule) -> RuleDTO:
    return RuleDTO(
        id=row.id,
        list_type=row.list_type,
        match_type=row.match_type,
        pattern=row.pattern,
        host_scope=row.host_scope,
        note=row.note,
        source=row.source,
        is_active=row.is_active,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _report_dto(row: FPReport) -> ReportDTO:
    return ReportDTO(
        id=row.id,
        verdict_id=row.verdict_id,
        normalized_url=row.normalized_url,
        registrable_domain=row.registrable_domain,
        user_note=row.user_note,
        status=row.status,
        resolution_note=row.resolution_note,
        created_rule_id=row.created_rule_id,
        created_at=row.created_at,
        resolved_at=row.resolved_at,
    )


def _verdict_summary(row: Verdict) -> VerdictSummaryDTO:
    return VerdictSummaryDTO(
        id=row.id,
        normalized_url=row.normalized_url,
        host=row.host,
        registrable_domain=row.registrable_domain,
        verdict=row.verdict,
        risk_score=row.risk_score,
        source=row.source,
        model_version=row.model_version,
        is_starter_model=row.is_starter_model,
        cache_hit=row.cache_hit,
        admin_label=row.admin_label,
        plain_reasons=list(row.plain_reasons_json or []),
        latency_ms=row.latency_ms,
        created_at=row.created_at,
    )


def _api_key_dto(row: ApiKey) -> ApiKeyDTO:
    return ApiKeyDTO(
        id=row.id,
        name=row.name,
        key_prefix=row.key_prefix,
        rate_limit_per_min=row.rate_limit_per_min,
        is_active=row.is_active,
        last_used_at=row.last_used_at,
        created_at=row.created_at,
        revoked_at=row.revoked_at,
    )


# ---------------------------------------------------------------------------
# Overview
# ---------------------------------------------------------------------------
@router.get("/overview")
def overview(
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    _ctx: AdminContext = Depends(require_admin_session),
) -> dict:
    total = db.scalar(select(func.count(Verdict.id))) or 0
    counts_rows = db.execute(select(Verdict.verdict, func.count(Verdict.id)).group_by(Verdict.verdict)).all()
    by_verdict = {k: int(v) for k, v in counts_rows}
    open_fp = db.scalar(select(func.count(FPReport.id)).where(FPReport.status == "open")) or 0

    top_rows = db.execute(
        select(
            Verdict.registrable_domain,
            func.count(Verdict.id).label("cnt"),
            func.max(Verdict.created_at).label("last_seen"),
        )
        .where(Verdict.verdict.in_(("warn", "block")))
        .group_by(Verdict.registrable_domain)
        .order_by(desc("cnt"))
        .limit(10)
    ).all()

    recent_blocks = db.scalars(
        select(Verdict).where(Verdict.verdict == "block").order_by(desc(Verdict.created_at)).limit(10)
    ).all()

    active_meta = state.get_active_meta_safe()
    return {
        "counts": {
            "total": int(total),
            "allow": by_verdict.get("allow", 0),
            "warn": by_verdict.get("warn", 0),
            "block": by_verdict.get("block", 0),
            "open_fp_reports": int(open_fp),
        },
        "top_flagged_domains": [
            {"domain": dom, "count": int(cnt), "last_seen": last_seen} for dom, cnt, last_seen in top_rows
        ],
        "recent_blocks": [
            {
                "id": v.id,
                "normalized_url": v.normalized_url,
                "registrable_domain": v.registrable_domain,
                "risk_score": v.risk_score,
                "source": v.source,
                "created_at": v.created_at,
            }
            for v in recent_blocks
        ],
        "active_model": (
            {
                "version": active_meta.version,
                "is_starter": active_meta.is_starter,
                "activated_at": active_meta.activated_at,
            }
            if active_meta
            else None
        ),
        "cache": state.cache.stats(),
        "sandbox": state.sandbox_client.probe_health(),
    }


# ---------------------------------------------------------------------------
# Verdicts
# ---------------------------------------------------------------------------
@router.get("/verdicts")
def list_verdicts(
    q: str = Query(default="", max_length=200),
    verdict: str = Query(default="", max_length=16),
    source: str = Query(default="", max_length=24),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> dict:
    stmt = select(Verdict)
    count_stmt = select(func.count(Verdict.id))

    if q.strip():
        like = f"%{q.strip()}%"
        cond = or_(Verdict.normalized_url.ilike(like), Verdict.registrable_domain.ilike(like))
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)
    if verdict.strip():
        stmt = stmt.where(Verdict.verdict == verdict.strip().lower())
        count_stmt = count_stmt.where(Verdict.verdict == verdict.strip().lower())
    if source.strip():
        stmt = stmt.where(Verdict.source == source.strip().lower())
        count_stmt = count_stmt.where(Verdict.source == source.strip().lower())

    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(desc(Verdict.created_at)).offset((page - 1) * page_size).limit(page_size)
    ).all()
    return {
        "items": [_verdict_summary(r).model_dump() for r in rows],
        "total": int(total),
        "page": page,
        "page_size": page_size,
    }


@router.get("/verdicts/{verdict_id}", response_model=VerdictDetailDTO)
def get_verdict_detail(
    verdict_id: str,
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> VerdictDetailDTO:
    row = db.get(Verdict, verdict_id)
    if row is None:
        raise ApiError(status.HTTP_404_NOT_FOUND, "not_found", "Verdict not found.")

    matched_rule = db.get(ListRule, row.matched_rule_id) if row.matched_rule_id else None
    summary = _verdict_summary(row)
    return VerdictDetailDTO(
        **summary.model_dump(),
        highlights=[HighlightSpanDTO(**h) for h in (row.highlights_json or [])],
        technical_details={
            "url_hash": row.url_hash,
            "client_ip": row.client_ip,
            "features": row.features_json or {},
            "contributions": row.contributions_json or {},
            "sandbox": row.sandbox_json,
            "matched_rule": _rule_dto(matched_rule).model_dump() if matched_rule else None,
        },
    )


# ---------------------------------------------------------------------------
# Allow / Block Rules CRUD + CSV import/export
# ---------------------------------------------------------------------------
@router.get("/rules", response_model=list[RuleDTO])
def list_rules(
    list_type: str = Query(default="", max_length=16),
    q: str = Query(default="", max_length=200),
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> list[RuleDTO]:
    stmt = select(ListRule)
    if list_type.strip():
        stmt = stmt.where(ListRule.list_type == list_type.strip().lower())
    if q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(ListRule.pattern.ilike(like), ListRule.note.ilike(like)))
    rows = db.scalars(stmt.order_by(desc(ListRule.updated_at))).all()
    return [_rule_dto(r) for r in rows]


@router.post("/rules", response_model=RuleDTO, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: RuleCreateRequest,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> RuleDTO:
    try:
        pattern, host_scope = normalize_rule_pattern(payload.list_type, payload.match_type, payload.pattern)
    except ValueError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "invalid_rule", str(exc)) from exc

    rule = ListRule(
        list_type=payload.list_type,
        match_type=payload.match_type,
        pattern=pattern,
        host_scope=host_scope,
        note=payload.note.strip(),
        source="manual",
        is_active=True,
        created_by=ctx.user.id,
    )
    db.add(rule)
    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(status.HTTP_409_CONFLICT, "duplicate_rule", "An identical rule already exists.") from exc

    evicted = invalidate_cache_for_rule(state.cache, rule.match_type, rule.pattern)
    record_audit_log(
        db,
        action="rule.create",
        target_type="list_rule",
        target_id=rule.id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={
            "list_type": rule.list_type,
            "match_type": rule.match_type,
            "pattern": rule.pattern,
            "cache_evicted": evicted,
        },
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(rule)
    return _rule_dto(rule)


@router.patch("/rules/{rule_id}", response_model=RuleDTO)
def update_rule(
    rule_id: str,
    payload: RuleUpdateRequest,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> RuleDTO:
    rule = db.get(ListRule, rule_id)
    if rule is None:
        raise ApiError(status.HTTP_404_NOT_FOUND, "not_found", "Rule not found.")

    old_match_type, old_pattern = rule.match_type, rule.pattern
    new_list_type = payload.list_type if payload.list_type is not None else rule.list_type
    new_match_type = payload.match_type if payload.match_type is not None else rule.match_type
    new_raw_pattern = payload.pattern if payload.pattern is not None else rule.pattern

    try:
        norm_pattern, host_scope = normalize_rule_pattern(new_list_type, new_match_type, new_raw_pattern)
    except ValueError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "invalid_rule", str(exc)) from exc

    rule.list_type = new_list_type
    rule.match_type = new_match_type
    rule.pattern = norm_pattern
    rule.host_scope = host_scope
    if payload.note is not None:
        rule.note = payload.note.strip()
    if payload.is_active is not None:
        rule.is_active = payload.is_active

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise ApiError(status.HTTP_409_CONFLICT, "duplicate_rule", "Updated rule conflicts with an existing rule.") from exc

    evicted = invalidate_cache_for_rule(state.cache, old_match_type, old_pattern)
    if (old_match_type, old_pattern) != (rule.match_type, rule.pattern):
        evicted += invalidate_cache_for_rule(state.cache, rule.match_type, rule.pattern)

    record_audit_log(
        db,
        action="rule.update",
        target_type="list_rule",
        target_id=rule.id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"list_type": rule.list_type, "match_type": rule.match_type, "pattern": rule.pattern, "cache_evicted": evicted},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(rule)
    return _rule_dto(rule)


@router.delete("/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: str,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> None:
    rule = db.get(ListRule, rule_id)
    if rule is None:
        raise ApiError(status.HTTP_404_NOT_FOUND, "not_found", "Rule not found.")

    match_type, pattern, list_type = rule.match_type, rule.pattern, rule.list_type
    db.delete(rule)
    db.flush()
    evicted = invalidate_cache_for_rule(state.cache, match_type, pattern)
    record_audit_log(
        db,
        action="rule.delete",
        target_type="list_rule",
        target_id=rule_id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"list_type": list_type, "match_type": match_type, "pattern": pattern, "cache_evicted": evicted},
        ip_address=client_ip,
    )
    db.commit()


@router.post("/rules/import", response_model=RuleImportResponse)
async def import_rules_csv(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> RuleImportResponse:
    raw = await file.read(_MAX_CSV_BYTES + 1)
    if len(raw) > _MAX_CSV_BYTES:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "file_too_large", "CSV file exceeds 2 MB limit.")

    text = raw.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    required = {"list_type", "match_type", "pattern"}
    if not reader.fieldnames or not required.issubset({f.strip() for f in reader.fieldnames if f}):
        raise ApiError(
            status.HTTP_400_BAD_REQUEST,
            "invalid_csv",
            "CSV must include header columns: list_type,match_type,pattern (optional: note).",
        )

    created = 0
    skipped = 0
    errors: list[str] = []
    evicted_total = 0

    for idx, row in enumerate(reader, start=2):
        if idx - 1 > _MAX_CSV_ROWS:
            errors.append(f"Row limit ({_MAX_CSV_ROWS}) reached; remaining rows ignored.")
            break
        lt = (row.get("list_type") or "").strip().lower()
        mt = (row.get("match_type") or "").strip().lower()
        pat = (row.get("pattern") or "").strip()
        note = (row.get("note") or "").strip()[:500]
        try:
            norm_pat, host_scope = normalize_rule_pattern(lt, mt, pat)
        except ValueError as exc:
            errors.append(f"Row {idx}: {exc}")
            continue

        exists = db.scalar(
            select(ListRule).where(
                ListRule.list_type == lt, ListRule.match_type == mt, ListRule.pattern == norm_pat
            )
        )
        if exists is not None:
            skipped += 1
            continue

        db.add(
            ListRule(
                list_type=lt,
                match_type=mt,
                pattern=norm_pat,
                host_scope=host_scope,
                note=note,
                source="csv_import",
                is_active=True,
                created_by=ctx.user.id,
            )
        )
        evicted_total += invalidate_cache_for_rule(state.cache, mt, norm_pat)
        created += 1

    record_audit_log(
        db,
        action="rule.import",
        target_type="list_rule",
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"created": created, "skipped": skipped, "errors": len(errors), "cache_evicted": evicted_total},
        ip_address=client_ip,
    )
    db.commit()
    return RuleImportResponse(created=created, skipped=skipped, errors=errors[:50])


@router.get("/rules/export")
def export_rules_csv(
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> Response:
    rows = db.scalars(select(ListRule).order_by(ListRule.list_type, ListRule.match_type, ListRule.pattern)).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["list_type", "match_type", "pattern", "note", "source", "is_active"])
    for r in rows:
        writer.writerow(
            [
                r.list_type,
                r.match_type,
                _escape_csv_cell(r.pattern),
                _escape_csv_cell(r.note),
                r.source,
                str(r.is_active).lower(),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="phishing-checker-rules.csv"'},
    )


# ---------------------------------------------------------------------------
# False-Positive Queue
# ---------------------------------------------------------------------------
@router.get("/reports", response_model=list[ReportDTO])
def list_reports(
    report_status: str = Query(default="", alias="status", max_length=24),
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> list[ReportDTO]:
    stmt = select(FPReport)
    if report_status.strip():
        stmt = stmt.where(FPReport.status == report_status.strip().lower())
    rows = db.scalars(stmt.order_by(desc(FPReport.created_at))).all()
    return [_report_dto(r) for r in rows]


@router.post("/reports/{report_id}/resolve", response_model=ReportDTO)
def resolve_report(
    report_id: str,
    payload: ReportResolveRequest,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> ReportDTO:
    report = db.get(FPReport, report_id)
    if report is None:
        raise ApiError(status.HTTP_404_NOT_FOUND, "not_found", "Report not found.")
    if report.status != "open":
        raise ApiError(status.HTTP_409_CONFLICT, "already_resolved", "This report has already been resolved.")

    now = utc_now()
    verdict = db.get(Verdict, report.verdict_id) if report.verdict_id else None
    evicted = 0

    if payload.action == "approve_allowlist":
        report_host = normalize_url(report.normalized_url).host
        raw_pat = report.normalized_url if payload.match_type == "exact_url" else (
            f"*.{report.registrable_domain}"
            if payload.match_type == "wildcard_subdomain"
            else report_host
        )
        try:
            norm_pat, host_scope = normalize_rule_pattern("allow", payload.match_type, raw_pat)
        except ValueError as exc:
            raise ApiError(status.HTTP_400_BAD_REQUEST, "invalid_rule", str(exc)) from exc

        existing_rule = db.scalar(
            select(ListRule).where(
                ListRule.list_type == "allow",
                ListRule.match_type == payload.match_type,
                ListRule.pattern == norm_pat,
            )
        )
        if existing_rule is None:
            existing_rule = ListRule(
                list_type="allow",
                match_type=payload.match_type,
                pattern=norm_pat,
                host_scope=host_scope,
                note=payload.note.strip() or f"Approved from FP report {report.id[:8]}",
                source="fp_approved",
                is_active=True,
                created_by=ctx.user.id,
            )
            db.add(existing_rule)
            db.flush()
        else:
            existing_rule.is_active = True

        report.created_rule_id = existing_rule.id
        report.status = "approved_allowlist"
        if verdict is not None:
            verdict.admin_label = "benign"
            verdict.admin_labeled_at = now
        evicted = invalidate_cache_for_rule(state.cache, payload.match_type, norm_pat)

    elif payload.action == "confirm_phishing":
        report.status = "confirmed_phishing"
        if verdict is not None:
            verdict.admin_label = "phishing"
            verdict.admin_labeled_at = now
    else:
        report.status = "dismissed"

    report.resolution_note = payload.note.strip()
    report.resolved_by = ctx.user.id
    report.resolved_at = now

    record_audit_log(
        db,
        action=f"fp.{payload.action}",
        target_type="fp_report",
        target_id=report.id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"url": report.normalized_url, "match_type": payload.match_type, "cache_evicted": evicted},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(report)
    return _report_dto(report)


# ---------------------------------------------------------------------------
# Models & Metrics
# ---------------------------------------------------------------------------
@router.get("/models")
def list_models(
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    _ctx: AdminContext = Depends(require_admin_session),
) -> list[dict]:
    sync_model_registry_to_db(db, state.registry)
    return [m.to_dict() for m in state.registry.list_models()]


@router.get("/models/compare")
def compare_models(
    candidate: str = Query(..., min_length=1, max_length=64),
    active: str | None = Query(default=None, max_length=64),
    state: AppState = Depends(get_app_state),
    _ctx: AdminContext = Depends(require_admin_session),
) -> dict:
    try:
        return state.registry.compare(candidate, active_version=active)
    except RegistryError as exc:
        raise ApiError(status.HTTP_404_NOT_FOUND, "model_not_found", str(exc)) from exc


@router.post("/models/{version}/activate")
def activate_model(
    version: str,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    previous = state.get_active_meta_safe()
    try:
        meta = state.registry.activate(version)
        state.reload_after_switch()
    except RegistryError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "activation_failed", str(exc)) from exc

    sync_model_registry_to_db(db, state.registry)
    record_audit_log(
        db,
        action="model.activate",
        target_type="model_version",
        target_id=meta.version,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"previous_version": previous.version if previous else None, "cache_flushed": True},
        ip_address=client_ip,
    )
    db.commit()
    return meta.to_dict()


@router.post("/models/{version}/rollback")
def rollback_model(
    version: str,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> dict:
    previous = state.get_active_meta_safe()
    try:
        meta = state.registry.rollback(version)
        state.reload_after_switch()
    except RegistryError as exc:
        raise ApiError(status.HTTP_400_BAD_REQUEST, "rollback_failed", str(exc)) from exc

    sync_model_registry_to_db(db, state.registry)
    record_audit_log(
        db,
        action="model.rollback",
        target_type="model_version",
        target_id=meta.version,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"previous_version": previous.version if previous else None, "cache_flushed": True},
        ip_address=client_ip,
    )
    db.commit()
    return meta.to_dict()


# ---------------------------------------------------------------------------
# API Keys
# ---------------------------------------------------------------------------
@router.get("/api-keys", response_model=list[ApiKeyDTO])
def list_api_keys(
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> list[ApiKeyDTO]:
    rows = db.scalars(select(ApiKey).order_by(desc(ApiKey.created_at))).all()
    return [_api_key_dto(r) for r in rows]


@router.post("/api-keys", response_model=ApiKeyCreateResponse, status_code=status.HTTP_201_CREATED)
def create_api_key(
    payload: ApiKeyCreateRequest,
    response: Response,
    db: Session = Depends(get_db),
    state: AppState = Depends(get_app_state),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> ApiKeyCreateResponse:
    plaintext, prefix, key_hash = generate_api_key(state.settings.api_key_pepper)
    row = ApiKey(
        name=payload.name.strip(),
        key_prefix=prefix,
        key_hash=key_hash,
        rate_limit_per_min=payload.rate_limit_per_min,
        is_active=True,
        created_by=ctx.user.id,
    )
    db.add(row)
    db.flush()
    record_audit_log(
        db,
        action="api_key.create",
        target_type="api_key",
        target_id=row.id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"name": row.name, "key_prefix": row.key_prefix},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(row)

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return ApiKeyCreateResponse(**_api_key_dto(row).model_dump(), plaintext_key=plaintext)


@router.post("/api-keys/{key_id}/revoke", response_model=ApiKeyDTO)
def revoke_api_key(
    key_id: str,
    db: Session = Depends(get_db),
    ctx: AdminContext = Depends(require_admin_csrf),
    client_ip: str = Depends(get_client_ip),
) -> ApiKeyDTO:
    row = db.get(ApiKey, key_id)
    if row is None:
        raise ApiError(status.HTTP_404_NOT_FOUND, "not_found", "API key not found.")
    row.is_active = False
    row.revoked_at = utc_now()
    row.revoked_by = ctx.user.id
    record_audit_log(
        db,
        action="api_key.revoke",
        target_type="api_key",
        target_id=row.id,
        admin_user_id=ctx.user.id,
        admin_username=ctx.user.username,
        details={"name": row.name, "key_prefix": row.key_prefix},
        ip_address=client_ip,
    )
    db.commit()
    db.refresh(row)
    return _api_key_dto(row)


# ---------------------------------------------------------------------------
# Audit Logs & Sandbox Status
# ---------------------------------------------------------------------------
@router.get("/audit-logs")
def list_audit_logs(
    action: str = Query(default="", max_length=64),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _ctx: AdminContext = Depends(require_admin_session),
) -> dict:
    stmt = select(AdminAuditLog)
    count_stmt = select(func.count(AdminAuditLog.id))
    if action.strip():
        stmt = stmt.where(AdminAuditLog.action == action.strip())
        count_stmt = count_stmt.where(AdminAuditLog.action == action.strip())
    total = db.scalar(count_stmt) or 0
    rows = db.scalars(
        stmt.order_by(desc(AdminAuditLog.id)).offset((page - 1) * page_size).limit(page_size)
    ).all()
    items = [
        AuditLogDTO(
            id=r.id,
            admin_username=r.admin_username,
            action=r.action,
            target_type=r.target_type,
            target_id=r.target_id,
            details=r.details_json or {},
            ip_address=r.ip_address,
            created_at=r.created_at,
        ).model_dump()
        for r in rows
    ]
    return {"items": items, "total": int(total), "page": page, "page_size": page_size}


@router.get("/settings/sandbox")
def sandbox_settings(
    state: AppState = Depends(get_app_state),
    _ctx: AdminContext = Depends(require_admin_session),
) -> dict:
    probe = state.sandbox_client.probe_health()
    return {
        "enabled": state.settings.enable_sandbox_fetch,
        "status": probe["status"],
        "sandbox_url": state.settings.sandbox_url if state.settings.enable_sandbox_fetch else None,
        "timeout_seconds": state.settings.sandbox_timeout_seconds,
        "fallback_mode": "url_only",
    }
