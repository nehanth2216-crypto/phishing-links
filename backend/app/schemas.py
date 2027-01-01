"""Pydantic v2 request and response schemas for public and admin APIs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class HighlightSpanDTO(BaseModel):
    start: int
    end: int
    part: str
    label: str


class SandboxPublicDTO(BaseModel):
    status: str
    signals_applied: bool


class CheckContextDTO(BaseModel):
    source: str = Field(default="click", max_length=32)
    deep_scan: bool = False


class CheckRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    context: CheckContextDTO = Field(default_factory=CheckContextDTO)


class SecurityIndicatorDTO(BaseModel):
    id: str
    category: str
    severity: Literal["high", "medium", "low", "info"]
    weight: int
    title: str
    description: str


class CheckResponse(BaseModel):
    verdict_id: str
    original_url: str
    normalized_url: str
    host: str
    verdict: Literal["allow", "warn", "block"]
    prediction: Literal["SAFE", "SUSPICIOUS", "PHISHING"]
    risk_score: float
    risk_score_100: int
    risk_level: Literal["LOW", "MEDIUM", "HIGH"]
    ml_confidence: float | None = None
    ml_score_100: int | None = None
    rule_score_100: int = 0
    domain_status: Literal["official_brand", "reserved_invalid", "ip_literal", "standard"] = "standard"
    is_simulated_domain: bool = False
    source: str
    cached: bool
    reasons: list[str]
    security_indicators: list[SecurityIndicatorDTO] = Field(default_factory=list)
    feature_analysis: dict[str, Any] = Field(default_factory=dict)
    score_breakdown: dict[str, Any] = Field(default_factory=dict)
    highlights: list[HighlightSpanDTO]
    model_version: str | None
    is_starter_model: bool
    sandbox: SandboxPublicDTO
    checked_at: datetime


class ReportCreateRequest(BaseModel):
    verdict_id: str | None = Field(default=None, max_length=36)
    url: str = Field(min_length=1, max_length=2048)
    note: str = Field(default="", max_length=500)


class ReportCreateResponse(BaseModel):
    report_id: str
    status: str
    created_at: datetime


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class AdminUserDTO(BaseModel):
    id: str
    username: str
    email: str | None
    role: str
    last_login_at: datetime | None


class AuthMeResponse(BaseModel):
    user: AdminUserDTO
    csrf_token: str
    auto_login: bool = False


class RuleCreateRequest(BaseModel):
    list_type: Literal["allow", "block"]
    match_type: Literal["exact_url", "domain", "wildcard_subdomain"]
    pattern: str = Field(min_length=1, max_length=2048)
    note: str = Field(default="", max_length=500)


class RuleUpdateRequest(BaseModel):
    list_type: Literal["allow", "block"] | None = None
    match_type: Literal["exact_url", "domain", "wildcard_subdomain"] | None = None
    pattern: str | None = Field(default=None, min_length=1, max_length=2048)
    note: str | None = Field(default=None, max_length=500)
    is_active: bool | None = None


class RuleDTO(BaseModel):
    id: str
    list_type: str
    match_type: str
    pattern: str
    host_scope: str
    note: str
    source: str
    is_active: bool
    created_at: datetime
    updated_at: datetime


class RuleImportResponse(BaseModel):
    created: int
    skipped: int
    errors: list[str]


class ReportResolveRequest(BaseModel):
    action: Literal["approve_allowlist", "confirm_phishing", "dismiss"]
    match_type: Literal["exact_url", "domain", "wildcard_subdomain"] = "domain"
    note: str = Field(default="", max_length=500)


class ReportDTO(BaseModel):
    id: str
    verdict_id: str | None
    normalized_url: str
    registrable_domain: str
    user_note: str
    status: str
    resolution_note: str | None
    created_rule_id: str | None
    created_at: datetime
    resolved_at: datetime | None


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    rate_limit_per_min: int = Field(default=120, ge=1, le=5000)


class ApiKeyDTO(BaseModel):
    id: str
    name: str
    key_prefix: str
    rate_limit_per_min: int
    is_active: bool
    last_used_at: datetime | None
    created_at: datetime
    revoked_at: datetime | None


class ApiKeyCreateResponse(ApiKeyDTO):
    plaintext_key: str


class VerdictSummaryDTO(BaseModel):
    id: str
    normalized_url: str
    host: str
    registrable_domain: str
    verdict: str
    risk_score: float
    source: str
    model_version: str | None
    is_starter_model: bool
    cache_hit: bool
    admin_label: str | None
    plain_reasons: list[str]
    latency_ms: int
    created_at: datetime


class VerdictDetailDTO(VerdictSummaryDTO):
    highlights: list[HighlightSpanDTO]
    technical_details: dict[str, Any]


class AuditLogDTO(BaseModel):
    id: int
    admin_username: str
    action: str
    target_type: str
    target_id: str | None
    details: dict[str, Any]
    ip_address: str
    created_at: datetime
