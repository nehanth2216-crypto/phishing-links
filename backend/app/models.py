"""SQLAlchemy 2.x ORM models for verdicts, rules, FP queue, models, auth, and audit logs."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
import uuid

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db import Base


def _new_uuid() -> str:
    return str(uuid.uuid4())


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class AdminUser(Base):
    __tablename__ = "admin_users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="admin", nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    sessions: Mapped[list["AdminSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")


class AdminSession(Base):
    __tablename__ = "admin_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    admin_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="CASCADE"), index=True, nullable=False
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    user_agent: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    user: Mapped["AdminUser"] = relationship(back_populates="sessions")


class ApiKey(Base):
    __tablename__ = "api_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), unique=True, index=True, nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    rate_limit_per_min: Mapped[int] = mapped_column(Integer, default=120, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )


class ListRule(Base):
    __tablename__ = "list_rules"
    __table_args__ = (
        UniqueConstraint("list_type", "match_type", "pattern", name="uq_list_rules_type_match_pattern"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    list_type: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # allow | block
    match_type: Mapped[str] = mapped_column(String(24), nullable=False)  # exact_url | domain | wildcard_subdomain
    pattern: Mapped[str] = mapped_column(String(2048), nullable=False)
    host_scope: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source: Mapped[str] = mapped_column(String(24), default="manual", nullable=False)  # manual | csv_import | fp_approved
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_utc_now, onupdate=_utc_now, nullable=False
    )


class ModelVersion(Base):
    __tablename__ = "model_versions"
    __table_args__ = (
        Index(
            "ix_model_versions_single_active",
            "status",
            unique=True,
            sqlite_where=text("status = 'active'"),
            postgresql_where=text("status = 'active'"),
        ),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    version: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    status: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # candidate | active | archived
    is_starter: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), default="GradientBoostingClassifier", nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(255), nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(16), nullable=False)
    warn_threshold: Mapped[float] = mapped_column(Float, default=0.40, nullable=False)
    block_threshold: Mapped[float] = mapped_column(Float, default=0.75, nullable=False)
    training_sources_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    metrics_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    activated_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)


class Verdict(Base):
    __tablename__ = "verdicts"
    __table_args__ = (
        Index("ix_verdicts_verdict_created", "verdict", "created_at"),
        Index("ix_verdicts_reg_domain_verdict", "registrable_domain", "verdict"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    normalized_url: Mapped[str] = mapped_column(String(2048), index=True, nullable=False)
    url_hash: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    host: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    registrable_domain: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    verdict: Mapped[str] = mapped_column(String(16), index=True, nullable=False)  # allow | warn | block
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    source: Mapped[str] = mapped_column(String(24), nullable=False)  # allowlist|blocklist|cache|model|model+sandbox
    matched_rule_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("list_rules.id", ondelete="SET NULL"), nullable=True
    )
    model_version: Mapped[str | None] = mapped_column(String(64), index=True, nullable=True)
    is_starter_model: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    plain_reasons_json: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    highlights_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list, nullable=False)
    features_json: Mapped[dict[str, float]] = mapped_column(JSON, default=dict, nullable=False)
    contributions_json: Mapped[dict[str, float]] = mapped_column(JSON, default=dict, nullable=False)
    sandbox_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    admin_label: Mapped[str | None] = mapped_column(String(16), nullable=True)  # benign | phishing
    admin_labeled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    api_key_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    client_ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    cache_hit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, index=True, nullable=False)


class FPReport(Base):
    __tablename__ = "fp_reports"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_new_uuid)
    verdict_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("verdicts.id", ondelete="SET NULL"), nullable=True
    )
    normalized_url: Mapped[str] = mapped_column(String(2048), index=True, nullable=False)
    registrable_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    user_note: Mapped[str] = mapped_column(String(500), default="", nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), default="open", index=True, nullable=False
    )  # open | approved_allowlist | confirmed_phishing | dismissed
    resolution_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_rule_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("list_rules.id", ondelete="SET NULL"), nullable=True
    )
    reported_by_api_key_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("api_keys.id", ondelete="SET NULL"), nullable=True
    )
    resolved_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, index=True, nullable=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AdminAuditLog(Base):
    __tablename__ = "admin_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    admin_user_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("admin_users.id", ondelete="SET NULL"), nullable=True
    )
    admin_username: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    target_type: Mapped[str] = mapped_column(String(48), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    details_json: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    ip_address: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now, index=True, nullable=False)
