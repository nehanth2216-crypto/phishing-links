"""Command-line interface for model retraining, registry management, and local URL inspection."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from typing import Sequence

from sqlalchemy import select

from app.config import get_settings
from app.db import Base, create_db_engine, create_session_factory
from app.explainer import explain_prediction
from app.features import extract_features
from app.models import AdminUser, ApiKey
from app.registry import ModelRegistry, RegistryError
from app.retrain import format_comparison_table, run_retrain
from app.security import generate_api_key, hash_password, record_audit_log
from app.service import sync_model_registry_to_db
from app.url_normalizer import URLValidationError


def _verdict_from_score(score: float, warn_threshold: float, block_threshold: float) -> str:
    if score >= block_threshold:
        return "block"
    if score >= warn_threshold:
        return "warn"
    return "allow"


def _cmd_retrain(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.model_store)
    _cand, _active, table = run_retrain(
        registry,
        offline_csv=args.offline,
        db_path=args.db_path,
        use_feeds=args.use_feeds,
        version=args.version,
        notes=args.notes,
        random_state=args.seed,
        test_size=args.test_size,
    )
    print(table)
    return 0


def _cmd_models(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.model_store)
    models = registry.list_models()
    if not models:
        print("No models registered.")
        return 0
    print(f"{'Version':<24} {'Status':<10} {'Starter':<8} {'F1':>7} {'AUC':>7} {'FPR':>7}  {'Created At'}")
    print("-" * 92)
    for m in models:
        f1 = m.metrics.get("f1", 0.0)
        auc = m.metrics.get("roc_auc", 0.0)
        fpr = m.metrics.get("fpr", 0.0)
        print(
            f"{m.version:<24} {m.status:<10} {str(m.is_starter).lower():<8} "
            f"{f1:>7.4f} {auc:>7.4f} {fpr:>7.4f}  {m.created_at}"
        )
    return 0


def _cmd_compare(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.model_store)
    cand = registry.get_metadata(args.candidate)
    active = registry.get_metadata(args.active) if args.active else registry.get_active_metadata()
    print(format_comparison_table(active, cand))
    return 0


def _cmd_activate(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.model_store)
    meta = registry.activate(args.version)
    print(f"Activated model version: {meta.version} (starter={meta.is_starter})")
    return 0


def _cmd_rollback(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.model_store)
    meta = registry.rollback(args.version)
    print(f"Rolled back active model to: {meta.version} (starter={meta.is_starter})")
    return 0


def _cmd_check_url(args: argparse.Namespace) -> int:
    registry = ModelRegistry(args.model_store)
    model, meta = registry.load_active_model()
    extracted = extract_features(args.url)
    score = float(model.predict_proba([extracted.vector])[0, 1])
    verdict = _verdict_from_score(score, meta.warn_threshold, meta.block_threshold)
    explanation = explain_prediction(model, extracted, verdict)

    payload = {
        "normalized_url": extracted.normalized.normalized_url,
        "verdict": verdict,
        "risk_score": round(score, 4),
        "model_version": meta.version,
        "is_starter_model": meta.is_starter,
        "reasons": list(explanation.reasons),
        "highlights": [h.to_dict() for h in explanation.highlights],
    }
    if args.technical:
        payload["technical_details"] = {
            "bias": round(explanation.bias, 6),
            "raw_margin": round(explanation.raw_margin, 6),
            "features": extracted.values,
            "contributions": explanation.contributions,
        }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_bootstrap(args: argparse.Namespace) -> int:
    settings = get_settings()
    db_url = args.database_url or settings.database_url
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    session_factory = create_session_factory(engine)
    registry = ModelRegistry(args.model_store or settings.model_store_dir)

    username = args.username.strip().lower()
    password = os.environ.get(args.password_env, "") if args.password_env else ""
    if not password:
        if args.password:
            password = args.password
        else:
            password = getpass.getpass(f"Password for admin '{username}': ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                raise ValueError("Passwords do not match.")

    with session_factory() as db:
        sync_model_registry_to_db(db, registry)
        existing = db.scalar(select(AdminUser).where(AdminUser.username == username))
        if existing is None:
            admin_user = AdminUser(
                username=username,
                email=args.email.strip() if args.email else None,
                password_hash=hash_password(password),
                role="admin",
                is_active=True,
            )
            db.add(admin_user)
            db.flush()
            record_audit_log(
                db,
                action="bootstrap.admin_create",
                target_type="admin_user",
                target_id=admin_user.id,
                admin_user_id=admin_user.id,
                admin_username=admin_user.username,
                details={"source": "cli"},
            )
            print(f"Created admin user: {admin_user.username}")
        else:
            admin_user = existing
            print(f"Admin user already exists: {admin_user.username}")

        if args.create_api_key:
            plaintext, prefix, key_hash = generate_api_key(settings.api_key_pepper)
            api_key = ApiKey(
                name=args.key_name.strip(),
                key_prefix=prefix,
                key_hash=key_hash,
                rate_limit_per_min=args.rate_limit,
                is_active=True,
                created_by=admin_user.id,
            )
            db.add(api_key)
            db.flush()
            record_audit_log(
                db,
                action="api_key.create",
                target_type="api_key",
                target_id=api_key.id,
                admin_user_id=admin_user.id,
                admin_username=admin_user.username,
                details={"name": api_key.name, "key_prefix": prefix, "source": "cli_bootstrap"},
            )
            print(f"Created API key '{api_key.name}' (prefix={prefix}). Save this plaintext key NOW (shown once):")
            print(plaintext)
        db.commit()
    engine.dispose()
    return 0


def _cmd_create_api_key(args: argparse.Namespace) -> int:
    settings = get_settings()
    db_url = args.database_url or settings.database_url
    engine = create_db_engine(db_url)
    session_factory = create_session_factory(engine)
    with session_factory() as db:
        plaintext, prefix, key_hash = generate_api_key(settings.api_key_pepper)
        row = ApiKey(
            name=args.name.strip(),
            key_prefix=prefix,
            key_hash=key_hash,
            rate_limit_per_min=args.rate_limit,
            is_active=True,
        )
        db.add(row)
        db.flush()
        record_audit_log(
            db,
            action="api_key.create",
            target_type="api_key",
            target_id=row.id,
            admin_username="cli",
            details={"name": row.name, "key_prefix": prefix, "source": "cli"},
        )
        db.commit()
    engine.dispose()
    print(f"Created API key '{args.name}' (prefix={prefix}). Save this plaintext key NOW (shown once):")
    print(plaintext)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli", description="Phishing Link Checker CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_retrain = sub.add_parser("retrain", help="Train and register a new candidate model (never auto-activates).")
    p_retrain.add_argument("--offline", help="Path to offline labeled CSV (columns: url,label).")
    p_retrain.add_argument("--db-path", help="Path to SQLite database for console-labeled verdicts.")
    p_retrain.add_argument("--use-feeds", action="store_true", help="Fetch configured public HTTPS threat feeds.")
    p_retrain.add_argument("--version", help="Explicit version tag for the candidate model.")
    p_retrain.add_argument("--notes", default="", help="Optional notes stored in metadata.json.")
    p_retrain.add_argument("--seed", type=int, default=42, help="Random seed for split and training.")
    p_retrain.add_argument("--test-size", type=float, default=0.25, help="Fraction of domain groups for evaluation.")
    p_retrain.add_argument("--model-store", help="Override model_store directory.")
    p_retrain.set_defaults(func=_cmd_retrain)

    p_models = sub.add_parser("models", help="List registered model versions.")
    p_models.add_argument("--model-store", help="Override model_store directory.")
    p_models.set_defaults(func=_cmd_models)

    p_compare = sub.add_parser("compare", help="Compare active model against a candidate.")
    p_compare.add_argument("candidate", help="Candidate model version.")
    p_compare.add_argument("--active", help="Optional baseline version (defaults to active).")
    p_compare.add_argument("--model-store", help="Override model_store directory.")
    p_compare.set_defaults(func=_cmd_compare)

    p_activate = sub.add_parser("activate", help="Explicitly activate a candidate model version.")
    p_activate.add_argument("version", help="Version tag to activate.")
    p_activate.add_argument("--model-store", help="Override model_store directory.")
    p_activate.set_defaults(func=_cmd_activate)

    p_rollback = sub.add_parser("rollback", help="Roll back to an archived model version.")
    p_rollback.add_argument("version", help="Archived version tag to restore.")
    p_rollback.add_argument("--model-store", help="Override model_store directory.")
    p_rollback.set_defaults(func=_cmd_rollback)

    p_check = sub.add_parser("check-url", help="Classify a single URL offline using the active model.")
    p_check.add_argument("url", help="URL to inspect.")
    p_check.add_argument("--technical", action="store_true", help="Include raw features and tree contributions.")
    p_check.add_argument("--model-store", help="Override model_store directory.")
    p_check.set_defaults(func=_cmd_check_url)

    p_boot = sub.add_parser("bootstrap", help="Create initial admin user and optional extension API key.")
    p_boot.add_argument("--username", required=True, help="Admin username.")
    p_boot.add_argument("--email", default="", help="Optional admin email.")
    p_boot.add_argument("--password", default="", help="Admin password (prefer --password-env or prompt).")
    p_boot.add_argument("--password-env", default="", help="Read admin password from this environment variable.")
    p_boot.add_argument("--create-api-key", action="store_true", help="Also generate an initial extension API key.")
    p_boot.add_argument("--key-name", default="Default Chrome Extension", help="Name for the initial API key.")
    p_boot.add_argument("--rate-limit", type=int, default=120, help="Requests/min cap for the initial API key.")
    p_boot.add_argument("--database-url", default="", help="Override DATABASE_URL.")
    p_boot.add_argument("--model-store", default="", help="Override MODEL_STORE_DIR.")
    p_boot.set_defaults(func=_cmd_bootstrap)

    p_key = sub.add_parser("create-api-key", help="Generate a new hashed extension API key.")
    p_key.add_argument("--name", required=True, help="Descriptive name for this key.")
    p_key.add_argument("--rate-limit", type=int, default=120, help="Requests/min cap.")
    p_key.add_argument("--database-url", default="", help="Override DATABASE_URL.")
    p_key.set_defaults(func=_cmd_create_api_key)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (RegistryError, URLValidationError, ValueError, FileNotFoundError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
