"""Model retraining pipeline with domain-leakage-aware splitting and safe feed fetching.

Always registers newly trained models as ``candidate`` without auto-activating.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import os
from pathlib import Path
import socket
import sqlite3
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold, cross_val_predict
from sklearn.utils.class_weight import compute_sample_weight

from app.features import FEATURE_NAMES, extract_features
from app.registry import ModelMetadata, ModelRegistry
from app.url_normalizer import URLValidationError, normalize_url

FEED_TIMEOUT_SECONDS = 15.0
FEED_MAX_BYTES = 10 * 1024 * 1024  # 10 MB cap per feed
FEED_MAX_REDIRECTS = 3

_LABEL_MAP = {
    "0": 0,
    "benign": 0,
    "legit": 0,
    "legitimate": 0,
    "safe": 0,
    "allow": 0,
    "1": 1,
    "phishing": 1,
    "malicious": 1,
    "bad": 1,
    "block": 1,
}


@dataclass(frozen=True)
class LabeledSample:
    url: str
    label: int
    registrable_domain: str
    source: str


def _is_public_unicast_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_public_unicast_ip(ip_obj.ipv4_mapped)
    return not (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_https_url(url: str) -> str:
    """Validate that an admin-configured feed URL uses HTTPS and resolves only to public IPs."""
    parsed = urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise ValueError(f"Feed URL must use https:// with a valid host: {url!r}")
    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"Could not resolve feed host {parsed.hostname!r}: {exc}") from exc
    if not infos:
        raise ValueError(f"Feed host resolved to no addresses: {parsed.hostname!r}")
    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if not _is_public_unicast_ip(ip_obj):
            raise ValueError(f"Blocked non-public IP {ip_str} for feed URL {url!r}")
    return url


class _SafeHTTPSRedirectHandler(HTTPRedirectHandler):
    def __init__(self, max_redirects: int = FEED_MAX_REDIRECTS) -> None:
        self._count = 0
        self._max_redirects = max_redirects

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._count += 1
        if self._count > self._max_redirects:
            raise ValueError("Feed URL exceeded maximum redirects.")
        resolved = urljoin(req.full_url, newurl)
        validate_public_https_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def fetch_public_feed_samples(
    feed_url: str,
    label: int,
    feed_name: str,
    *,
    max_items: int = 5000,
    timeout: float = FEED_TIMEOUT_SECONDS,
    max_bytes: int = FEED_MAX_BYTES,
) -> tuple[list[LabeledSample], int]:
    """Fetch an explicitly configured public HTTPS feed (never user-submitted URLs)."""
    validate_public_https_url(feed_url)
    opener = build_opener(_SafeHTTPSRedirectHandler())
    request = Request(feed_url, headers={"User-Agent": "CehpointPhishingChecker-Retrainer/0.1"})

    try:
        with opener.open(request, timeout=timeout) as resp:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Feed {feed_name!r} exceeded maximum size of {max_bytes} bytes.")
                chunks.append(chunk)
    except (HTTPError, URLError, OSError) as exc:
        raise RuntimeError(f"Failed to download feed {feed_name!r}: {exc}") from exc

    text = b"".join(chunks).decode("utf-8", errors="replace")
    samples: list[LabeledSample] = []
    skipped = 0
    for line in text.splitlines():
        if len(samples) >= max_items:
            break
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        # Handle Tranco-style "rank,domain" lines cleanly.
        if "," in raw and not raw.lower().startswith(("http://", "https://")):
            parts = raw.split(",", 1)
            candidate_url = f"https://{parts[1].strip()}/" if parts[0].strip().isdigit() else parts[0].strip()
        else:
            candidate_url = raw if "://" in raw else f"https://{raw}/"
        try:
            norm = normalize_url(candidate_url)
        except URLValidationError:
            skipped += 1
            continue
        samples.append(
            LabeledSample(
                url=norm.normalized_url,
                label=label,
                registrable_domain=norm.registrable_domain,
                source=feed_name,
            )
        )
    return samples, skipped


def parse_label(raw_label: str) -> int:
    key = raw_label.strip().lower()
    if key not in _LABEL_MAP:
        raise ValueError(f"Unrecognized label {raw_label!r}. Expected 0/benign or 1/phishing.")
    return _LABEL_MAP[key]


def load_csv_samples(csv_path: Path | str, source_name: str | None = None) -> tuple[list[LabeledSample], int, str]:
    """Load labeled URLs from a CSV containing ``url`` and ``label`` columns.

    Returns ``(samples, skipped_count, file_sha256)``.
    """
    path = Path(csv_path)
    if not path.is_file():
        raise FileNotFoundError(f"CSV dataset not found: {path}")

    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    samples: list[LabeledSample] = []
    skipped = 0
    src = source_name or f"csv:{path.name}"

    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames or "url" not in reader.fieldnames or "label" not in reader.fieldnames:
            raise ValueError("CSV must contain header columns 'url' and 'label'.")
        for row in reader:
            raw_url = (row.get("url") or "").strip()
            raw_label = (row.get("label") or "").strip()
            if not raw_url or not raw_label:
                skipped += 1
                continue
            try:
                norm = normalize_url(raw_url)
                label = parse_label(raw_label)
            except (URLValidationError, ValueError):
                skipped += 1
                continue
            samples.append(
                LabeledSample(
                    url=norm.normalized_url,
                    label=label,
                    registrable_domain=norm.registrable_domain,
                    source=src,
                )
            )
    return samples, skipped, digest


def load_db_labeled_samples(db_path: Path | str) -> tuple[list[LabeledSample], int]:
    """Read admin-labeled verdicts from the SQLite database in strict read-only mode."""
    path = Path(db_path).resolve()
    if not path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {path}")

    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT normalized_url, admin_label FROM verdicts WHERE admin_label IN ('benign', 'phishing')"
        ).fetchall()
    except sqlite3.OperationalError as exc:
        raise RuntimeError(f"Could not read labeled verdicts from {path}: {exc}") from exc
    finally:
        conn.close()

    samples: list[LabeledSample] = []
    skipped = 0
    for raw_url, raw_label in rows:
        try:
            norm = normalize_url(raw_url)
            label = parse_label(raw_label)
        except (URLValidationError, ValueError):
            skipped += 1
            continue
        samples.append(
            LabeledSample(
                url=norm.normalized_url,
                label=label,
                registrable_domain=norm.registrable_domain,
                source="console_db",
            )
        )
    return samples, skipped


def deduplicate_samples(samples: list[LabeledSample]) -> tuple[list[LabeledSample], int]:
    """Deduplicate by normalized URL and drop URLs with conflicting labels."""
    by_url: dict[str, LabeledSample] = {}
    conflicts: set[str] = set()
    for sample in samples:
        existing = by_url.get(sample.url)
        if existing is None:
            by_url[sample.url] = sample
        elif existing.label != sample.label:
            conflicts.add(sample.url)
    cleaned = [s for u, s in by_url.items() if u not in conflicts]
    return cleaned, len(conflicts)


def build_feature_matrix(samples: list[LabeledSample]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    vectors: list[tuple[float, ...]] = []
    labels: list[int] = []
    groups: list[str] = []
    for sample in samples:
        extracted = extract_features(sample.url)
        vectors.append(extracted.vector)
        labels.append(sample.label)
        groups.append(extracted.normalized.registrable_domain or extracted.normalized.host)
    return (
        np.asarray(vectors, dtype=np.float64),
        np.asarray(labels, dtype=np.int64),
        np.asarray(groups, dtype=object),
    )


def split_by_domain_group(
    y: np.ndarray,
    groups: np.ndarray,
    *,
    test_size: float = 0.25,
    random_state: int = 42,
) -> tuple[np.ndarray, np.ndarray, str]:
    """Split indices so zero registrable domains overlap between train and test."""
    unique_groups = np.unique(groups)
    if len(unique_groups) < 4:
        raise ValueError(f"Need at least 4 distinct registrable domains to split safely; got {len(unique_groups)}.")

    n_splits = max(2, min(round(1.0 / test_size), len(unique_groups)))
    try:
        splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
        train_idx, test_idx = next(splitter.split(np.zeros(len(y)), y, groups))
        if len(np.unique(y[train_idx])) < 2 or len(np.unique(y[test_idx])) < 2:
            raise ValueError("StratifiedGroupKFold produced single-class split.")
        strategy = f"StratifiedGroupKFold(n_splits={n_splits}, grouped_by=registrable_domain)"
    except ValueError:
        gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
        train_idx, test_idx = next(gss.split(np.zeros(len(y)), y, groups))
        strategy = f"GroupShuffleSplit(test_size={test_size}, grouped_by=registrable_domain)"

    overlap = set(groups[train_idx].tolist()) & set(groups[test_idx].tolist())
    if overlap:
        raise RuntimeError(f"Domain leakage detected in split: {sorted(overlap)[:5]}")
    return train_idx, test_idx, strategy


def build_classifier(random_state: int = 42) -> GradientBoostingClassifier:
    return GradientBoostingClassifier(
        n_estimators=160,
        learning_rate=0.05,
        max_depth=3,
        subsample=0.80,
        min_samples_leaf=8,
        random_state=random_state,
    )


def fit_platt_calibrator(
    x_train: np.ndarray,
    y_train: np.ndarray,
    groups_train: np.ndarray,
    *,
    random_state: int = 42,
) -> dict[str, Any]:
    """Fit group-aware out-of-fold Platt sigmoid calibration parameters."""
    unique_groups = np.unique(groups_train)
    n_splits = min(4, len(unique_groups))
    if n_splits < 2 or len(np.unique(y_train)) < 2:
        return {"method": "none"}
    try:
        cv = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
        base = build_classifier(random_state=random_state)
        oof_probs = cross_val_predict(base, x_train, y_train, cv=cv, groups=groups_train, method="predict_proba")[:, 1]
        eps = 1e-3
        clipped = np.clip(oof_probs, eps, 1.0 - eps)
        logits = np.log(clipped / (1.0 - clipped)).reshape(-1, 1)
        # Zero-intercept temperature scaling keeps p=0.50 unbiased while smoothing overconfident logits.
        lr = LogisticRegression(fit_intercept=False, solver="lbfgs")
        lr.fit(logits, y_train)
        coef = float(lr.coef_[0, 0])
        if coef <= 0.05 or not np.isfinite(coef):
            return {"method": "none"}
        # Prevent temperature scaling from sharpening already-sharp logits above 1.0.
        coef = min(coef, 1.0)
        cal_oof = 1.0 / (1.0 + np.exp(-np.clip(coef * logits[:, 0], -30.0, 30.0)))
        raw_brier = float(brier_score_loss(y_train, oof_probs))
        cal_brier = float(brier_score_loss(y_train, cal_oof))
        return {
            "method": "platt_sigmoid",
            "coef": round(coef, 6),
            "intercept": 0.0,
            "oof_brier_uncalibrated": round(raw_brier, 4),
            "oof_brier_calibrated": round(cal_brier, 4),
        }
    except Exception:
        return {"method": "none"}


def _apply_calibrator(probs: np.ndarray, calibration: dict[str, Any] | None) -> np.ndarray:
    if not calibration or calibration.get("method") != "platt_sigmoid":
        return probs
    coef = float(calibration["coef"])
    intercept = float(calibration["intercept"])
    clipped = np.clip(probs, 1e-6, 1.0 - 1e-6)
    logits = np.log(clipped / (1.0 - clipped))
    cal_logits = np.clip(coef * logits + intercept, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-cal_logits))


def evaluate_model(
    model: GradientBoostingClassifier,
    x_test: np.ndarray,
    y_test: np.ndarray,
    *,
    threshold: float = 0.50,
    split_strategy: str = "",
    train_size: int = 0,
    domain_overlap_count: int = 0,
    calibration: dict[str, Any] | None = None,
) -> dict[str, Any]:
    raw_probs = model.predict_proba(x_test)[:, 1]
    probs = _apply_calibrator(raw_probs, calibration)
    preds = (probs >= threshold).astype(np.int64)
    cm = confusion_matrix(y_test, preds, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    roc_auc = float(roc_auc_score(y_test, probs)) if len(np.unique(y_test)) > 1 else 0.0
    brier = float(brier_score_loss(y_test, probs))

    result: dict[str, Any] = {
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "fpr": round(float(fpr), 4),
        "brier_score": round(brier, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "threshold": threshold,
        "split_strategy": split_strategy,
        "train_size": int(train_size),
        "test_size": int(len(y_test)),
        "domain_overlap_count": int(domain_overlap_count),
        "feature_count": len(FEATURE_NAMES),
    }
    if calibration is not None:
        result["calibration"] = calibration
    return result


def format_comparison_table(active: ModelMetadata | None, candidate: ModelMetadata) -> str:
    """Format a readable side-by-side active vs. candidate evaluation table."""
    lines: list[str] = []
    act_label = f"{active.version}{' (starter)' if active.is_starter else ''}" if active else "(none)"
    cand_label = f"{candidate.version} (candidate)"
    lines.append(f"Active model   : {act_label}")
    lines.append(f"Candidate model: {cand_label}")
    lines.append("")
    lines.append(f"{'Metric':<18} {'Active':>10} {'Candidate':>10} {'Delta':>10}")
    lines.append("-" * 52)
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "fpr"):
        a_val = active.metrics.get(key) if active else None
        c_val = candidate.metrics.get(key)
        a_str = f"{a_val:.4f}" if isinstance(a_val, (int, float)) else "-"
        c_str = f"{c_val:.4f}" if isinstance(c_val, (int, float)) else "-"
        if isinstance(a_val, (int, float)) and isinstance(c_val, (int, float)):
            d_str = f"{c_val - a_val:+.4f}"
        else:
            d_str = "-"
        lines.append(f"{key:<18} {a_str:>10} {c_str:>10} {d_str:>10}")

    lines.append("")
    cand_cm = candidate.metrics.get("confusion_matrix", [[0, 0], [0, 0]])
    act_cm = active.metrics.get("confusion_matrix") if active else None
    lines.append(f"Candidate confusion matrix [[tn, fp], [fn, tp]]: {cand_cm}")
    if act_cm is not None:
        lines.append(f"Active confusion matrix    [[tn, fp], [fn, tp]]: {act_cm}")
    lines.append(f"Split strategy: {candidate.metrics.get('split_strategy', '-')}")
    lines.append(
        f"Train/Test sizes: {candidate.metrics.get('train_size', 0)} / {candidate.metrics.get('test_size', 0)} "
        f"| domain_overlap_count: {candidate.metrics.get('domain_overlap_count', -1)}"
    )
    lines.append("")
    lines.append(f"Saved with status='candidate' (NOT activated). Run: python -m app.cli activate {candidate.version}")
    return "\n".join(lines)


def default_candidate_version() -> str:
    return "v" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def run_retrain(
    registry: ModelRegistry,
    *,
    offline_csv: Path | str | None = None,
    db_path: Path | str | None = None,
    use_feeds: bool = False,
    version: str | None = None,
    notes: str = "",
    random_state: int = 42,
    test_size: float = 0.25,
    warn_threshold: float = 0.30,
    block_threshold: float = 0.70,
) -> tuple[ModelMetadata, ModelMetadata | None, str]:
    """Train and register a ``candidate`` model without auto-activating it."""
    all_samples: list[LabeledSample] = []
    sources_summary: dict[str, Any] = {"skipped_rows": 0, "feeds": []}

    if offline_csv is not None:
        csv_samples, skipped, csv_sha = load_csv_samples(offline_csv)
        all_samples.extend(csv_samples)
        sources_summary["offline_csv"] = {
            "path": str(offline_csv),
            "sha256": csv_sha,
            "count": len(csv_samples),
        }
        sources_summary["skipped_rows"] += skipped

    if db_path is not None:
        db_samples, skipped = load_db_labeled_samples(db_path)
        all_samples.extend(db_samples)
        sources_summary["console_db"] = {"path": str(db_path), "count": len(db_samples)}
        sources_summary["skipped_rows"] += skipped

    if use_feeds:
        feed_configs = [
            ("OPENPHISH_FEED_URL", 1, "openphish"),
            ("URLHAUS_FEED_URL", 1, "urlhaus"),
            ("TRANCO_TOP_URL", 0, "tranco"),
        ]
        for env_key, label, feed_name in feed_configs:
            feed_url = os.environ.get(env_key, "").strip()
            if not feed_url:
                continue
            feed_samples, skipped = fetch_public_feed_samples(feed_url, label, feed_name)
            all_samples.extend(feed_samples)
            sources_summary["feeds"].append({"name": feed_name, "count": len(feed_samples)})
            sources_summary["skipped_rows"] += skipped

    if not all_samples:
        raise ValueError("No training samples loaded. Provide --offline <csv>, --db-path <sqlite>, or feed env vars.")

    deduped, conflict_count = deduplicate_samples(all_samples)
    sources_summary["total_deduped"] = len(deduped)
    sources_summary["label_conflicts_dropped"] = conflict_count
    sources_summary["benign_count"] = sum(1 for s in deduped if s.label == 0)
    sources_summary["phishing_count"] = sum(1 for s in deduped if s.label == 1)

    if sources_summary["benign_count"] < 2 or sources_summary["phishing_count"] < 2:
        raise ValueError("Training data must include both benign and phishing examples.")

    x_all, y_all, groups_all = build_feature_matrix(deduped)
    train_idx, test_idx, split_strategy = split_by_domain_group(
        y_all, groups_all, test_size=test_size, random_state=random_state
    )

    model = build_classifier(random_state=random_state)
    sample_weights = compute_sample_weight("balanced", y_all[train_idx])
    model.fit(x_all[train_idx], y_all[train_idx], sample_weight=sample_weights)
    calibration = fit_platt_calibrator(x_all[train_idx], y_all[train_idx], groups_all[train_idx], random_state=random_state)

    metrics = evaluate_model(
        model,
        x_all[test_idx],
        y_all[test_idx],
        threshold=0.50,
        split_strategy=split_strategy,
        train_size=len(train_idx),
        domain_overlap_count=0,
        calibration=calibration,
    )

    cand_version = version or default_candidate_version()
    active_meta = registry.get_active_metadata()
    candidate_meta = registry.register_candidate(
        model,
        cand_version,
        metrics,
        sources_summary,
        is_starter=False,
        warn_threshold=warn_threshold,
        block_threshold=block_threshold,
        notes=notes,
    )
    table = format_comparison_table(active_meta, candidate_meta)
    return candidate_meta, active_meta, table
