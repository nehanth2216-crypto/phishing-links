"""Train and register a real-feed Gradient Boosting model (candidate-only).

Uses locally downloaded public threat-intelligence and top-domain feeds so no
live phishing URLs are ever committed to Git or fetched unsafely:
  - OpenPhish Community Feed (active full phishing URLs)
  - Phishing Army blocklist (curated phishing domains)
  - Tranco top list (ranked benign domains, cross-filtered against phishing)
  - Optional official brand catalog hosts (train split only, zero test overlap)

Always registers the model with ``status='candidate'`` (never auto-activates)
and prints an honest apples-to-apples comparison against the currently active
model on the exact same domain-grouped real-feed holdout.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import random
import sys
from typing import Any

import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.utils.class_weight import compute_sample_weight

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.registry import ModelRegistry  # noqa: E402
from app.retrain import (  # noqa: E402
    LabeledSample,
    build_feature_matrix,
    deduplicate_samples,
    evaluate_model,
    fit_platt_calibrator,
    format_comparison_table,
    split_by_domain_group,
)
from app.url_normalizer import URLValidationError, normalize_url  # noqa: E402

BRAND_CATALOG_PATH = BACKEND_DIR / "app" / "data" / "brand_domains.json"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _to_sample(url: str, label: int, source: str) -> LabeledSample | None:
    try:
        norm = normalize_url(url)
        return LabeledSample(norm.normalized_url, label, norm.registrable_domain, source)
    except URLValidationError:
        return None


def _build_classifier(random_state: int) -> GradientBoostingClassifier:
    return GradientBoostingClassifier(
        n_estimators=250,
        learning_rate=0.05,
        max_depth=4,
        subsample=0.80,
        min_samples_leaf=8,
        random_state=random_state,
    )


def _load_real_feeds(
    openphish_path: Path,
    phishing_army_path: Path,
    tranco_path: Path,
    *,
    max_per_class: int,
    seed: int,
) -> tuple[list[LabeledSample], dict[str, Any]]:
    rng = random.Random(seed)

    tr_all = [
        line.strip().split(",", 1)[1].lower()
        for line in tranco_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if "," in line
    ]
    tr_top100k = set(tr_all[:100000])

    pa_all = [
        line.strip().lower()
        for line in phishing_army_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    pa_set = set(pa_all)
    pa_clean = [d for d in pa_all if d not in tr_top100k]
    tr_clean = [d for d in tr_all[:100000] if d not in pa_set]

    op_raw = [
        line.strip()
        for line in openphish_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.startswith("#")
    ]

    op_samples = [s for u in op_raw if (s := _to_sample(u, 1, "openphish")) is not None]

    rng.shuffle(pa_clean)
    pa_target = max(0, max_per_class - len(op_samples))
    pa_samples: list[LabeledSample] = []
    for dom in pa_clean:
        if len(pa_samples) >= pa_target:
            break
        s = _to_sample(f"https://{dom}/", 1, "phishing_army")
        if s is not None:
            pa_samples.append(s)

    rng.shuffle(tr_clean)
    tr_samples: list[LabeledSample] = []
    for dom in tr_clean:
        if len(tr_samples) >= max_per_class:
            break
        s = _to_sample(f"https://{dom}/", 0, "tranco")
        if s is not None:
            tr_samples.append(s)

    deduped, conflicts = deduplicate_samples(op_samples + pa_samples + tr_samples)
    sources = {
        "kind": "real_public_feeds",
        "openphish": {
            "path": openphish_path.name,
            "sha256": _sha256_file(openphish_path),
            "count": len(op_samples),
        },
        "phishing_army": {
            "path": phishing_army_path.name,
            "sha256": _sha256_file(phishing_army_path),
            "count": len(pa_samples),
            "excluded_in_tranco_top100k": len(pa_all) - len(pa_clean),
        },
        "tranco": {
            "path": tranco_path.name,
            "sha256": _sha256_file(tranco_path),
            "count": len(tr_samples),
            "pool_range": "ranks 1-100000 (excluding Phishing Army)",
        },
        "label_conflicts_dropped": conflicts,
        "total_deduped": len(deduped),
        "benign_count": sum(1 for s in deduped if s.label == 0),
        "phishing_count": sum(1 for s in deduped if s.label == 1),
        "seed": seed,
    }
    return deduped, sources


def _load_brand_train_only(test_domains: set[str]) -> list[LabeledSample]:
    data = json.loads(BRAND_CATALOG_PATH.read_text(encoding="utf-8"))
    out: list[LabeledSample] = []
    for entry in data.get("brands", []):
        for dom in entry.get("official_domains", []):
            dom_l = dom.lower()
            for host in (dom_l, f"www.{dom_l}", f"accounts.{dom_l}"):
                s = _to_sample(f"https://{host}/", 0, "official_brand_catalog")
                if s is not None and s.registrable_domain not in test_domains:
                    out.append(s)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Train a real-feed candidate model (no auto-activation).")
    parser.add_argument("--openphish", required=True, help="Path to downloaded OpenPhish feed.txt")
    parser.add_argument("--phishing-army", required=True, help="Path to downloaded Phishing Army blocklist")
    parser.add_argument("--tranco", required=True, help="Path to downloaded Tranco rank,domain CSV")
    parser.add_argument("--tranco-id", default="", help="Immutable Tranco list ID (e.g., WNVN9)")
    parser.add_argument("--version", default="v1.1.0-realfeed", help="Candidate model version tag")
    parser.add_argument("--max-per-class", type=int, default=16000, help="Target samples per class")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--model-store", default=str(REPO_ROOT / "model_store"))
    parser.add_argument("--notes", default="")
    args = parser.parse_args()

    samples, sources = _load_real_feeds(
        Path(args.openphish),
        Path(args.phishing_army),
        Path(args.tranco),
        max_per_class=args.max_per_class,
        seed=args.seed,
    )
    if args.tranco_id:
        sources["tranco"]["list_id"] = args.tranco_id

    x_all, y_all, groups_all = build_feature_matrix(samples)
    train_idx, test_idx, split_strategy = split_by_domain_group(
        y_all, groups_all, test_size=0.25, random_state=args.seed
    )
    test_domains = set(groups_all[test_idx].tolist())
    brand_train = _load_brand_train_only(test_domains)
    sources["official_brand_train_only_count"] = len(brand_train)

    if brand_train:
        x_b, y_b, g_b = build_feature_matrix(brand_train)
        x_train = np.vstack([x_all[train_idx], x_b])
        y_train = np.concatenate([y_all[train_idx], y_b])
        g_train = np.concatenate([groups_all[train_idx], g_b])
    else:
        x_train, y_train, g_train = x_all[train_idx], y_all[train_idx], groups_all[train_idx]

    overlap = set(g_train.tolist()) & test_domains
    if overlap:
        raise RuntimeError(f"Domain leakage detected: {sorted(overlap)[:5]}")

    model = _build_classifier(args.seed)
    weights = compute_sample_weight("balanced", y_train)
    model.fit(x_train, y_train, sample_weight=weights)
    calibration = fit_platt_calibrator(x_train, y_train, g_train, random_state=args.seed)

    metrics = evaluate_model(
        model,
        x_all[test_idx],
        y_all[test_idx],
        threshold=0.50,
        split_strategy=split_strategy,
        train_size=len(y_train),
        domain_overlap_count=0,
        calibration=calibration,
    )

    op_test_idx = [i for i in test_idx if samples[i].source == "openphish"]
    if op_test_idx:
        op_probs = model.predict_proba(x_all[op_test_idx])[:, 1]
        metrics["openphish_holdout"] = {
            "count": len(op_test_idx),
            "recall_at_0_5": round(float(np.mean(op_probs >= 0.50)), 4),
            "recall_at_0_3": round(float(np.mean(op_probs >= 0.30)), 4),
        }

    registry = ModelRegistry(args.model_store)
    active_model, active_meta = registry.load_active_model()
    if active_meta is not None:
        baseline_on_real = evaluate_model(
            active_model,
            x_all[test_idx],
            y_all[test_idx],
            threshold=0.50,
            split_strategy=split_strategy,
            train_size=int(active_meta.metrics.get("train_size", 0)),
            domain_overlap_count=0,
            calibration=active_meta.metrics.get("calibration"),
        )
        metrics["baseline_active_on_same_real_holdout"] = {
            "version": active_meta.version,
            "accuracy": baseline_on_real["accuracy"],
            "precision": baseline_on_real["precision"],
            "recall": baseline_on_real["recall"],
            "f1": baseline_on_real["f1"],
            "roc_auc": baseline_on_real["roc_auc"],
            "fpr": baseline_on_real["fpr"],
            "brier_score": baseline_on_real["brier_score"],
            "confusion_matrix": baseline_on_real["confusion_matrix"],
        }

    notes = args.notes or (
        "Trained on real public feeds (OpenPhish Community Feed + Phishing Army vs. Tranco "
        f"{args.tranco_id or 'top-list'}) with zero path augmentation and zero train/test domain overlap."
    )
    cand = registry.register_candidate(
        model,
        args.version,
        metrics,
        sources,
        is_starter=False,
        warn_threshold=0.30,
        block_threshold=0.70,
        notes=notes,
        overwrite=True,
    )
    print(format_comparison_table(active_meta, cand))
    print("\nReal-feed candidate metrics:", json.dumps(metrics, indent=2))
    print(f"Artifact SHA-256: {cand.artifact_sha256}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
