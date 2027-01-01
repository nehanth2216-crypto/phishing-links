"""Train and register the bundled starter phishing URL model (v1.0.0-starter).

Marks the model with ``is_starter=True`` so the API, Admin UI, and CLI clearly
identify it as a starter model until retrained on live feeds and console labels.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sklearn.utils.class_weight import compute_sample_weight  # noqa: E402

from app.registry import ModelRegistry  # noqa: E402
from app.retrain import (  # noqa: E402
    build_classifier,
    build_feature_matrix,
    deduplicate_samples,
    evaluate_model,
    fit_platt_calibrator,
    format_comparison_table,
    load_csv_samples,
    split_by_domain_group,
)

STARTER_VERSION = "v1.0.0-starter"
DEFAULT_CSV = REPO_ROOT / "scripts" / "seed_data" / "starter_urls.csv"


def main() -> int:
    parser = argparse.ArgumentParser(description="Train initial bundled starter phishing classifier.")
    parser.add_argument("--csv", default=str(DEFAULT_CSV), help="Starter labeled CSV path.")
    parser.add_argument("--model-store", default=str(REPO_ROOT / "model_store"), help="Model store directory.")
    parser.add_argument("--force", action="store_true", help="Overwrite existing starter version if active.")
    args = parser.parse_args()

    registry = ModelRegistry(args.model_store)
    existing_active = registry.get_active_metadata()
    if existing_active and not existing_active.is_starter and not args.force:
        print(
            f"Refusing to overwrite non-starter active model {existing_active.version}. "
            "Use 'python -m app.cli retrain' instead.",
            file=sys.stderr,
        )
        return 1

    samples, skipped, csv_sha = load_csv_samples(args.csv, source_name="synthetic_starter_csv")
    deduped, conflicts = deduplicate_samples(samples)
    x_all, y_all, groups_all = build_feature_matrix(deduped)
    train_idx, test_idx, split_strategy = split_by_domain_group(y_all, groups_all, test_size=0.25, random_state=42)

    model = build_classifier(random_state=42)
    sample_weights = compute_sample_weight("balanced", y_all[train_idx])
    model.fit(x_all[train_idx], y_all[train_idx], sample_weight=sample_weights)
    calibration = fit_platt_calibrator(x_all[train_idx], y_all[train_idx], groups_all[train_idx], random_state=42)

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

    training_sources = {
        "kind": "synthetic_starter_dataset",
        "csv_path": str(Path(args.csv).name),
        "csv_sha256": csv_sha,
        "skipped_rows": skipped,
        "label_conflicts_dropped": conflicts,
        "total_deduped": len(deduped),
        "benign_count": int((y_all == 0).sum()),
        "phishing_count": int((y_all == 1).sum()),
    }

    meta = registry.register_candidate(
        model,
        STARTER_VERSION,
        metrics,
        training_sources,
        is_starter=True,
        warn_threshold=0.30,
        block_threshold=0.70,
        notes="Starter model trained on synthetic seed URLs (fixed digit/TLD bias, Platt calibrated). Retrain on real feeds and console labels before production reliance.",
        overwrite=args.force or (existing_active is None or existing_active.version == STARTER_VERSION),
    )

    if existing_active is None or existing_active.is_starter or args.force:
        active_meta = registry.activate(STARTER_VERSION)
        print(f"Registered and activated starter model: {active_meta.version} (is_starter={active_meta.is_starter})")
        print(f"SHA-256: {active_meta.artifact_sha256}")
        print(f"Metrics: {active_meta.metrics}")
    else:
        print(format_comparison_table(existing_active, meta))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
