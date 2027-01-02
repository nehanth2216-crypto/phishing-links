"""Integration tests for retraining CLI, candidate gating, DB label loading, and feed SSRF checks."""

from __future__ import annotations

import csv
import json
from pathlib import Path
import shutil
import sqlite3

import pytest

from app import cli
from app.registry import ModelRegistry
from app.retrain import (
    deduplicate_samples,
    load_csv_samples,
    load_db_labeled_samples,
    validate_public_https_url,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
STARTER_CSV = REPO_ROOT / "scripts" / "seed_data" / "starter_urls.csv"


def test_offline_retrain_saves_candidate_only_and_zero_domain_overlap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    store = tmp_path / "model_store"
    shutil.copytree(REPO_ROOT / "model_store", store)
    registry = ModelRegistry(store)
    original_active = registry.get_active_metadata()
    assert original_active is not None
    assert original_active.version == "v1.1.0-realfeed"
    assert original_active.is_starter is False

    rc = cli.main(
        [
            "retrain",
            "--offline",
            str(STARTER_CSV),
            "--version",
            "v1.0.1-cand",
            "--model-store",
            str(store),
            "--notes",
            "Offline test candidate",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Candidate model: v1.0.1-cand (candidate)" in out
    assert "domain_overlap_count: 0" in out
    for metric in ("accuracy", "precision", "recall", "f1", "roc_auc", "fpr"):
        assert metric in out

    # Candidate gate invariant: active pointer MUST NOT change automatically.
    assert registry.get_active_metadata().version == original_active.version  # type: ignore[union-attr]
    cand = registry.get_metadata("v1.0.1-cand")
    assert cand.status == "candidate"
    assert cand.is_starter is False
    assert cand.metrics["domain_overlap_count"] == 0

    # Explicit activate & rollback work cleanly.
    assert cli.main(["activate", "v1.0.1-cand", "--model-store", str(store)]) == 0
    assert registry.get_active_metadata().version == "v1.0.1-cand"  # type: ignore[union-attr]
    assert cli.main(["rollback", original_active.version, "--model-store", str(store)]) == 0
    assert registry.get_active_metadata().version == original_active.version  # type: ignore[union-attr]


def test_check_url_cli_hides_raw_features_unless_technical(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = cli.main(["check-url", "https://paypa1-secure.login-check.top/verify"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "technical_details" not in payload
    assert payload["model_version"] == "v1.1.0-realfeed"
    assert payload["is_starter_model"] is False
    assert payload["verdict"] in {"warn", "block"}
    assert payload["reasons"]

    rc_tech = cli.main(["check-url", "https://paypa1-secure.login-check.top/verify", "--technical"])
    assert rc_tech == 0
    tech_payload = json.loads(capsys.readouterr().out)
    assert "technical_details" in tech_payload
    assert "features" in tech_payload["technical_details"]


def test_load_db_labels_readonly_and_conflict_drop(tmp_path: Path) -> None:
    db_file = tmp_path / "test.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE verdicts (id TEXT PRIMARY KEY, normalized_url TEXT, admin_label TEXT)")
    conn.executemany(
        "INSERT INTO verdicts (id, normalized_url, admin_label) VALUES (?, ?, ?)",
        [
            ("1", "https://good-firm.example/login", "benign"),
            ("2", "https://bad-phish.top/verify", "phishing"),
            ("3", "https://unlabeled.example/", None),
        ],
    )
    conn.commit()
    conn.close()

    samples, skipped = load_db_labeled_samples(db_file)
    assert skipped == 0
    assert len(samples) == 2
    assert {s.label for s in samples} == {0, 1}

    csv_file = tmp_path / "conflicts.csv"
    with csv_file.open("w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])
        w.writerow(["https://same.example/a", "0"])
        w.writerow(["https://same.example/a", "1"])
        w.writerow(["https://clean.example/b", "benign"])
    raw_samples, _skip, _sha = load_csv_samples(csv_file)
    deduped, conflicts = deduplicate_samples(raw_samples)
    assert conflicts == 1
    assert len(deduped) == 1
    assert deduped[0].url == "https://clean.example/b"


@pytest.mark.parametrize(
    "bad_feed",
    [
        "http://example.com/feed.txt",
        "https://127.0.0.1/feed.txt",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/feed.txt",
        "https://192.168.1.1/feed.txt",
        "https://[::1]/feed.txt",
        "https://[::ffff:127.0.0.1]/feed.txt",
    ],
)
def test_feed_fetcher_rejects_http_and_private_ips(bad_feed: str) -> None:
    with pytest.raises(ValueError):
        validate_public_https_url(bad_feed)
