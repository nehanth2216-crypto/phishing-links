"""Unit tests for the versioned model registry and integrity verification."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest
from sklearn.dummy import DummyClassifier

from app.registry import ModelRegistry, RegistryError, validate_version


def _dummy_model() -> DummyClassifier:
    clf = DummyClassifier(strategy="constant", constant=0)
    clf.fit(np.zeros((4, 39)), np.array([0, 0, 1, 1]))
    return clf


def _metrics(f1: float, fpr: float) -> dict:
    return {
        "accuracy": 0.9,
        "precision": 0.9,
        "recall": 0.9,
        "f1": f1,
        "roc_auc": 0.95,
        "fpr": fpr,
        "confusion_matrix": [[9, 1], [1, 9]],
        "domain_overlap_count": 0,
    }


@pytest.mark.parametrize("bad_ver", ["", "../escape", "a/b", "a\\b", "v1..2", "-bad"])
def test_rejects_traversal_and_invalid_versions(bad_ver: str) -> None:
    with pytest.raises(RegistryError):
        validate_version(bad_ver)


def test_candidate_gate_activation_rollback_and_callback(tmp_path: Path) -> None:
    registry = ModelRegistry(tmp_path / "store")
    m1 = registry.register_candidate(
        _dummy_model(), "v1.0.0", _metrics(0.88, 0.08), {"kind": "test"}, is_starter=True
    )
    assert m1.status == "candidate"
    assert registry.get_active_metadata() is None

    switches: list[tuple[str, str | None]] = []
    registry.activate("v1.0.0", on_switch=lambda new, old: switches.append((new, old)))
    assert switches == [("v1.0.0", None)]
    assert registry.get_active_metadata().version == "v1.0.0"  # type: ignore[union-attr]

    # Registering a second model must NOT change active pointer.
    m2 = registry.register_candidate(_dummy_model(), "v1.1.0", _metrics(0.93, 0.04), {"kind": "test"})
    assert m2.status == "candidate"
    assert registry.get_active_metadata().version == "v1.0.0"  # type: ignore[union-attr]

    diff = registry.compare("v1.1.0")
    assert diff["deltas"]["f1"] == pytest.approx(0.05)
    assert diff["deltas"]["fpr"] == pytest.approx(-0.04)

    # Cannot rollback to a candidate.
    with pytest.raises(RegistryError):
        registry.rollback("v1.1.0")

    registry.activate("v1.1.0", on_switch=lambda new, old: switches.append((new, old)))
    assert registry.get_metadata("v1.0.0").status == "archived"
    assert registry.get_active_metadata().version == "v1.1.0"  # type: ignore[union-attr]

    registry.rollback("v1.0.0", on_switch=lambda new, old: switches.append((new, old)))
    assert registry.get_active_metadata().version == "v1.0.0"  # type: ignore[union-attr]
    assert registry.get_metadata("v1.1.0").status == "archived"
    assert switches == [("v1.0.0", None), ("v1.1.0", "v1.0.0"), ("v1.0.0", "v1.1.0")]


def test_tampered_artifact_fails_sha256_verification(tmp_path: Path) -> None:
    registry = ModelRegistry(tmp_path / "store")
    registry.register_candidate(_dummy_model(), "v1.0.0", _metrics(0.9, 0.05), {"kind": "test"})
    artifact = tmp_path / "store" / "versions" / "v1.0.0" / "model.joblib"
    artifact.write_bytes(artifact.read_bytes() + b"corrupt")

    with pytest.raises(RegistryError, match="Integrity check failed"):
        registry.load_model("v1.0.0")
    with pytest.raises(RegistryError, match="SHA-256 mismatch"):
        registry.activate("v1.0.0")
