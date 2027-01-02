"""Versioned model registry with SHA-256 verification and strict candidate gating.

Artifacts live under ``<model_store>/versions/<version>/`` with:
  - ``model.joblib``
  - ``metadata.json``

Retraining always registers models with ``status = "candidate"`` and never
updates ``active.json``. Only explicit ``activate()`` or ``rollback()``
switches the active model pointer.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable

import joblib

from app.features import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
VALID_STATUSES = frozenset({"candidate", "active", "archived"})
DEFAULT_MODEL_STORE = Path(__file__).resolve().parents[2] / "model_store"


class RegistryError(RuntimeError):
    """Raised on invalid version names, missing models, or checksum mismatch."""


@dataclass
class ModelMetadata:
    """Metadata persisted beside each serialized model artifact."""

    version: str
    status: str
    is_starter: bool
    algorithm: str
    artifact_path: str
    artifact_sha256: str
    feature_schema_version: str
    feature_names: list[str]
    warn_threshold: float
    block_threshold: float
    training_sources: dict[str, Any]
    metrics: dict[str, Any]
    created_at: str
    activated_at: str | None = None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ModelMetadata":
        return cls(**data)


def validate_version(version: str) -> str:
    """Reject empty, traversal, or unsafe version strings."""
    if not version or ".." in version or not _VERSION_RE.match(version):
        raise RegistryError(
            f"Invalid model version identifier: {version!r}. "
            "Use 1-64 alphanumeric characters, dots, underscores, or hyphens."
        )
    return version


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=False)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class ModelRegistry:
    """Filesystem-backed versioned model store."""

    def __init__(self, store_dir: Path | str | None = None) -> None:
        env_dir = os.environ.get("MODEL_STORE_DIR")
        resolved = Path(store_dir) if store_dir is not None else (Path(env_dir) if env_dir else DEFAULT_MODEL_STORE)
        self.store_dir = resolved.resolve()
        self.versions_dir = self.store_dir / "versions"
        self.active_pointer = self.store_dir / "active.json"

    def _version_dir(self, version: str) -> Path:
        safe_version = validate_version(version)
        candidate_dir = (self.versions_dir / safe_version).resolve()
        if candidate_dir.parent != self.versions_dir.resolve():
            raise RegistryError(f"Version path escapes model store: {version!r}")
        return candidate_dir

    def _meta_path(self, version: str) -> Path:
        return self._version_dir(version) / "metadata.json"

    def _resolve_artifact_path(self, metadata: ModelMetadata) -> Path:
        artifact = (self.store_dir / metadata.artifact_path).resolve()
        try:
            artifact.relative_to(self.versions_dir.resolve())
        except ValueError as exc:
            raise RegistryError("Model artifact path escapes model_store/versions.") from exc
        if not artifact.is_file():
            raise RegistryError(f"Model artifact not found: {artifact}")
        return artifact

    def register_candidate(
        self,
        model: Any,
        version: str,
        metrics: dict[str, Any],
        training_sources: dict[str, Any],
        *,
        is_starter: bool = False,
        warn_threshold: float = 0.30,
        block_threshold: float = 0.70,
        notes: str = "",
        algorithm: str = "GradientBoostingClassifier",
        overwrite: bool = False,
    ) -> ModelMetadata:
        """Persist a newly trained model strictly with ``status = 'candidate'``."""
        safe_version = validate_version(version)
        version_dir = self._version_dir(safe_version)
        if version_dir.exists() and not overwrite:
            raise RegistryError(f"Model version already exists: {safe_version}")
        version_dir.mkdir(parents=True, exist_ok=True)

        artifact_file = version_dir / "model.joblib"
        fd, tmp_name = tempfile.mkstemp(dir=version_dir, prefix=".model.", suffix=".tmp")
        os.close(fd)
        tmp_path = Path(tmp_name)
        try:
            joblib.dump(model, tmp_path, compress=("lzma", 3))
            os.replace(tmp_path, artifact_file)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise

        rel_artifact = f"versions/{safe_version}/model.joblib"
        metadata = ModelMetadata(
            version=safe_version,
            status="candidate",
            is_starter=is_starter,
            algorithm=algorithm,
            artifact_path=rel_artifact,
            artifact_sha256=sha256_file(artifact_file),
            feature_schema_version=FEATURE_SCHEMA_VERSION,
            feature_names=list(FEATURE_NAMES),
            warn_threshold=warn_threshold,
            block_threshold=block_threshold,
            training_sources=training_sources,
            metrics=metrics,
            created_at=_utc_now_iso(),
            activated_at=None,
            notes=notes,
        )
        _atomic_write_json(self._meta_path(safe_version), metadata.to_dict())
        return metadata

    def get_metadata(self, version: str) -> ModelMetadata:
        meta_path = self._meta_path(version)
        if not meta_path.is_file():
            raise RegistryError(f"Model version not found: {version}")
        return ModelMetadata.from_dict(json.loads(meta_path.read_text(encoding="utf-8")))

    def list_models(self) -> list[ModelMetadata]:
        if not self.versions_dir.exists():
            return []
        models: list[ModelMetadata] = []
        for entry in sorted(self.versions_dir.iterdir()):
            meta_file = entry / "metadata.json"
            if entry.is_dir() and meta_file.is_file():
                models.append(ModelMetadata.from_dict(json.loads(meta_file.read_text(encoding="utf-8"))))
        status_rank = {"active": 0, "candidate": 1, "archived": 2}
        models.sort(key=lambda m: (status_rank.get(m.status, 3), m.created_at), reverse=False)
        # Keep active first, then newest candidates/archived first.
        active = [m for m in models if m.status == "active"]
        others = sorted([m for m in models if m.status != "active"], key=lambda m: m.created_at, reverse=True)
        return active + others

    def get_active_metadata(self) -> ModelMetadata | None:
        if not self.active_pointer.is_file():
            return None
        pointer = json.loads(self.active_pointer.read_text(encoding="utf-8"))
        version = pointer.get("active_version")
        if not version:
            return None
        return self.get_metadata(version)

    def load_model(self, version: str) -> tuple[Any, ModelMetadata]:
        """Verify SHA-256 integrity and feature schema before calling ``joblib.load``."""
        meta = self.get_metadata(version)
        if meta.feature_schema_version != FEATURE_SCHEMA_VERSION:
            raise RegistryError(
                f"Model {version} uses feature schema {meta.feature_schema_version}, "
                f"expected {FEATURE_SCHEMA_VERSION}."
            )
        artifact = self._resolve_artifact_path(meta)
        actual_sha = sha256_file(artifact)
        if actual_sha != meta.artifact_sha256:
            raise RegistryError(
                f"Integrity check failed for model {version}: "
                f"expected SHA-256 {meta.artifact_sha256}, got {actual_sha}."
            )
        model = joblib.load(artifact)
        return model, meta

    def load_active_model(self) -> tuple[Any, ModelMetadata]:
        active = self.get_active_metadata()
        if active is None:
            raise RegistryError("No active model is configured in the model registry.")
        return self.load_model(active.version)

    def _switch_active(
        self,
        target_version: str,
        *,
        on_switch: Callable[[str, str | None], None] | None = None,
    ) -> ModelMetadata:
        safe_target = validate_version(target_version)
        target_meta = self.get_metadata(safe_target)

        # Verify integrity and schema BEFORE mutating any pointer.
        artifact = self._resolve_artifact_path(target_meta)
        actual_sha = sha256_file(artifact)
        if actual_sha != target_meta.artifact_sha256:
            raise RegistryError(f"Refusing to activate {safe_target}: SHA-256 mismatch.")
        if target_meta.feature_schema_version != FEATURE_SCHEMA_VERSION:
            raise RegistryError(f"Refusing to activate {safe_target}: incompatible feature schema.")

        previous_meta = self.get_active_metadata()
        previous_version = previous_meta.version if previous_meta else None

        if previous_meta and previous_meta.version != safe_target:
            previous_meta.status = "archived"
            _atomic_write_json(self._meta_path(previous_meta.version), previous_meta.to_dict())

        target_meta.status = "active"
        target_meta.activated_at = _utc_now_iso()
        _atomic_write_json(self._meta_path(safe_target), target_meta.to_dict())
        _atomic_write_json(
            self.active_pointer,
            {"active_version": safe_target, "previous_version": previous_version, "updated_at": target_meta.activated_at},
        )

        if on_switch is not None:
            on_switch(safe_target, previous_version)
        return target_meta

    def activate(
        self,
        version: str,
        on_switch: Callable[[str, str | None], None] | None = None,
    ) -> ModelMetadata:
        """Explicitly promote a candidate (or archived) model to active."""
        return self._switch_active(version, on_switch=on_switch)

    def rollback(
        self,
        version: str,
        on_switch: Callable[[str, str | None], None] | None = None,
    ) -> ModelMetadata:
        """Roll back to a previously archived model version."""
        current = self.get_active_metadata()
        if current and current.version == version:
            raise RegistryError(f"Model {version} is already active.")
        meta = self.get_metadata(version)
        if meta.status != "archived":
            raise RegistryError(
                f"Rollback target {version} has status {meta.status!r}; expected 'archived'."
            )
        return self._switch_active(version, on_switch=on_switch)

    def compare(self, candidate_version: str, active_version: str | None = None) -> dict[str, Any]:
        """Return side-by-side active vs. candidate metrics and deltas."""
        candidate = self.get_metadata(candidate_version)
        active = self.get_metadata(active_version) if active_version else self.get_active_metadata()
        metric_keys = ("accuracy", "precision", "recall", "f1", "roc_auc", "fpr")
        deltas: dict[str, float | None] = {}
        for key in metric_keys:
            cand_val = candidate.metrics.get(key)
            act_val = active.metrics.get(key) if active else None
            if isinstance(cand_val, (int, float)) and isinstance(act_val, (int, float)):
                deltas[key] = round(float(cand_val) - float(act_val), 4)
            else:
                deltas[key] = None
        return {
            "active": active.to_dict() if active else None,
            "candidate": candidate.to_dict(),
            "deltas": deltas,
        }
