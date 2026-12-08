"""Model registry: model_versions rows plus artifact files named by their SHA-256.

Loading a model unpickles it (joblib), and unpickling runs code. So a model is loaded
only when:
  - its model_versions row exists, and the file MODEL_DIR/<artifact_sha256>.joblib exists;
  - the file's SHA-256 still equals the recorded hash (a swapped or edited file is refused);
  - it was trained with the same scikit-learn version as the one installed.
Only load models you trained yourself with `python -m app.cli train-model`.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import sklearn
from sqlalchemy.orm import Session

from app.ml.features import FEATURE_SPEC_VERSION
from app.ml.training import TrainingResult, sha256_file
from app.models import ModelVersion


class ModelLoadError(Exception):
    """The configured model cannot be used; the message says why."""


@dataclass(frozen=True)
class LoadedModel:
    id: int
    name: str
    version: str
    sha256: str
    pipeline: Any
    features: list[str]
    classes: list[str]
    include_destination_port: bool
    calibrated: bool
    ece: float
    calibration_method: str


_cache: dict[tuple[int, str, str | None, str], LoadedModel] = {}


def register(session: Session, result: TrainingResult, name: str, version: str) -> ModelVersion:
    record = ModelVersion(name=name, version=version, artifact_sha256=result.artifact_sha256,
                          dataset_hashes=result.dataset_hashes, training_settings=result.training_settings,
                          metrics=result.metrics)
    session.add(record)
    session.flush()
    return record


def artifact_path(model_dir: Path, sha256: str) -> Path:
    return model_dir / f"{sha256}.joblib"


def load_model(session: Session, model_dir: Path, model_id: int) -> LoadedModel:
    record = session.get(ModelVersion, model_id)
    if record is None:
        raise ModelLoadError(f"ML_MODEL_ID={model_id} does not match any registered model")
    trained_with = (record.training_settings or {}).get("sklearn_version")
    path = artifact_path(model_dir, record.artifact_sha256)
    if not path.is_file():  # checked on every call, so a wrong MODEL_DIR is never hidden by the cache
        raise ModelLoadError(f"the artifact of model {record.name}:{record.version} is missing from MODEL_DIR")
    # The cache key holds everything checked below, so a changed record or folder is checked again.
    key = (record.id, record.artifact_sha256, trained_with, str(path.resolve()))
    if key in _cache and trained_with == sklearn.__version__:
        return _cache[key]
    if sha256_file(path) != record.artifact_sha256:
        raise ModelLoadError(f"the artifact of model {record.name}:{record.version} does not match its recorded "
                             "SHA-256 and was not loaded")
    if trained_with != sklearn.__version__:
        raise ModelLoadError(f"model {record.name}:{record.version} was trained with scikit-learn {trained_with}; "
                             f"{sklearn.__version__} is installed. Retrain it.")
    artifact = joblib.load(path)  # nosec B301 - hash verified against the registry above
    if artifact.get("feature_spec_version") != FEATURE_SPEC_VERSION:
        raise ModelLoadError(f"model {record.name}:{record.version} uses feature spec "
                             f"{artifact.get('feature_spec_version')}, the code uses {FEATURE_SPEC_VERSION}. Retrain it.")
    loaded = LoadedModel(id=record.id, name=record.name, version=record.version, sha256=record.artifact_sha256,
                         pipeline=artifact["pipeline"], features=list(artifact["features"]),
                         classes=list(artifact["classes"]),
                         include_destination_port=bool(artifact["include_destination_port"]),
                         calibrated=bool(artifact["calibrated"]), ece=float(artifact["ece"]),
                         calibration_method=str(artifact["calibration_method"]))
    _cache[key] = loaded
    return loaded
