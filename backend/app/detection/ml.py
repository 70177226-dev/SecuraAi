"""Unsupervised IsolationForest anomaly detection, training, and Joblib persistence."""

import logging
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from app.config import settings
from app.detection.features import (
    FEATURE_COLUMNS,
    extract_features_from_events,
    features_to_dataframe,
)
from app.schemas import NormalizedEvent
from app.simulator.generator import generate_attack_events, generate_normal_event

logger = logging.getLogger(__name__)


@dataclass
class MLScoreResult:
    """Anomaly scoring result for a single IP feature window."""

    is_anomaly: bool
    anomaly_score: float
    raw_decision_score: float
    model_available: bool


@dataclass
class MLTrainingSummary:
    """Summary returned when training and validating the IsolationForest model."""

    training_events: int
    training_windows: int
    normal_fp_rate: float
    attack_detection_rate: float
    model_path: str
    trained_at: str
    sklearn_version: str


def generate_normal_training_events(
    num_events: int = 6000, seed: int = 42
) -> List[NormalizedEvent]:
    """Generate >= 5000 synthetic normal events spread over realistic 3-8 eps timelines."""
    rng = random.Random(seed)
    base_time = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    current_time = base_time
    events: List[NormalizedEvent] = []

    for _ in range(max(num_events, 5000)):
        ev = generate_normal_event(rng)
        # Advance simulated clock between 0.12s and 0.35s (~3-8 events/sec)
        current_time = current_time + timedelta(seconds=rng.uniform(0.12, 0.35))
        events.append(ev.model_copy(update={"timestamp": current_time}))
    return events


def build_training_windows(events: List[NormalizedEvent]) -> List[Dict[str, float]]:
    """Slice normal synthetic events into realistic 60-second per-IP windows."""
    if not events:
        return []

    by_ip: Dict[str, List[NormalizedEvent]] = {}
    for ev in events:
        by_ip.setdefault(ev.source_ip, []).append(ev)

    windows: List[Dict[str, float]] = []
    start_ts = events[0].timestamp
    end_ts = events[-1].timestamp
    cursor = start_ts + timedelta(seconds=60)

    # Sample 60-second windows across active IPs every 15 seconds
    while cursor <= end_ts:
        win_start = cursor - timedelta(seconds=60)
        for ip_events in by_ip.values():
            chunk = [e for e in ip_events if win_start <= e.timestamp <= cursor]
            if chunk:
                windows.append(extract_features_from_events(chunk))
        cursor += timedelta(seconds=15)

    # Include normal 200-OK single-event windows so cold-start benign requests stay normal
    benign_singles = [e for e in events if e.status_code == 200][:250]
    for ev in benign_singles:
        windows.append(extract_features_from_events([ev]))

    return windows


def _validate_model(pipeline: Pipeline, normal_df, seed: int = 99) -> tuple[float, float]:
    """Validate normal false-positive rate and synthetic attack anomaly sensitivity."""
    normal_preds = pipeline.predict(normal_df)
    normal_fp_rate = float(np.mean(normal_preds == -1))

    rng = random.Random(seed)
    attack_rows: List[Dict[str, float]] = []
    for attack_type in ("brute_force", "port_scan", "sql_injection", "xss", "path_traversal"):
        atk_events = generate_attack_events(attack_type, rng=rng)
        attack_rows.append(extract_features_from_events(atk_events))
    attack_df = features_to_dataframe(attack_rows)
    attack_preds = pipeline.predict(attack_df)
    attack_detection_rate = float(np.mean(attack_preds == -1))
    return normal_fp_rate, attack_detection_rate


def train_and_save_model(
    model_path: Optional[str] = None,
    num_events: Optional[int] = None,
    seed: int = 42,
) -> MLTrainingSummary:
    """Train IsolationForest on synthetic normal traffic, validate, and save via Joblib."""
    target_path = Path(model_path or settings.ML_MODEL_PATH)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    total_events = max(num_events or settings.ML_TRAINING_EVENTS, 5000)

    events = generate_normal_training_events(num_events=total_events, seed=seed)
    window_rows = build_training_windows(events)
    df = features_to_dataframe(window_rows)

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "model",
                IsolationForest(
                    n_estimators=150,
                    contamination=settings.ML_CONTAMINATION,
                    random_state=seed,
                ),
            ),
        ]
    )
    pipeline.fit(df)
    normal_fp_rate, attack_detection_rate = _validate_model(pipeline, df, seed=seed + 1)

    trained_at = datetime.now(timezone.utc).isoformat()
    artifact = {
        "pipeline": pipeline,
        "feature_names": FEATURE_COLUMNS,
        "sklearn_version": sklearn.__version__,
        "trained_at": trained_at,
        "training_events": len(events),
        "training_windows": len(df),
    }
    joblib.dump(artifact, target_path)
    logger.info(
        "Trained IsolationForest on %d events (%d windows); normal_fp=%.3f, atk_det=%.3f -> %s",
        len(events),
        len(df),
        normal_fp_rate,
        attack_detection_rate,
        target_path,
    )
    return MLTrainingSummary(
        training_events=len(events),
        training_windows=len(df),
        normal_fp_rate=round(normal_fp_rate, 4),
        attack_detection_rate=round(attack_detection_rate, 4),
        model_path=str(target_path),
        trained_at=trained_at,
        sklearn_version=sklearn.__version__,
    )


class AnomalyDetector:
    """Manages loading, retraining, and scoring with the IsolationForest model."""

    def __init__(self, model_path: Optional[str] = None) -> None:
        self._model_path = Path(model_path or settings.ML_MODEL_PATH)
        self._pipeline: Optional[Pipeline] = None
        self._metadata: Dict[str, Any] = {}
        self._loaded: bool = False

    @property
    def is_ready(self) -> bool:
        return self._loaded and self._pipeline is not None

    @property
    def metadata(self) -> Dict[str, Any]:
        return dict(self._metadata)

    def load_or_initialize(self, train_if_missing: bool = True) -> bool:
        """Load an existing compatible model, or optionally train if missing."""
        if self._try_load():
            return True
        if not train_if_missing:
            return False
        try:
            train_and_save_model(model_path=str(self._model_path))
            return self._try_load()
        except Exception:
            logger.exception("Failed to initialize IsolationForest model; ML scoring disabled.")
            self._pipeline = None
            self._loaded = False
            return False

    def _try_load(self) -> bool:
        if not self._model_path.exists():
            logger.warning("ML model file not found at %s", self._model_path)
            return False
        try:
            artifact = joblib.load(self._model_path)
            if not isinstance(artifact, dict):
                raise ValueError("Model artifact is not a dictionary")
            if artifact.get("feature_names") != FEATURE_COLUMNS:
                raise ValueError("Incompatible feature schema in saved ML model")
            pipeline = artifact.get("pipeline")
            if pipeline is None or not hasattr(pipeline, "decision_function"):
                raise ValueError("Saved ML artifact missing valid pipeline")
            self._pipeline = pipeline
            self._metadata = {
                "trained_at": artifact.get("trained_at"),
                "training_events": artifact.get("training_events"),
                "training_windows": artifact.get("training_windows"),
                "sklearn_version": artifact.get("sklearn_version"),
                "model_path": str(self._model_path),
            }
            self._loaded = True
            logger.info("Loaded IsolationForest model from %s", self._model_path)
            return True
        except Exception:
            logger.exception("Failed to load ML model from %s", self._model_path)
            self._pipeline = None
            self._loaded = False
            return False

    def retrain(self, num_events: Optional[int] = None, seed: int = 42) -> MLTrainingSummary:
        """Explicitly retrain the IsolationForest model and reload it into memory."""
        summary = train_and_save_model(
            model_path=str(self._model_path),
            num_events=num_events,
            seed=seed,
        )
        self._try_load()
        return summary

    def score_features(self, feature_dict: Dict[str, float]) -> MLScoreResult:
        """Score a single 60-second feature vector without ever raising on ML errors."""
        if not self.is_ready or self._pipeline is None:
            return MLScoreResult(
                is_anomaly=False,
                anomaly_score=0.0,
                raw_decision_score=0.0,
                model_available=False,
            )
        try:
            df = features_to_dataframe([feature_dict])
            raw_decision = float(self._pipeline.decision_function(df)[0])
            pred = int(self._pipeline.predict(df)[0])
            # Map decision_function (typical range ~[-0.5, +0.5], <0 = anomaly) to [0.0, 1.0]
            normalized_score = float(np.clip(0.5 - raw_decision, 0.0, 1.0))
            return MLScoreResult(
                is_anomaly=(pred == -1),
                anomaly_score=round(normalized_score, 4),
                raw_decision_score=round(raw_decision, 4),
                model_available=True,
            )
        except Exception:
            logger.exception("IsolationForest scoring failed; returning safe fallback.")
            return MLScoreResult(
                is_anomaly=False,
                anomaly_score=0.0,
                raw_decision_score=0.0,
                model_available=False,
            )


ml_detector = AnomalyDetector()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    result = train_and_save_model()
    print(result)
