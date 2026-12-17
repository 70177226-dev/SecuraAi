"""Unified detection engine combining rule-based detectors and ML anomaly scoring."""

import logging
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from sqlalchemy.orm import Session

from app.db import ensure_utc
from app.detection.features import extract_ip_window_features
from app.detection.ml import MLScoreResult, ml_detector
from app.detection.rules import RuleDetection, run_rule_detectors
from app.models import Event, utc_now

logger = logging.getLogger(__name__)


@dataclass
class AnomalyDetection:
    """Structured ML anomaly finding for an IP whose behavior deviated from baseline."""

    source_ip: str
    ml_score: float
    raw_decision_score: float
    event_ids: List[int]
    evidence: str


@dataclass
class DetectionBatchResult:
    """Combined detection output consumed by Incident Management in Phase 3."""

    processed_event_ids: List[int] = field(default_factory=list)
    rule_detections: List[RuleDetection] = field(default_factory=list)
    ml_anomalies: List[AnomalyDetection] = field(default_factory=list)
    ml_scores_by_ip: Dict[str, MLScoreResult] = field(default_factory=dict)


# Optional hook wired in Phase 3 for Incident creation & SSE publishing
_post_detection_hook: Optional[Callable[[Session, DetectionBatchResult], None]] = None


def set_post_detection_hook(
    hook: Optional[Callable[[Session, DetectionBatchResult], None]],
) -> None:
    global _post_detection_hook
    _post_detection_hook = hook


def process_events(db: Session, events: List[Event]) -> DetectionBatchResult:
    """Run rules + IsolationForest on unprocessed events, label them, and mark processed."""
    unprocessed = [ev for ev in events if ev.processed_at is None]
    if not unprocessed:
        return DetectionBatchResult()

    # 1. Rule-based detection (identifies known attack patterns)
    rule_detections = run_rule_detectors(db, unprocessed)

    # Map event_id -> rule attack_type (first/strongest match)
    event_rule_label: Dict[int, str] = {}
    for det in rule_detections:
        for ev_id in det.event_ids:
            event_rule_label.setdefault(ev_id, det.attack_type)

    # 2. Machine Learning anomaly scoring per unique IP in the unprocessed batch
    events_by_ip: Dict[str, List[Event]] = {}
    for ev in unprocessed:
        events_by_ip.setdefault(ev.source_ip, []).append(ev)

    ml_scores_by_ip: Dict[str, MLScoreResult] = {}
    ml_anomalies: List[AnomalyDetection] = []

    for ip, ip_events in sorted(events_by_ip.items()):
        ref_time = max(ensure_utc(ev.timestamp) for ev in ip_events)
        features = extract_ip_window_features(db, ip, ref_time, window_seconds=60)
        score_res = ml_detector.score_features(features)
        ml_scores_by_ip[ip] = score_res

        if score_res.is_anomaly:
            unruled_ids = [ev.id for ev in ip_events if ev.id not in event_rule_label]
            if unruled_ids:
                ml_anomalies.append(
                    AnomalyDetection(
                        source_ip=ip,
                        ml_score=score_res.anomaly_score,
                        raw_decision_score=score_res.raw_decision_score,
                        event_ids=unruled_ids,
                        evidence=(
                            f"IsolationForest flagged anomalous 60s behavior for {ip} "
                            f"(score={score_res.anomaly_score:.3f}, "
                            f"rpm={int(features['requests_per_minute'])}, "
                            f"err_ratio={features['http_error_ratio']:.2f}, "
                            f"ports={int(features['distinct_ports'])})"
                        ),
                    )
                )

    # 3. Assign final labels and mark events processed so they are not re-detected
    now = utc_now()
    for ev in unprocessed:
        if ev.id in event_rule_label:
            ev.label = event_rule_label[ev.id]
        elif ml_scores_by_ip.get(ev.source_ip) and ml_scores_by_ip[ev.source_ip].is_anomaly:
            ev.label = "anomaly"
        else:
            ev.label = "normal"
        ev.processed_at = now

    db.commit()

    result = DetectionBatchResult(
        processed_event_ids=[ev.id for ev in unprocessed],
        rule_detections=rule_detections,
        ml_anomalies=ml_anomalies,
        ml_scores_by_ip=ml_scores_by_ip,
    )

    if _post_detection_hook is not None:
        try:
            _post_detection_hook(db, result)
        except Exception:
            logger.exception("Post-detection hook failed after detection commit")

    return result
