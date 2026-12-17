"""Phase 2 automated tests: Rule Detectors, ML Features, IsolationForest, and Engine."""

import random
from datetime import datetime, timedelta, timezone

import pytest

from app.detection.engine import process_events
from app.detection.features import FEATURE_COLUMNS, extract_features_from_events
from app.detection.ml import AnomalyDetector, train_and_save_model
from app.detection.rules import run_rule_detectors
from app.models import Event
from app.simulator.generator import generate_normal_event


def test_feature_extraction_7_features():
    base = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
    events = [
        Event(
            timestamp=base,
            source_ip="203.0.113.10",
            event_type="failed_login",
            method="POST",
            path="/login?q='OR'1'='1",
            status_code=401,
            dest_port=443,
            raw="{}",
            label="normal",
        ),
        Event(
            timestamp=base + timedelta(seconds=2),
            source_ip="203.0.113.10",
            event_type="http_request",
            method="GET",
            path="/admin",
            status_code=500,
            dest_port=8080,
            raw="{}",
            label="normal",
        ),
    ]
    feats = extract_features_from_events(events)
    assert list(feats.keys()) == FEATURE_COLUMNS
    assert feats["requests_per_minute"] == 2.0
    assert feats["failed_login_ratio"] == pytest.approx(0.5)
    assert feats["distinct_paths"] == 2.0
    assert feats["distinct_ports"] == 2.0
    assert feats["http_error_ratio"] == pytest.approx(1.0)
    assert feats["avg_interval_sec"] == pytest.approx(2.0)
    assert feats["suspicious_char_ratio"] > 0.0


def test_ml_training_validation_and_persistence(tmp_path):
    model_file = tmp_path / "iforest.joblib"
    summary = train_and_save_model(model_path=str(model_file), num_events=5000, seed=7)
    assert summary.training_events >= 5000
    assert summary.training_windows > 100
    assert summary.normal_fp_rate < 0.05
    assert summary.attack_detection_rate >= 0.60
    assert model_file.exists()

    detector = AnomalyDetector(model_path=str(model_file))
    assert detector.load_or_initialize(train_if_missing=False) is True
    assert detector.is_ready is True

    # Normal single-event window should score as normal
    normal_score = detector.score_features(
        {
            "requests_per_minute": 2.0,
            "failed_login_ratio": 0.0,
            "distinct_paths": 2.0,
            "distinct_ports": 1.0,
            "http_error_ratio": 0.0,
            "avg_interval_sec": 12.0,
            "suspicious_char_ratio": 0.0,
        }
    )
    assert normal_score.model_available is True
    assert normal_score.is_anomaly is False

    # Extreme anomalous window should be flagged
    anom_score = detector.score_features(
        {
            "requests_per_minute": 60.0,
            "failed_login_ratio": 0.9,
            "distinct_paths": 25.0,
            "distinct_ports": 20.0,
            "http_error_ratio": 1.0,
            "avg_interval_sec": 0.05,
            "suspicious_char_ratio": 0.35,
        }
    )
    assert anom_score.model_available is True
    assert anom_score.is_anomaly is True
    assert anom_score.anomaly_score > normal_score.anomaly_score


def test_ml_corrupt_model_graceful_fallback(tmp_path):
    bad_file = tmp_path / "corrupt.joblib"
    bad_file.write_text("not a valid joblib file", encoding="utf-8")

    detector = AnomalyDetector(model_path=str(bad_file))
    assert detector.load_or_initialize(train_if_missing=False) is False
    assert detector.is_ready is False

    res = detector.score_features(
        {col: 1.0 for col in FEATURE_COLUMNS}
    )
    assert res.model_available is False
    assert res.is_anomaly is False
    assert res.anomaly_score == 0.0


def test_normal_traffic_does_not_trigger_rule_alerts(client, db_session):
    rng = random.Random(101)
    saved = []
    for _ in range(60):
        norm = generate_normal_event(rng)
        ev = Event(
            timestamp=norm.timestamp,
            source_ip=norm.source_ip,
            username=norm.username,
            event_type=norm.event_type,
            method=norm.method,
            path=norm.path,
            status_code=norm.status_code,
            dest_port=norm.dest_port,
            user_agent=norm.user_agent,
            bytes=norm.bytes,
            raw=norm.raw,
            label="normal",
        )
        db_session.add(ev)
        saved.append(ev)
    db_session.commit()

    detections = run_rule_detectors(db_session, saved)
    assert detections == []


@pytest.mark.parametrize(
    "attack_type,expected_label",
    [
        ("brute_force", "brute_force"),
        ("sql_injection", "sql_injection"),
        ("port_scan", "port_scan"),
        ("xss", "xss"),
        ("path_traversal", "path_traversal"),
        ("ddos", "ddos"),
    ],
)
def test_simulator_attacks_detected_and_labeled(
    client, db_session, admin_token, attack_type, expected_label
):
    headers = {"Authorization": f"Bearer {admin_token}"}
    resp = client.post(
        f"/simulator/attack/{attack_type}",
        headers=headers,
        json={"seed": 55},
    )
    assert resp.status_code == 200
    event_ids = resp.json()["event_ids"]

    rows = db_session.query(Event).filter(Event.id.in_(event_ids)).all()
    assert len(rows) > 0
    assert all(r.processed_at is not None for r in rows)
    assert any(r.label == expected_label for r in rows)

    # Re-running process_events on already processed records must not re-detect
    repeat = process_events(db_session, rows)
    assert repeat.processed_event_ids == []
    assert repeat.rule_detections == []


def test_ingest_triggers_detection_and_unruled_ml_anomaly(client, db_session, admin_token):
    # Send 35 rapid 500-error requests from one IP hitting unique normal-looking paths
    # (does not match any of the 6 rule signatures, so IsolationForest flags it as "anomaly")
    now = datetime.now(timezone.utc)
    burst = [
        {
            "ip": "203.0.113.200",
            "timestamp": (now + timedelta(milliseconds=10 * i)).isoformat(),
            "method": "GET",
            "path": f"/api/probe/item_{i}",
            "status": 500,
            "port": 443,
        }
        for i in range(35)
    ]
    ingest_resp = client.post(
        "/ingest",
        headers={"X-API-Key": "test-ingest-api-key-12345"},
        json={"events": burst},
    )
    assert ingest_resp.status_code == 201
    event_ids = ingest_resp.json()["event_ids"]

    rows = db_session.query(Event).filter(Event.id.in_(event_ids)).all()
    assert all(r.processed_at is not None for r in rows)
    assert any(r.label == "anomaly" for r in rows)


def test_ml_status_and_retrain_rbac(client, admin_token, analyst_token):
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}
    admin_headers = {"Authorization": f"Bearer {admin_token}"}

    status_resp = client.get("/ml/status", headers=analyst_headers)
    assert status_resp.status_code == 200
    assert status_resp.json()["model_ready"] is True

    # Analyst forbidden from retraining
    assert client.post("/ml/retrain", headers=analyst_headers).status_code == 403

    # Admin can retrain
    retrain_resp = client.post(
        "/ml/retrain",
        headers=admin_headers,
        json={"num_events": 5000, "seed": 11},
    )
    assert retrain_resp.status_code == 200
    body = retrain_resp.json()
    assert body["status"] == "retrained"
    assert body["training_events"] >= 5000
    assert body["normal_fp_rate"] < 0.05
