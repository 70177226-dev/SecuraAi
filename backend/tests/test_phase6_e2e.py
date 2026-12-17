"""Phase 6 end-to-end acceptance test covering Acceptance Criteria Tests 1-13."""

import json
import time

from app import llm as llm_module
from app.stream_manager import stream_manager


def test_end_to_end_acceptance_workflow(client, db_session, monkeypatch):
    # Use deterministic fallback so E2E passes cleanly without external network calls
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")

    # TEST 1: Admin can log in
    login_resp = client.post(
        "/auth/login",
        json={"username": "testadmin", "password": "TestAdminPass123!"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # TEST 2 & 3: Normal synthetic traffic generates events and updates dashboard stats
    start_resp = client.post(
        "/simulator/start",
        headers=headers,
        json={"events_per_sec": 25.0, "seed": 10},
    )
    assert start_resp.status_code == 200
    assert start_resp.json()["running"] is True

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        evs = client.get("/events?limit=10", headers=headers).json()
        if len(evs) >= 2:
            break
        time.sleep(0.05)

    stop_resp = client.post("/simulator/stop", headers=headers)
    assert stop_resp.status_code == 200
    assert stop_resp.json()["running"] is False

    stats_before = client.get("/stats?period=24h", headers=headers).json()
    assert stats_before["total_events_24h"] >= 2

    # TEST 4, 5, 6, 7: Brute-force simulation -> detection -> incident -> SSE event
    published_events = []
    orig_publish = stream_manager.publish

    def spy_publish(event_name, data):
        published_events.append((event_name, data))
        return orig_publish(event_name, data)

    monkeypatch.setattr(stream_manager, "publish", spy_publish)

    bf_resp = client.post(
        "/simulator/attack/brute_force",
        headers=headers,
        json={"seed": 7},
    )
    assert bf_resp.status_code == 200
    assert bf_resp.json()["generated_count"] >= 10
    assert any(name == "incident_created" for name, _ in published_events)
    assert any(name == "events_batch" for name, _ in published_events)

    incidents = client.get("/incidents?attack_type=brute_force", headers=headers).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["attack_type"] == "brute_force"
    assert inc["severity"] in ("High", "Critical")
    attacker_ip = inc["source_ip"]

    # TEST 8: Incident explanation (AI or fallback) with Roman Urdu is stored & returned
    assert inc["explanation_text"] is not None
    exp_json = json.loads(inc["explanation_text"])
    assert "what_happened" in exp_json and "urdu_summary" in exp_json

    # TEST 9 & 10: Admin blocks simulated IP -> future events marked blocked=True
    block_resp = client.post(
        f"/incidents/{inc['id']}/block",
        headers=headers,
        json={"reason": "E2E brute force block"},
    )
    assert block_resp.status_code == 200
    assert block_resp.json()["status"] == "blocked"

    ingest_resp = client.post(
        "/ingest",
        headers={"X-API-Key": "test-ingest-api-key-12345"},
        json={"ip": attacker_ip, "method": "GET", "path": "/dashboard", "status": 200},
    )
    assert ingest_resp.status_code == 201
    assert ingest_resp.json()["blocked_count"] == 1

    # TEST 11 & 12: Chatbot queries real DB and requires confirmation before blocking
    client.post("/simulator/attack/sql_injection", headers=headers, json={"seed": 99})
    chat_stats = client.post(
        "/chat",
        headers=headers,
        json={"message": "Which IP attacked the most?"},
    )
    assert chat_stats.status_code == 200
    assert len(chat_stats.json()["tools_called"]) >= 1

    chat_stage = client.post(
        "/chat",
        headers=headers,
        json={"message": "Request to block 203.0.113.250"},
    )
    assert chat_stage.status_code == 200
    pending = chat_stage.json()["pending_action"]
    assert pending is not None
    assert pending["ip"] == "203.0.113.250"
    # Not yet blocked until explicit confirmation
    assert not any(
        b["ip"] == "203.0.113.250"
        for b in client.get("/blocked-ips", headers=headers).json()
    )

    confirm_resp = client.post(
        "/chat/confirm-block",
        headers=headers,
        json={"confirmation_token": pending["confirmation_token"], "confirm": True},
    )
    assert confirm_resp.status_code == 200
    assert any(
        b["ip"] == "203.0.113.250"
        for b in client.get("/blocked-ips", headers=headers).json()
    )

    # TEST 13: Daily report generation works and persists
    rep_resp = client.post("/report/generate", headers=headers)
    assert rep_resp.status_code == 200
    assert "brute_force" in rep_resp.json()["content"]
    latest_rep = client.get("/report/daily", headers=headers)
    assert latest_rep.status_code == 200
    assert latest_rep.json()["id"] == rep_resp.json()["id"]
