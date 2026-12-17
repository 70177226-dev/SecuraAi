"""Phase 1 automated tests: Auth, RBAC, Log Parser, Ingestion, Simulator, and Review Fixes."""

import asyncio
import time
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.exc import OperationalError

from app.auth import create_access_token, seed_admin_user
from app.config import Settings
from app.db import ensure_utc, get_db
from app.main import app
from app.models import BlockedIP, Event
from app.parser import parse_log
from app.routers import ingest as ingest_router
from app.simulator.runner import simulator_runner


def test_health_endpoint_ok_and_db_error(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"

    def broken_db():
        class BrokenSession:
            def execute(self, _):
                raise OperationalError("SELECT 1", {}, Exception("db down"))

        yield BrokenSession()

    app.dependency_overrides[get_db] = broken_db
    try:
        err_resp = client.get("/health")
        assert err_resp.status_code == 503
        assert err_resp.json()["database"] == "unavailable"
    finally:
        app.dependency_overrides.clear()


def test_login_success_and_failure(client, db_session):
    ok = client.post(
        "/auth/login",
        json={"username": "testadmin", "password": "TestAdminPass123!"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert "access_token" in body
    assert body["token_type"] == "bearer"
    assert body["user"]["username"] == "testadmin"
    assert body["user"]["role"] == "admin"

    bad = client.post(
        "/auth/login",
        json={"username": "testadmin", "password": "wrong-password"},
    )
    assert bad.status_code == 401


def test_expired_and_tampered_jwt_rejected(client):
    expired_token = create_access_token(
        subject="testadmin",
        role="admin",
        expires_delta=timedelta(seconds=-5),
    )
    assert (
        client.get(
            "/auth/me", headers={"Authorization": f"Bearer {expired_token}"}
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/auth/me", headers={"Authorization": "Bearer invalid.jwt.token"}
        ).status_code
        == 401
    )


def test_seed_admin_idempotent_and_cors_trailing_slash(db_session):
    first = seed_admin_user(db_session)
    second = seed_admin_user(db_session)
    assert first is not None and second is not None
    assert first.id == second.id

    s = Settings(
        FRONTEND_URL="https://secura-ui.onrender.com/, http://localhost:5173/",
        JWT_SECRET="test-secret-for-settings-check-only",
    )
    assert s.cors_origins == [
        "https://secura-ui.onrender.com",
        "http://localhost:5173",
    ]


def test_ensure_utc_handles_naive_and_aware():
    naive = datetime(2026, 12, 17, 12, 0, 0)
    aware = ensure_utc(naive)
    assert aware.tzinfo == timezone.utc


def test_protected_endpoints_and_rbac(client, admin_token, analyst_token):
    # Unauthenticated access rejected
    assert client.get("/events").status_code == 401
    assert client.get("/simulator/status").status_code == 401
    assert client.post("/simulator/start").status_code == 401

    # Analyst can read status & events, but cannot start simulator
    headers_analyst = {"Authorization": f"Bearer {analyst_token}"}
    assert client.get("/events", headers=headers_analyst).status_code == 200
    assert client.get("/simulator/status", headers=headers_analyst).status_code == 200
    assert client.post("/simulator/start", headers=headers_analyst).status_code == 403

    # Admin can access /auth/me
    headers_admin = {"Authorization": f"Bearer {admin_token}"}
    me = client.get("/auth/me", headers=headers_admin)
    assert me.status_code == 200
    assert me.json()["role"] == "admin"


def test_parse_log_formats_and_type_validation():
    # JSON log string
    json_ev = parse_log(
        '{"ip":"192.0.2.15","method":"POST","path":"/login","status":401,"user":"alice"}'
    )
    assert json_ev.source_ip == "192.0.2.15"
    assert json_ev.method == "POST"
    assert json_ev.status_code == 401
    assert json_ev.event_type == "failed_login"

    # Nginx combined access log
    nginx_line = (
        '198.51.100.22 - bob [17/Dec/2026:12:00:00 +0000] '
        '"GET /api/products HTTP/1.1" 200 1024 "-" "Mozilla/5.0"'
    )
    nginx_ev = parse_log(nginx_line)
    assert nginx_ev.source_ip == "198.51.100.22"
    assert nginx_ev.username == "bob"
    assert nginx_ev.path == "/api/products"
    assert nginx_ev.status_code == 200
    assert nginx_ev.bytes == 1024

    # SSH failed login log
    ssh_line = (
        "Dec 17 12:00:01 bastion sshd[4321]: Failed password for invalid user admin "
        "from 203.0.113.44 port 51234 ssh2"
    )
    ssh_ev = parse_log(ssh_line)
    assert ssh_ev.source_ip == "203.0.113.44"
    assert ssh_ev.username == "admin"
    assert ssh_ev.event_type == "ssh_failed_login"
    assert ssh_ev.dest_port == 22

    # Malformed, oversized, and non-scalar / boolean numeric fields rejected with ValueError
    for bad in [
        "not a valid log format at all",
        "x" * 9000,
        {"ip": "192.0.2.10", "status_code": {"bad": 1}},
        {"ip": "192.0.2.10", "status_code": True},
        {"ip": "192.0.2.10", "dest_port": [80]},
        {"ip": "192.0.2.10", "bytes": 12.5},
    ]:
        with pytest.raises(ValueError):
            parse_log(bad)


def test_ingest_auth_batch_filters_and_blocked_ip(client, db_session, admin_token, monkeypatch):
    # Missing / invalid API key rejected
    assert client.post("/ingest", json={"ip": "192.0.2.10"}).status_code == 401
    assert (
        client.post(
            "/ingest",
            headers={"X-API-Key": "wrong-key"},
            json={"ip": "192.0.2.10"},
        ).status_code
        == 401
    )

    # Unconfigured INGEST_API_KEY returns 503
    monkeypatch.setattr(ingest_router.settings, "INGEST_API_KEY", "")
    assert (
        client.post(
            "/ingest",
            headers={"X-API-Key": "anything"},
            json={"ip": "192.0.2.10"},
        ).status_code
        == 503
    )
    monkeypatch.setattr(
        ingest_router.settings, "INGEST_API_KEY", "test-ingest-api-key-12345"
    )

    # Pre-block one synthetic IP
    db_session.add(
        BlockedIP(
            ip="203.0.113.99",
            reason="Test simulated block",
            blocked_at=datetime.now(timezone.utc),
            blocked_by="testadmin",
        )
    )
    db_session.commit()

    headers = {"X-API-Key": "test-ingest-api-key-12345"}

    # Single JSON object (no "events" wrapper)
    single_resp = client.post(
        "/ingest",
        headers=headers,
        json={"ip": "192.0.2.11", "method": "GET", "path": "/health", "status": 200},
    )
    assert single_resp.status_code == 201
    assert single_resp.json()["ingested_count"] == 1

    # Batch JSON payload
    batch_payload = {
        "events": [
            {"ip": "192.0.2.10", "method": "GET", "path": "/dashboard", "status": 200},
            '198.51.100.30 - alice [17/Dec/2026:12:01:00 +0000] "GET /api/profile HTTP/1.1" 200 412 "-" "Chrome"',
            "Dec 17 12:01:05 srv sshd[99]: Failed password for root from 203.0.113.99 port 2222 ssh2",
        ]
    }
    resp = client.post("/ingest", headers=headers, json=batch_payload)
    assert resp.status_code == 201
    data = resp.json()
    assert data["ingested_count"] == 3
    assert data["blocked_count"] == 1
    assert len(data["event_ids"]) == 3

    # Raw text/plain multi-line Nginx + SSH ingestion
    text_lines = (
        '198.51.100.31 - bob [17/Dec/2026:12:02:00 +0000] "GET /docs HTTP/1.1" 200 200 "-" "curl"\n'
        "Dec 17 12:02:05 srv sshd[101]: Failed password for admin from 203.0.113.88 port 2222 ssh2"
    )
    plain_resp = client.post(
        "/ingest",
        headers={**headers, "Content-Type": "text/plain"},
        content=text_lines,
    )
    assert plain_resp.status_code == 201
    assert plain_resp.json()["ingested_count"] == 2

    # Verify /events filters and blocked flag
    auth_headers = {"Authorization": f"Bearer {admin_token}"}
    all_events = client.get("/events?limit=20", headers=auth_headers)
    assert all_events.status_code == 200
    assert len(all_events.json()) == 6

    ip_filtered = client.get("/events?source_ip=203.0.113.99", headers=auth_headers)
    assert ip_filtered.status_code == 200
    assert len(ip_filtered.json()) == 1
    assert ip_filtered.json()[0]["blocked"] is True

    ssh_filtered = client.get("/events?event_type=ssh_failed_login", headers=auth_headers)
    assert ssh_filtered.status_code == 200
    assert len(ssh_filtered.json()) == 2

    # Non-scalar status_code returns 422 (never 500 TypeError)
    type_err_resp = client.post(
        "/ingest",
        headers=headers,
        json={"ip": "192.0.2.10", "status_code": {"bad": 1}},
    )
    assert type_err_resp.status_code == 422

    # Invalid non-list "events" field returns 422
    bad_events_type = client.post(
        "/ingest",
        headers=headers,
        json={"events": "not-a-list"},
    )
    assert bad_events_type.status_code == 422

    # Malformed record rejected safely
    bad_resp = client.post(
        "/ingest",
        headers=headers,
        json={"events": ["totally invalid unparseable log line"]},
    )
    assert bad_resp.status_code == 422

    # Oversized batch rejected
    oversized = {"events": [{"ip": "192.0.2.10", "path": "/"} for _ in range(501)]}
    over_resp = client.post("/ingest", headers=headers, json=oversized)
    assert over_resp.status_code == 413


def test_simulator_normal_start_stop_no_duplicates_and_event_loop_hook(
    client, db_session, admin_token
):
    headers = {"Authorization": f"Bearer {admin_token}"}
    hook_has_running_loop = []
    hook_event_ids = []

    def record_hook(_db, events):
        try:
            asyncio.get_running_loop()
            hook_has_running_loop.append(True)
        except RuntimeError:
            hook_has_running_loop.append(False)
        hook_event_ids.extend(ev.id for ev in events)

    simulator_runner.set_event_hook(record_hook)

    # Start normal traffic at faster rate with deterministic seed
    start1 = client.post(
        "/simulator/start",
        headers=headers,
        json={"events_per_sec": 25.0, "seed": 42},
    )
    assert start1.status_code == 200
    assert start1.json()["running"] is True

    # Calling start again must not fail or spawn duplicate loops
    start2 = client.post("/simulator/start", headers=headers)
    assert start2.status_code == 200
    assert start2.json()["running"] is True

    # Poll cleanly until at least 2 synthetic events are persisted and hooked
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if len(hook_event_ids) >= 2 and db_session.query(Event).count() >= 2:
            break
        time.sleep(0.05)

    stop = client.post("/simulator/stop", headers=headers)
    assert stop.status_code == 200
    assert stop.json()["running"] is False

    count = db_session.query(Event).count()
    assert count >= 2
    assert len(hook_event_ids) >= 2
    # Hook must run on the asyncio event loop, never inside a to_thread worker
    assert hook_has_running_loop and all(hook_has_running_loop)


@pytest.mark.parametrize(
    "attack_type,expected_min,check_fn",
    [
        ("brute_force", 10, lambda rows: all(r.status_code == 401 for r in rows)),
        ("sql_injection", 5, lambda rows: any("UNION" in (r.path or "") or "OR" in (r.path or "") for r in rows)),
        ("port_scan", 15, lambda rows: len({r.dest_port for r in rows}) >= 15),
        ("xss", 5, lambda rows: any("<script>" in (r.path or "") or "onerror" in (r.path or "") for r in rows)),
        ("path_traversal", 5, lambda rows: any(".." in (r.path or "") or "%2e%2e" in (r.path or "").lower() for r in rows)),
        ("ddos", 30, lambda rows: len({r.source_ip for r in rows}) >= 10),
    ],
)
def test_simulator_attack_generators(
    client, db_session, admin_token, attack_type, expected_min, check_fn
):
    headers = {"Authorization": f"Bearer {admin_token}"}
    resp = client.post(
        f"/simulator/attack/{attack_type}",
        headers=headers,
        json={"seed": 123},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["attack_type"] == attack_type
    assert body["synthetic"] is True
    assert body["generated_count"] >= expected_min

    rows = db_session.query(Event).filter(Event.id.in_(body["event_ids"])).all()
    assert len(rows) == body["generated_count"]
    assert check_fn(rows)
