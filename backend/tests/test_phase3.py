"""Phase 3 automated tests: Incidents, Grouping, Severity, Blocking, Alerts, and SSE."""

import asyncio
import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import alerts as alerts_module
from app import incidents as incidents_module
from app.geo import lookup_geo
from app.incidents import calculate_severity
from app.models import BlockedIP, Incident
from app.stream_manager import StreamManager


def test_severity_calculation_levels():
    assert calculate_severity("anomaly", event_count=1, confidence=0.0, ml_score=0.2) == "Low"
    assert calculate_severity("port_scan", event_count=5, confidence=0.3, ml_score=0.2) == "Medium"
    assert calculate_severity("brute_force", event_count=15, confidence=0.8, ml_score=0.5) == "High"
    assert calculate_severity("ddos", event_count=45, confidence=0.9, ml_score=0.5) == "Critical"


def test_geo_lookup_deterministic():
    c1, lat1, lon1 = lookup_geo("203.0.113.25")
    c2, lat2, lon2 = lookup_geo("203.0.113.25")
    assert (c1, lat1, lon1) == (c2, lat2, lon2)
    assert isinstance(c1, str) and len(c1) > 0
    assert lookup_geo("distributed")[0].startswith("Distributed")


def test_incident_creation_grouping_and_deduplication(client, db_session, admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}

    # First brute-force burst with deterministic seed=77
    r1 = client.post("/simulator/attack/brute_force", headers=headers, json={"seed": 77})
    assert r1.status_code == 200
    first_count = r1.json()["generated_count"]

    incidents = client.get("/incidents", headers=headers).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["attack_type"] == "brute_force"
    assert inc["status"] == "open"
    assert inc["severity"] in ("High", "Critical")
    assert inc["event_count"] == first_count
    assert inc["country"] is not None

    # Second brute-force burst from SAME IP within 5 minutes updates existing incident
    r2 = client.post("/simulator/attack/brute_force", headers=headers, json={"seed": 77})
    assert r2.status_code == 200
    second_count = r2.json()["generated_count"]

    incidents_after = client.get("/incidents", headers=headers).json()
    assert len(incidents_after) == 1
    updated = incidents_after[0]
    assert updated["id"] == inc["id"]
    assert updated["event_count"] == first_count + second_count

    # Detail endpoint includes related events
    detail = client.get(f"/incidents/{inc['id']}", headers=headers)
    assert detail.status_code == 200
    detail_body = detail.json()
    assert len(detail_body["events"]) == first_count + second_count

    # Resolve the incident; a subsequent burst must create a NEW incident
    res = client.post(f"/incidents/{inc['id']}/resolve", headers=headers)
    assert res.status_code == 200
    assert res.json()["incident"]["status"] == "resolved"

    r3 = client.post("/simulator/attack/brute_force", headers=headers, json={"seed": 77})
    assert r3.status_code == 200
    incidents_final = client.get("/incidents", headers=headers).json()
    assert len(incidents_final) == 2


def test_incident_filters_and_404(client, admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    client.post("/simulator/attack/sql_injection", headers=headers, json={"seed": 12})
    client.post("/simulator/attack/xss", headers=headers, json={"seed": 19})

    sqli_list = client.get("/incidents?attack_type=sql_injection", headers=headers).json()
    assert len(sqli_list) == 1
    assert sqli_list[0]["attack_type"] == "sql_injection"

    assert client.get("/incidents/99999", headers=headers).status_code == 404
    assert client.post("/incidents/99999/resolve", headers=headers).status_code == 404
    assert client.post("/incidents/99999/block", headers=headers).status_code == 404


def test_simulated_ip_blocking_future_events_and_rbac(
    client, db_session, admin_token, analyst_token
):
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    # Trigger SQL injection attack to create an incident
    client.post("/simulator/attack/sql_injection", headers=admin_headers, json={"seed": 88})
    incidents = client.get("/incidents", headers=admin_headers).json()
    assert len(incidents) == 1
    inc_id = incidents[0]["id"]
    attacker_ip = incidents[0]["source_ip"]

    # Analyst cannot block, resolve, or unblock
    assert client.post(f"/incidents/{inc_id}/block", headers=analyst_headers).status_code == 403
    assert client.post(f"/incidents/{inc_id}/resolve", headers=analyst_headers).status_code == 403
    assert client.delete(f"/blocked-ips/{attacker_ip}", headers=analyst_headers).status_code == 403
    # Analyst can read incidents and blocked IPs
    assert client.get("/incidents", headers=analyst_headers).status_code == 200
    assert client.get("/blocked-ips", headers=analyst_headers).status_code == 200

    # Admin blocks attacker IP
    block_resp = client.post(
        f"/incidents/{inc_id}/block",
        headers=admin_headers,
        json={"reason": "SQLi probe detected"},
    )
    assert block_resp.status_code == 200
    body = block_resp.json()
    assert body["status"] == "blocked"
    assert body["incident"]["status"] == "mitigated"
    assert body["incident"]["is_ip_blocked"] is True
    assert body["blocked_ip"]["ip"] == attacker_ip

    # Blocked IPs list contains the entry
    blocked_list = client.get("/blocked-ips", headers=admin_headers).json()
    assert any(b["ip"] == attacker_ip for b in blocked_list)

    # Future events ingested from that IP are marked blocked=True
    ingest_resp = client.post(
        "/ingest",
        headers={"X-API-Key": "test-ingest-api-key-12345"},
        json={"ip": attacker_ip, "method": "GET", "path": "/dashboard", "status": 200},
    )
    assert ingest_resp.status_code == 201
    assert ingest_resp.json()["blocked_count"] == 1

    ev_rows = client.get(
        f"/events?source_ip={attacker_ip}&limit=1", headers=admin_headers
    ).json()
    assert ev_rows[0]["blocked"] is True

    # Unblock IP
    del_resp = client.delete(f"/blocked-ips/{attacker_ip}", headers=admin_headers)
    assert del_resp.status_code == 200
    assert del_resp.json()["status"] == "unblocked"

    # Subsequent event from unblocked IP is NOT marked blocked
    ingest2 = client.post(
        "/ingest",
        headers={"X-API-Key": "test-ingest-api-key-12345"},
        json={"ip": attacker_ip, "method": "GET", "path": "/dashboard", "status": 200},
    )
    assert ingest2.json()["blocked_count"] == 0


def test_ddos_distributed_ip_cannot_be_single_ip_blocked(client, admin_token):
    headers = {"Authorization": f"Bearer {admin_token}"}
    client.post("/simulator/attack/ddos", headers=headers, json={"seed": 31})
    ddos_list = client.get("/incidents?attack_type=ddos", headers=headers).json()
    assert len(ddos_list) == 1
    assert ddos_list[0]["source_ip"] == "distributed"

    resp = client.post(f"/incidents/{ddos_list[0]['id']}/block", headers=headers)
    assert resp.status_code == 422


def test_telegram_alerts_optional_and_mocked(client, db_session, admin_token, monkeypatch):
    # Without credentials, send_telegram_alert returns False safely
    monkeypatch.setattr(alerts_module.settings, "TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setattr(alerts_module.settings, "TELEGRAM_CHAT_ID", "")

    dummy_inc = Incident(
        id=1,
        source_ip="203.0.113.10",
        attack_type="sql_injection",
        severity="Critical",
        status="open",
        event_count=5,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        country="Germany",
        evidence="Test SQLi",
    )
    assert alerts_module.send_telegram_alert(dummy_inc) is False

    # With credentials + mocked HTTP transport, alert is delivered cleanly
    sent_payloads = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(alerts_module.settings, "TELEGRAM_BOT_TOKEN", "dummy-bot-token")
    monkeypatch.setattr(alerts_module.settings, "TELEGRAM_CHAT_ID", "123456")
    mock_client = httpx.Client(transport=httpx.MockTransport(handler))

    assert alerts_module.send_telegram_alert(dummy_inc, client=mock_client) is True
    assert len(sent_payloads) == 1
    assert sent_payloads[0]["chat_id"] == "123456"
    assert "Critical" in sent_payloads[0]["text"]
    assert "dummy-bot-token" not in sent_payloads[0]["text"]

    # High/Critical incident pipeline invokes send_telegram_alert automatically
    called = []
    monkeypatch.setattr(
        incidents_module,
        "send_telegram_alert",
        lambda inc, event_reason="": called.append((inc.attack_type, inc.severity, event_reason)) or True,
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    client.post("/simulator/attack/sql_injection", headers=headers, json={"seed": 17})
    assert len(called) == 1
    assert called[0][0] == "sql_injection"
    assert called[0][1] in ("High", "Critical")


def test_sse_stream_auth_and_bounded_queue(client, admin_token):
    # Unauthenticated SSE rejected
    assert client.get("/stream").status_code == 401

    # Bounded StreamManager drops oldest items when queue fills
    async def check_bounded():
        mgr = StreamManager(max_queue_size=2)
        q = mgr.subscribe()
        mgr.publish("events_batch", {"seq": 1})
        mgr.publish("events_batch", {"seq": 2})
        mgr.publish("events_batch", {"seq": 3})
        assert q.qsize() == 2
        first = q.get_nowait()
        second = q.get_nowait()
        assert first["data"]["seq"] == 2
        assert second["data"]["seq"] == 3
        mgr.unsubscribe(q)
        assert mgr.subscriber_count == 0

    asyncio.run(check_bounded())


@pytest.mark.asyncio
async def test_sse_live_stream_receives_connected_and_published_events(
    db_session, monkeypatch
):
    from app.models import User
    from app.routers import stream as stream_router
    from app.stream_manager import stream_manager

    monkeypatch.setattr(stream_router.settings, "SSE_HEARTBEAT_SEC", 0.05)
    stream_manager.bind_loop(asyncio.get_running_loop())

    disconnect_checks = 0

    class DummyRequest:
        async def is_disconnected(self) -> bool:
            nonlocal disconnect_checks
            disconnect_checks += 1
            return disconnect_checks > 2

    user = db_session.query(User).filter(User.username == "testadmin").first()
    response = await stream_router.event_stream(request=DummyRequest(), current_user=user)
    assert response.media_type == "text/event-stream"

    chunks = []
    gen = response.body_iterator
    try:
        # 1. Connected event
        first_chunk = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
        chunks.append(first_chunk)
        assert "event: connected" in first_chunk

        # 2. Published incident_created event
        stream_manager.publish("incident_created", {"id": 42, "severity": "High"})
        second_chunk = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
        chunks.append(second_chunk)
        assert "event: incident_created" in second_chunk
        assert '"id": 42' in second_chunk

        # 3. Heartbeat on idle
        third_chunk = await asyncio.wait_for(gen.__anext__(), timeout=2.0)
        chunks.append(third_chunk)
        assert ": heartbeat" in third_chunk

        # 4. Disconnect exits cleanly and unsubscribes
        with pytest.raises(StopAsyncIteration):
            await asyncio.wait_for(gen.__anext__(), timeout=2.0)
    finally:
        await gen.aclose()

    assert stream_manager.subscriber_count == 0


def test_whatsapp_ultramsg_alerts_cooldown_and_error_handling(
    client, db_session, admin_token, monkeypatch
):
    from urllib.parse import parse_qs

    alerts_module.reset_alert_cooldowns()
    monkeypatch.setattr(alerts_module.settings, "ULTRAMSG_INSTANCE_ID", "")
    monkeypatch.setattr(alerts_module.settings, "ULTRAMSG_TOKEN", "")
    monkeypatch.setattr(alerts_module.settings, "MY_WHATSAPP_TO", "")

    inc_high = Incident(
        id=101,
        source_ip="203.0.113.55",
        attack_type="sql_injection",
        severity="High",
        status="open",
        event_count=6,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        country="Germany",
    )
    # Missing credentials safely no-op
    assert alerts_module.send_whatsapp_alert(inc_high) is False

    # Low/Medium severities do not trigger WhatsApp alerts even when configured
    monkeypatch.setattr(alerts_module.settings, "ULTRAMSG_INSTANCE_ID", "instance999")
    monkeypatch.setattr(alerts_module.settings, "ULTRAMSG_TOKEN", "secret-ultramsg-tok")
    monkeypatch.setattr(alerts_module.settings, "MY_WHATSAPP_TO", "+15551234567")
    monkeypatch.setattr(alerts_module.settings, "WHATSAPP_COOLDOWN_SEC", 120)

    inc_low = Incident(
        id=102,
        source_ip="203.0.113.56",
        attack_type="anomaly",
        severity="Low",
        status="open",
        event_count=1,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
    )
    assert alerts_module.send_whatsapp_alert(inc_low) is False

    # Mock UltraMSG HTTP endpoint & verify form-urlencoded payload + URL
    captured = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "url": str(request.url),
                "content_type": request.headers.get("content-type", ""),
                "form": parse_qs(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(200, json={"sent": "true", "message": "ok"})

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    assert alerts_module.send_whatsapp_alert(inc_high, client=mock_client) is True
    assert len(captured) == 1
    assert captured[0]["url"] == "https://api.ultramsg.com/instance999/messages/chat"
    assert "application/x-www-form-urlencoded" in captured[0]["content_type"]
    assert captured[0]["form"]["token"] == ["secret-ultramsg-tok"]
    assert captured[0]["form"]["to"] == ["+15551234567"]
    body_text = captured[0]["form"]["body"][0]
    assert "#101" in body_text
    assert "sql_injection" in body_text
    assert "203.0.113.55" in body_text
    assert "High" in body_text

    # Second alert for SAME attack_type within 2-minute cooldown is suppressed
    assert alerts_module.send_whatsapp_alert(inc_high, client=mock_client) is False
    assert len(captured) == 1

    # Different attack_type (Critical) sends immediately without being blocked by sql_injection cooldown
    inc_crit = Incident(
        id=103,
        source_ip="203.0.113.77",
        attack_type="brute_force",
        severity="Critical",
        status="open",
        event_count=20,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
    )
    assert alerts_module.send_whatsapp_alert(inc_crit, client=mock_client) is True
    assert len(captured) == 2

    # Network failure does not raise or crash the app
    def failing_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Network unreachable", request=request)

    inc_xss = Incident(
        id=104,
        source_ip="203.0.113.88",
        attack_type="xss",
        severity="High",
        status="open",
        event_count=8,
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
    )
    failing_client = httpx.Client(transport=httpx.MockTransport(failing_handler))
    assert alerts_module.send_whatsapp_alert(inc_xss, client=failing_client) is False

    # End-to-end: new High/Critical incident via simulator triggers send_whatsapp_alert
    wa_calls = []
    monkeypatch.setattr(
        incidents_module,
        "send_whatsapp_alert",
        lambda inc: wa_calls.append((inc.id, inc.attack_type, inc.severity)) or True,
    )
    headers = {"Authorization": f"Bearer {admin_token}"}
    client.post("/simulator/attack/sql_injection", headers=headers, json={"seed": 41})
    assert len(wa_calls) == 1
    assert wa_calls[0][1] == "sql_injection"
    assert wa_calls[0][2] in ("High", "Critical")
