"""Phase 4 automated tests: OpenAI wrapper, Explainer, Chatbot tools/RBAC, Stats, Reports."""

import json
from types import SimpleNamespace

import pytest
from openai import APITimeoutError

from app import chatbot as chatbot_module
from app import explainer as explainer_module
from app import llm as llm_module
from app.config import settings
from app.models import Incident, Report
from app.routers import reports as reports_module


def test_ask_llm_missing_key_falls_back(monkeypatch):
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")
    res = llm_module.ask_llm(
        system="test",
        messages=[{"role": "user", "content": "hello"}],
    )
    assert res.used_llm is False
    assert res.text is None


def test_ask_llm_retries_timeout_and_succeeds_with_mock_client(monkeypatch):
    attempts = {"count": 0}

    class FakeResponses:
        def create(self, **kwargs):
            attempts["count"] += 1
            if attempts["count"] == 1:
                raise APITimeoutError(request=None)
            return SimpleNamespace(
                output_text='{"ok": true}',
                output=[],
            )

    fake_client = SimpleNamespace(responses=FakeResponses())
    monkeypatch.setattr(llm_module.settings, "LLM_MAX_RETRIES", 2)

    res = llm_module.ask_llm(
        system="Return JSON",
        messages=[{"role": "user", "content": "ping"}],
        json_schema={
            "type": "object",
            "properties": {"ok": {"type": "boolean"}},
            "required": ["ok"],
            "additionalProperties": False,
        },
        client_override=fake_client,
    )
    assert attempts["count"] == 2
    assert res.used_llm is True
    assert res.json_data == {"ok": True}


def test_incident_explainer_caching_and_fallback(client, db_session, admin_token, monkeypatch):
    # Ensure fallback runs when OPENAI_API_KEY is absent
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")

    headers = {"Authorization": f"Bearer {admin_token}"}
    client.post("/simulator/attack/brute_force", headers=headers, json={"seed": 42})

    incidents = client.get("/incidents", headers=headers).json()
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["explanation_text"] is not None

    parsed = json.loads(inc["explanation_text"])
    assert set(parsed.keys()) == {
        "what_happened",
        "severity_reason",
        "recommended_actions",
        "simple_summary",
        "urdu_summary",
    }
    assert len(parsed["urdu_summary"]) > 10
    assert len(parsed["recommended_actions"]) >= 1

    # Mock ask_llm to verify caching avoids repeated calls for unchanged incident
    llm_calls = {"n": 0}

    def fake_ask_llm(**kwargs):
        llm_calls["n"] += 1
        return llm_module.LLMResult(
            used_llm=True,
            text="{}",
            json_data={
                "what_happened": "LLM mocked explanation",
                "severity_reason": "High confidence brute force",
                "recommended_actions": ["Block IP immediately"],
                "simple_summary": "Brute force blocked",
                "urdu_summary": "Is IP ne brute force attack kiya hai.",
            },
        )

    monkeypatch.setattr(explainer_module, "ask_llm", fake_ask_llm)

    # Without force_refresh, cached explanation is returned -> 0 LLM calls
    r_cached = client.post(f"/incidents/{inc['id']}/explain", headers=headers)
    assert r_cached.status_code == 200
    assert llm_calls["n"] == 0

    # With force_refresh=true, LLM is called once
    r_fresh = client.post(
        f"/incidents/{inc['id']}/explain?force_refresh=true", headers=headers
    )
    assert r_fresh.status_code == 200
    assert llm_calls["n"] == 1
    assert r_fresh.json()["what_happened"] == "LLM mocked explanation"


def test_chatbot_fallback_real_db_and_roman_urdu(client, admin_token, monkeypatch):
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")
    headers = {"Authorization": f"Bearer {admin_token}"}

    # Generate real attack data
    client.post("/simulator/attack/sql_injection", headers=headers, json={"seed": 9})

    # Top attacker question
    r1 = client.post(
        "/chat",
        headers=headers,
        json={"message": "Which IP attacked the most?"},
    )
    assert r1.status_code == 200
    b1 = r1.json()
    assert b1["used_llm"] is False
    assert "top_attackers" in b1["tools_called"]
    assert "203.0.113." in b1["reply"]

    # Roman Urdu status question
    r2 = client.post(
        "/chat",
        headers=headers,
        json={"message": "Abhi kya hua?"},
    )
    assert r2.status_code == 200
    b2 = r2.json()
    assert "get_stats" in b2["tools_called"]
    assert "events" in b2["reply"].lower()


def test_chatbot_tool_calling_with_mocked_llm_and_block_confirmation(
    client, db_session, admin_token, analyst_token, monkeypatch
):
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    client.post("/simulator/attack/xss", headers=admin_headers, json={"seed": 22})
    inc = client.get("/incidents", headers=admin_headers).json()[0]
    attacker_ip = inc["source_ip"]

    # Mock ask_llm to invoke real tool_handlers (top_attackers + request_block_ip)
    def mocked_ask_llm(system, messages, tools=None, tool_handlers=None, **kwargs):
        top = tool_handlers["top_attackers"]({"limit": 1})
        assert len(top) == 1
        staged = tool_handlers["request_block_ip"](
            {"ip": top[0]["source_ip"], "reason": "XSS attack confirmed"}
        )
        assert staged["status"] == "confirmation_required"
        return llm_module.LLMResult(
            used_llm=True,
            text=f"I have staged a simulated block for {top[0]['source_ip']}. Please confirm.",
            tools_called=["top_attackers", "request_block_ip"],
        )

    monkeypatch.setattr(chatbot_module, "ask_llm", mocked_ask_llm)

    # Admin requests block via chat -> IP must NOT be blocked yet
    chat_resp = client.post(
        "/chat",
        headers=admin_headers,
        json={"message": "Request to block the top attacker"},
    )
    assert chat_resp.status_code == 200
    body = chat_resp.json()
    assert body["used_llm"] is True
    assert body["pending_action"] is not None
    assert body["pending_action"]["ip"] == attacker_ip
    token = body["pending_action"]["confirmation_token"]

    # Verify IP is NOT yet in blocked_ips
    assert client.get("/blocked-ips", headers=admin_headers).json() == []

    # Analyst cannot confirm block (403)
    assert (
        client.post(
            "/chat/confirm-block",
            headers=analyst_headers,
            json={"confirmation_token": token, "confirm": True},
        ).status_code
        == 403
    )

    # Admin confirms block -> now IP is blocked!
    confirm_resp = client.post(
        "/chat/confirm-block",
        headers=admin_headers,
        json={"confirmation_token": token, "confirm": True},
    )
    assert confirm_resp.status_code == 200
    assert confirm_resp.json()["status"] == "blocked"

    blocked_ips = client.get("/blocked-ips", headers=admin_headers).json()
    assert len(blocked_ips) == 1
    assert blocked_ips[0]["ip"] == attacker_ip

    # Reusing the same one-time token returns 404
    assert (
        client.post(
            "/chat/confirm-block",
            headers=admin_headers,
            json={"confirmation_token": token, "confirm": True},
        ).status_code
        == 404
    )


def test_chatbot_analyst_cannot_stage_block(client, admin_token, analyst_token, monkeypatch):
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    client.post("/simulator/attack/port_scan", headers=admin_headers, json={"seed": 33})

    resp = client.post(
        "/chat",
        headers=analyst_headers,
        json={"message": "Block the top attacker"},
    )
    assert resp.status_code == 200
    assert resp.json()["pending_action"] is None
    assert "administrator" in resp.json()["reply"].lower()


def test_chatbot_rate_limiting(client, admin_token, monkeypatch):
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")
    monkeypatch.setattr(settings, "CHAT_RATE_LIMIT_PER_MIN", 3)
    headers = {"Authorization": f"Bearer {admin_token}"}

    for _ in range(3):
        assert client.post("/chat", headers=headers, json={"message": "stats"}).status_code == 200
    assert client.post("/chat", headers=headers, json={"message": "stats"}).status_code == 429


def test_stats_and_daily_report_endpoints(
    client, db_session, admin_token, analyst_token, monkeypatch
):
    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    analyst_headers = {"Authorization": f"Bearer {analyst_token}"}

    client.post("/simulator/attack/brute_force", headers=admin_headers, json={"seed": 11})

    # Stats endpoint returns real DB aggregates
    stats_resp = client.get("/stats?period=24h", headers=analyst_headers)
    assert stats_resp.status_code == 200
    stats = stats_resp.json()
    assert stats["total_events_24h"] >= 15
    assert stats["total_attacks_24h"] >= 15
    assert stats["open_incidents"] == 1
    assert stats["threat_level"] in ("High", "Critical")
    assert len(stats["events_timeline"]) == 12
    assert len(stats["attack_breakdown"]) >= 1
    assert len(stats["top_attackers"]) >= 1
    assert len(stats["geo_incidents"]) == 1

    # Analyst forbidden from generating new report
    assert client.post("/report/generate", headers=analyst_headers).status_code == 403

    # Template fallback report generation
    monkeypatch.setattr(llm_module.settings, "OPENAI_API_KEY", "")
    gen1 = client.post("/report/generate", headers=admin_headers)
    assert gen1.status_code == 200
    r1 = gen1.json()
    assert r1["used_llm"] is False
    assert "SecuraAI Daily Security Report" in r1["content"]
    assert "brute_force" in r1["content"]

    # Mocked OpenAI report generation
    monkeypatch.setattr(
        reports_module,
        "ask_llm",
        lambda **kwargs: llm_module.LLMResult(
            used_llm=True,
            text="# Mocked AI Daily Report\nAll stats verified.",
        ),
    )
    gen2 = client.post("/report/generate", headers=admin_headers)
    assert gen2.status_code == 200
    assert gen2.json()["used_llm"] is True
    assert "Mocked AI Daily Report" in gen2.json()["content"]

    # GET /report/daily returns the latest saved report
    daily = client.get("/report/daily", headers=analyst_headers)
    assert daily.status_code == 200
    assert daily.json()["id"] == gen2.json()["id"]
    assert db_session.query(Report).count() == 2
