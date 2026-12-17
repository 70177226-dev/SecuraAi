"""AI-powered incident explainer with structured JSON, Roman Urdu, caching, and fallback."""

import json
import logging
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.llm import ask_llm
from app.models import Incident
from app.schemas import IncidentExplanation

logger = logging.getLogger(__name__)

_EXPLANATION_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "what_happened": {"type": "string"},
        "severity_reason": {"type": "string"},
        "recommended_actions": {
            "type": "array",
            "items": {"type": "string"},
        },
        "simple_summary": {"type": "string"},
        "urdu_summary": {"type": "string"},
    },
    "required": [
        "what_happened",
        "severity_reason",
        "recommended_actions",
        "simple_summary",
        "urdu_summary",
    ],
    "additionalProperties": False,
}

_ATTACK_TITLES: Dict[str, str] = {
    "brute_force": "Repeated failed login attempts (Brute Force)",
    "sql_injection": "Database query manipulation attempt (SQL Injection)",
    "port_scan": "Automated probing across multiple ports (Port Scan)",
    "xss": "Malicious script injection attempt (Cross-Site Scripting / XSS)",
    "path_traversal": "Unauthorized file path access attempt (Path Traversal)",
    "ddos": "Coordinated high-volume traffic flood (DDoS-style activity)",
    "anomaly": "Unusual behavioral traffic spike detected by Machine Learning",
}

_URDU_SUMMARIES: Dict[str, str] = {
    "brute_force": "Is IP ne bar-bar ghalat password se login karne ki koshish ki hai. Isay foran block aur monitor karna zaroori hai.",
    "sql_injection": "Is IP ne database se ghalat tareeqay se data nikalne ke liye SQL commands bhejnay ki koshish ki hai.",
    "port_scan": "Is IP ne server ke mukhtalif ports check kiye hain taa ke kamzoriyan dhoond sakay.",
    "xss": "Is IP ne website ke zariye nuqsaan-deh script chalane ki koshish ki hai.",
    "path_traversal": "Is IP ne server ki mehfooz files (jaise /etc/passwd) tak rasai hasil karne ki koshish ki hai.",
    "ddos": "Mukhtalif IPs se aik hi waqt mein bohot zyada requests bhej kar server ko slow karne ki koshish ki gayi hai.",
    "anomaly": "Machine Learning model ne is IP ki traffic mein gair-mamooli ravaiya dekha hai jo aam users se mukhtalif hai.",
}

_TEMPLATE_ACTIONS: Dict[str, List[str]] = {
    "brute_force": [
        "Apply a simulated IP block to stop further login guesses.",
        "Enable account lockout and multi-factor authentication (MFA).",
        "Review targeted usernames for weak or compromised credentials.",
    ],
    "sql_injection": [
        "Apply a simulated IP block to the offending source.",
        "Verify all database queries on the targeted endpoint use parameterized statements.",
        "Check application logs to confirm no unauthorized data was returned.",
    ],
    "port_scan": [
        "Apply a simulated IP block if scanning continues.",
        "Audit open services and close unnecessary network ports.",
        "Monitor the IP for follow-up exploitation attempts.",
    ],
    "xss": [
        "Apply a simulated IP block to limit repeated probing.",
        "Ensure user input is HTML-escaped and sanitized before rendering.",
        "Enforce a strict Content-Security-Policy (CSP) header.",
    ],
    "path_traversal": [
        "Apply a simulated IP block for the attacker IP.",
        "Normalize and validate file paths against an allowlisted directory.",
        "Confirm sensitive system files were not exposed.",
    ],
    "ddos": [
        "Enable rate limiting and caching on the targeted endpoint.",
        "Review and block abusive participating synthetic IPs.",
        "Monitor server latency and error rates until traffic normalizes.",
    ],
    "anomaly": [
        "Inspect the related event logs for unusual request rates or error spikes.",
        "Keep monitoring the source IP for known attack signatures.",
        "Apply a simulated IP block if malicious intent is confirmed.",
    ],
}


def build_template_explanation(incident: Incident) -> IncidentExplanation:
    """Generate a clear deterministic fallback explanation in English and Roman Urdu."""
    attack_desc = _ATTACK_TITLES.get(
        incident.attack_type, f"Suspicious {incident.attack_type} activity"
    )
    country = incident.country or "Unknown location"
    ml_note = (
        f" ML anomaly score was {incident.ml_score:.2f}."
        if incident.ml_score is not None
        else ""
    )
    what_happened = (
        f"SecuraAI observed {attack_desc} from source IP {incident.source_ip} ({country}) "
        f"between {incident.first_seen.isoformat()} and {incident.last_seen.isoformat()}, "
        f"involving {incident.event_count} event(s).{ml_note}"
    )
    severity_reason = (
        f"Severity is rated {incident.severity} based on the '{incident.attack_type}' "
        f"risk profile, {incident.event_count} matched event(s), and supporting detection signals."
    )
    actions = _TEMPLATE_ACTIONS.get(
        incident.attack_type,
        ["Review related events and consider applying a simulated IP block."],
    )
    simple_summary = (
        f"{attack_desc} from {incident.source_ip} ({incident.event_count} events, "
        f"{incident.severity} severity). Recommended: {actions[0]}"
    )
    urdu_summary = (
        f"{_URDU_SUMMARIES.get(incident.attack_type, 'Server par mashkook activity detect hui hai.')} "
        f"(IP: {incident.source_ip}, Severity: {incident.severity}, Events: {incident.event_count})"
    )
    return IncidentExplanation(
        what_happened=what_happened,
        severity_reason=severity_reason,
        recommended_actions=actions,
        simple_summary=simple_summary,
        urdu_summary=urdu_summary,
    )


def parse_cached_explanation(raw_text: Optional[str]) -> Optional[IncidentExplanation]:
    """Parse cached JSON explanation text if valid."""
    if not raw_text:
        return None
    try:
        data = json.loads(raw_text)
        return IncidentExplanation.model_validate(data)
    except Exception:
        return None


def generate_incident_explanation(
    db: Session,
    incident: Incident,
    force_refresh: bool = False,
) -> IncidentExplanation:
    """Return cached explanation or generate via OpenAI Responses API with template fallback."""
    if not force_refresh:
        cached = parse_cached_explanation(incident.explanation_text)
        if cached is not None:
            return cached

    sample_events = [
        {
            "timestamp": ev.timestamp.isoformat(),
            "event_type": ev.event_type,
            "method": ev.method,
            "path": ev.path,
            "status_code": ev.status_code,
            "dest_port": ev.dest_port,
        }
        for ev in incident.events[:6]
    ]

    context_payload = {
        "incident_id": incident.id,
        "attack_type": incident.attack_type,
        "severity": incident.severity,
        "source_ip": incident.source_ip,
        "country": incident.country,
        "time_range": {
            "first_seen": incident.first_seen.isoformat(),
            "last_seen": incident.last_seen.isoformat(),
        },
        "event_count": incident.event_count,
        "rule_evidence": incident.evidence,
        "ml_score": incident.ml_score,
        "sample_events": sample_events,
    }

    system_prompt = (
        "You are a helpful SOC analyst explaining a cybersecurity incident to a non-technical "
        "small-business owner or university student. Be concise, factual, and base every detail "
        "strictly on the provided incident telemetry. Include 'urdu_summary' written in clear, "
        "natural Roman Urdu (Latin script). Never suggest or output shell commands."
    )
    messages = [
        {
            "role": "user",
            "content": (
                "Explain this security incident as structured JSON:\n"
                + json.dumps(context_payload, default=str)
            ),
        }
    ]

    llm_res = ask_llm(
        system=system_prompt,
        messages=messages,
        json_schema=_EXPLANATION_SCHEMA,
        schema_name="incident_explanation",
    )

    explanation: Optional[IncidentExplanation] = None
    if llm_res.used_llm and llm_res.json_data:
        try:
            explanation = IncidentExplanation.model_validate(llm_res.json_data)
        except Exception:
            logger.warning("OpenAI returned invalid IncidentExplanation schema; using fallback.")

    if explanation is None:
        explanation = build_template_explanation(incident)

    incident.explanation_text = json.dumps(explanation.model_dump(), ensure_ascii=False)
    if explanation.recommended_actions:
        incident.recommended_action = " ".join(explanation.recommended_actions[:2])
    db.commit()
    return explanation


def explain_incident_hook(db: Session, incident: Incident, escalated: bool) -> None:
    """Lifecycle hook invoked when a new incident is created or significantly escalates."""
    generate_incident_explanation(db, incident, force_refresh=escalated)
