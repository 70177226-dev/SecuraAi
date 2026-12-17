"""Incident grouping, severity scoring, simulated IP blocking, and alerting."""

import ipaddress
import logging
from datetime import timedelta
from typing import Callable, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from app.alerts import send_telegram_alert, send_whatsapp_alert
from app.config import settings
from app.db import ensure_utc
from app.detection.engine import DetectionBatchResult
from app.geo import lookup_geo
from app.models import BlockedIP, Event, Incident, utc_now
from app.schemas import IncidentOut
from app.stream_manager import stream_manager

logger = logging.getLogger(__name__)

SEVERITY_RANK: Dict[str, int] = {
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}

_ATTACK_BASE_SCORE: Dict[str, int] = {
    "ddos": 55,
    "sql_injection": 50,
    "path_traversal": 45,
    "brute_force": 40,
    "xss": 35,
    "port_scan": 30,
    "anomaly": 25,
}

_RECOMMENDED_ACTIONS: Dict[str, str] = {
    "brute_force": "Apply simulated IP block, enforce account lockout, and verify strong passwords/MFA.",
    "sql_injection": "Apply simulated IP block, review affected endpoints, and enforce parameterized SQL queries.",
    "port_scan": "Apply simulated IP block, verify exposed services, and restrict unnecessary open ports.",
    "xss": "Apply simulated IP block, sanitize/encode user-supplied inputs, and review Content-Security-Policy.",
    "path_traversal": "Apply simulated IP block, validate file path inputs, and restrict filesystem access.",
    "ddos": "Investigate participating bot IPs, apply rate limiting/caching, and block abusive synthetic sources.",
    "anomaly": "Review anomalous request patterns, correlate with application logs, and block IP if malicious.",
}

# Optional hook wired in Phase 4 for AI incident explanation generation
_incident_explainer_hook: Optional[Callable[[Session, Incident, bool], None]] = None


def set_incident_explainer_hook(
    hook: Optional[Callable[[Session, Incident, bool], None]],
) -> None:
    global _incident_explainer_hook
    _incident_explainer_hook = hook


def calculate_severity(
    attack_type: str,
    event_count: int,
    confidence: float = 0.0,
    ml_score: Optional[float] = None,
    repeated_activity: bool = False,
) -> str:
    """Compute incident severity (Low, Medium, High, Critical) from multi-signal factors."""
    score = _ATTACK_BASE_SCORE.get(attack_type, 25)

    if event_count >= 30:
        score += 25
    elif event_count >= 15:
        score += 18
    elif event_count >= 5:
        score += 10
    elif event_count >= 2:
        score += 5

    score += round(max(0.0, min(1.0, confidence)) * 15)
    score += round(max(0.0, min(1.0, ml_score or 0.0)) * 15)
    if repeated_activity:
        score += 10

    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def incident_to_schema(incident: Incident, blocked_ips: Optional[set] = None) -> IncidentOut:
    """Convert an Incident ORM object to IncidentOut with `is_ip_blocked`."""
    is_blocked = (
        incident.source_ip in blocked_ips
        if blocked_ips is not None
        else bool(incident.blocked_entries)
    )
    out = IncidentOut.model_validate(incident)
    out.is_ip_blocked = is_blocked
    return out


def _upsert_incident(
    db: Session,
    source_ip: str,
    attack_type: str,
    event_ids: List[int],
    confidence: float,
    ml_score: Optional[float],
    evidence: str,
) -> Tuple[Optional[Incident], bool, bool]:
    """Create or update an open incident within the 5-minute grouping window.

    Returns (incident, is_new, escalated).
    """
    if not event_ids:
        return None, False, False

    events = (
        db.query(Event)
        .filter(Event.id.in_(event_ids))
        .order_by(Event.timestamp.asc())
        .all()
    )
    if not events:
        return None, False, False

    batch_first = min(ensure_utc(ev.timestamp) for ev in events)
    batch_last = max(ensure_utc(ev.timestamp) for ev in events)
    window_delta = timedelta(seconds=settings.INCIDENT_GROUP_WINDOW_SEC)

    existing = (
        db.query(Incident)
        .filter(
            Incident.source_ip == source_ip,
            Incident.attack_type == attack_type,
            Incident.status == "open",
        )
        .order_by(Incident.last_seen.desc())
        .first()
    )

    if existing is not None:
        existing_last = ensure_utc(existing.last_seen)
        if existing_last >= batch_first - window_delta:
            existing_event_ids = {ev.id for ev in existing.events}
            newly_linked = [ev for ev in events if ev.id not in existing_event_ids]
            for ev in newly_linked:
                existing.events.append(ev)

            if newly_linked:
                existing.event_count += len(newly_linked)
            existing.first_seen = min(ensure_utc(existing.first_seen), batch_first)
            existing.last_seen = max(existing_last, batch_last)

            if ml_score is not None:
                existing.ml_score = max(existing.ml_score or 0.0, ml_score)

            if evidence and evidence not in (existing.evidence or ""):
                combined = f"{existing.evidence}\n{evidence}".strip() if existing.evidence else evidence
                existing.evidence = combined[:2000]

            old_severity = existing.severity
            computed_severity = calculate_severity(
                attack_type=attack_type,
                event_count=existing.event_count,
                confidence=confidence,
                ml_score=existing.ml_score,
                repeated_activity=bool(newly_linked),
            )
            escalated = False
            if SEVERITY_RANK[computed_severity] > SEVERITY_RANK.get(old_severity, 0):
                existing.severity = computed_severity
                escalated = True

            db.flush()
            return existing, False, escalated

    country, lat, lon = lookup_geo(source_ip)
    severity = calculate_severity(
        attack_type=attack_type,
        event_count=len(events),
        confidence=confidence,
        ml_score=ml_score,
        repeated_activity=False,
    )
    incident = Incident(
        source_ip=source_ip,
        attack_type=attack_type,
        severity=severity,
        status="open",
        event_count=len(events),
        first_seen=batch_first,
        last_seen=batch_last,
        ml_score=ml_score,
        evidence=evidence[:2000] if evidence else None,
        recommended_action=_RECOMMENDED_ACTIONS.get(
            attack_type, "Review related events and consider simulated IP blocking."
        ),
        country=country,
        latitude=lat,
        longitude=lon,
    )
    for ev in events:
        incident.events.append(ev)
    db.add(incident)
    db.flush()
    return incident, True, False


def handle_detection_batch(db: Session, result: DetectionBatchResult) -> List[Incident]:
    """Create or update incidents from a DetectionBatchResult, alert, and broadcast SSE."""
    if not result.rule_detections and not result.ml_anomalies:
        return []

    touched: List[Tuple[Incident, bool, bool]] = []

    for det in result.rule_detections:
        ml_res = result.ml_scores_by_ip.get(det.source_ip)
        ml_score = ml_res.anomaly_score if (ml_res and ml_res.model_available) else None
        inc, is_new, escalated = _upsert_incident(
            db=db,
            source_ip=det.source_ip,
            attack_type=det.attack_type,
            event_ids=det.event_ids,
            confidence=det.confidence,
            ml_score=ml_score,
            evidence=det.evidence,
        )
        if inc is not None:
            touched.append((inc, is_new, escalated))

    for anom in result.ml_anomalies:
        inc, is_new, escalated = _upsert_incident(
            db=db,
            source_ip=anom.source_ip,
            attack_type="anomaly",
            event_ids=anom.event_ids,
            confidence=0.0,
            ml_score=anom.ml_score,
            evidence=anom.evidence,
        )
        if inc is not None:
            touched.append((inc, is_new, escalated))

    if not touched:
        return []

    db.commit()

    blocked_ips = {
        row[0]
        for row in db.query(BlockedIP.ip)
        .filter(BlockedIP.ip.in_({inc.source_ip for inc, _, _ in touched}))
        .all()
    }

    incidents_out: List[Incident] = []
    for inc, is_new, escalated in touched:
        incidents_out.append(inc)
        if _incident_explainer_hook is not None and (is_new or escalated):
            try:
                _incident_explainer_hook(db, inc, escalated)
            except Exception:
                logger.exception("Incident explainer hook failed for incident #%s", inc.id)

        if is_new and inc.severity in ("High", "Critical"):
            send_telegram_alert(inc, event_reason=f"New {inc.severity} Incident")
            send_whatsapp_alert(inc)
        elif escalated:
            send_telegram_alert(inc, event_reason=f"Incident Escalated to {inc.severity}")

        payload = incident_to_schema(inc, blocked_ips).model_dump(mode="json")
        stream_manager.publish(
            "incident_created" if is_new else "incident_updated",
            payload,
        )

    return incidents_out


def block_ip(
    db: Session,
    ip: str,
    reason: str,
    blocked_by: str = "admin",
    incident_id: Optional[int] = None,
) -> BlockedIP:
    """Apply a simulated application-level IP block (never modifies OS firewall)."""
    clean_ip = ip.strip()
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError as exc:
        raise ValueError(f"Cannot block invalid or non-single IP '{ip}'") from exc

    clean_reason = (reason or "Simulated SOC block").strip()

    existing = db.query(BlockedIP).filter(BlockedIP.ip == clean_ip).first()
    if existing is None:
        entry = BlockedIP(
            ip=clean_ip,
            reason=clean_reason,
            blocked_at=utc_now(),
            blocked_by=blocked_by,
            incident_id=incident_id,
        )
        db.add(entry)
    else:
        entry = existing
        entry.reason = clean_reason
        entry.blocked_by = blocked_by
        if incident_id is not None:
            entry.incident_id = incident_id

    # Update matching open incidents for this IP
    open_incidents_query = db.query(Incident).filter(
        Incident.source_ip == clean_ip, Incident.status == "open"
    )
    updated_incidents = open_incidents_query.all()
    if incident_id is not None:
        target = db.query(Incident).filter(Incident.id == incident_id).first()
        if target is not None and target not in updated_incidents:
            updated_incidents.append(target)

    for inc in updated_incidents:
        inc.status = "mitigated"
        audit_note = f"[Simulated Block by {blocked_by}]: {clean_reason}"
        if audit_note not in (inc.recommended_action or ""):
            inc.recommended_action = (
                f"{inc.recommended_action}\n{audit_note}".strip()
                if inc.recommended_action
                else audit_note
            )

    db.commit()
    logger.info(
        "AUDIT simulated_ip_block ip=%s blocked_by=%s incident_id=%s reason=%s",
        clean_ip,
        blocked_by,
        incident_id,
        clean_reason,
    )

    stream_manager.publish(
        "ip_blocked",
        {
            "ip": entry.ip,
            "reason": entry.reason,
            "blocked_by": entry.blocked_by,
            "blocked_at": entry.blocked_at.isoformat(),
            "incident_id": entry.incident_id,
        },
    )
    for inc in updated_incidents:
        stream_manager.publish(
            "incident_updated",
            incident_to_schema(inc, {clean_ip}).model_dump(mode="json"),
        )

    return entry


def resolve_incident(
    db: Session, incident_id: int, resolved_by: str = "admin"
) -> Optional[Incident]:
    """Mark an incident as resolved and publish SSE update."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        return None
    incident.status = "resolved"
    db.commit()
    logger.info("AUDIT incident_resolved id=%s resolved_by=%s", incident_id, resolved_by)

    blocked = (
        db.query(BlockedIP).filter(BlockedIP.ip == incident.source_ip).first() is not None
    )
    stream_manager.publish(
        "incident_updated",
        incident_to_schema(incident, {incident.source_ip} if blocked else set()).model_dump(
            mode="json"
        ),
    )
    return incident


def unblock_ip(db: Session, ip: str, unblocked_by: str = "admin") -> bool:
    """Remove a simulated IP blocklist entry."""
    clean_ip = ip.strip()
    entry = db.query(BlockedIP).filter(BlockedIP.ip == clean_ip).first()
    if entry is None:
        return False
    db.delete(entry)
    db.commit()
    logger.info("AUDIT simulated_ip_unblock ip=%s unblocked_by=%s", clean_ip, unblocked_by)
    stream_manager.publish(
        "ip_unblocked",
        {"ip": clean_ip, "unblocked_by": unblocked_by},
    )
    return True
