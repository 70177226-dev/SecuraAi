"""Shared database aggregation queries for dashboard stats, chatbot tools, and reports."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.db import ensure_utc
from app.models import BlockedIP, Event, Incident

_PERIOD_HOURS: Dict[str, int] = {
    "1h": 1,
    "6h": 6,
    "24h": 24,
    "7d": 168,
}


def resolve_period_hours(period: str) -> int:
    """Map a period string like '1h', '24h', '7d' to integer hours."""
    return _PERIOD_HOURS.get((period or "24h").strip().lower(), 24)


def get_attack_type_breakdown(db: Session, period: str = "24h") -> List[Dict[str, Any]]:
    """Aggregate detected attack event counts by label over the requested period."""
    hours = resolve_period_hours(period)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    rows = (
        db.query(Event.label)
        .filter(Event.timestamp >= cutoff, Event.label != "normal")
        .all()
    )
    counts = Counter(row[0] for row in rows)
    return [
        {"attack_type": attack_type, "count": count}
        for attack_type, count in counts.most_common()
    ]


def get_top_attackers(db: Session, limit: int = 10, period: str = "24h") -> List[Dict[str, Any]]:
    """Return top offending source IPs ranked by attack event count."""
    hours = resolve_period_hours(period)
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    attack_events = (
        db.query(Event)
        .filter(Event.timestamp >= cutoff, Event.label != "normal")
        .all()
    )
    by_ip: Dict[str, List[Event]] = defaultdict(list)
    for ev in attack_events:
        by_ip[ev.source_ip].append(ev)

    blocked_set = {row[0] for row in db.query(BlockedIP.ip).all()}
    inc_country: Dict[str, str] = {}
    for inc in db.query(Incident).order_by(Incident.last_seen.desc()).all():
        if inc.source_ip not in inc_country and inc.country:
            inc_country[inc.source_ip] = inc.country

    ranked = sorted(by_ip.items(), key=lambda kv: len(kv[1]), reverse=True)[:limit]
    results: List[Dict[str, Any]] = []
    for ip, evs in ranked:
        labels = Counter(e.label for e in evs)
        last_ts = max(ensure_utc(e.timestamp) for e in evs)
        results.append(
            {
                "source_ip": ip,
                "attack_count": len(evs),
                "top_attack_type": labels.most_common(1)[0][0],
                "country": inc_country.get(ip, "Unknown"),
                "last_seen": last_ts.isoformat(),
                "is_blocked": ip in blocked_set,
            }
        )
    return results


def get_stats_summary(db: Session, period: str = "24h") -> Dict[str, Any]:
    """Compute live dashboard & chatbot statistics directly from the database."""
    now = datetime.now(timezone.utc)
    hours = resolve_period_hours(period)
    cutoff = now - timedelta(hours=hours)
    one_min_ago = now - timedelta(minutes=1)

    events = db.query(Event).filter(Event.timestamp >= cutoff).all()
    total_events = len(events)
    attack_events = [ev for ev in events if ev.label != "normal"]
    events_last_min = sum(1 for ev in events if ensure_utc(ev.timestamp) >= one_min_ago)

    # Timeline buckets (last 12 intervals of 5 minutes for compact charts)
    timeline_buckets: List[Dict[str, Any]] = []
    bucket_start = now - timedelta(minutes=60)
    for i in range(12):
        b_start = bucket_start + timedelta(minutes=5 * i)
        b_end = b_start + timedelta(minutes=5)
        b_total = 0
        b_attacks = 0
        for ev in events:
            ts = ensure_utc(ev.timestamp)
            if b_start <= ts < b_end:
                b_total += 1
                if ev.label != "normal":
                    b_attacks += 1
        timeline_buckets.append(
            {
                "time": b_end.strftime("%H:%M"),
                "events": b_total,
                "attacks": b_attacks,
            }
        )

    open_incidents = db.query(Incident).filter(Incident.status == "open").all()
    critical_open = sum(1 for inc in open_incidents if inc.severity == "Critical")
    high_open = sum(1 for inc in open_incidents if inc.severity == "High")
    medium_open = sum(1 for inc in open_incidents if inc.severity == "Medium")
    blocked_count = db.query(BlockedIP).count()

    if critical_open > 0:
        threat_level = "Critical"
    elif high_open > 0:
        threat_level = "High"
    elif medium_open > 0 or len(open_incidents) > 0:
        threat_level = "Elevated"
    else:
        threat_level = "Normal"

    geo_incidents = [
        {
            "id": inc.id,
            "source_ip": inc.source_ip,
            "attack_type": inc.attack_type,
            "severity": inc.severity,
            "status": inc.status,
            "country": inc.country,
            "latitude": inc.latitude,
            "longitude": inc.longitude,
            "event_count": inc.event_count,
        }
        for inc in db.query(Incident)
        .filter(Incident.latitude.isnot(None), Incident.longitude.isnot(None))
        .order_by(Incident.last_seen.desc())
        .limit(50)
        .all()
    ]

    return {
        "events_per_minute": float(events_last_min),
        "total_events_24h": total_events,
        "total_attacks_24h": len(attack_events),
        "open_incidents": len(open_incidents),
        "critical_open_incidents": critical_open,
        "high_open_incidents": high_open,
        "blocked_ips_count": blocked_count,
        "threat_level": threat_level,
        "attack_breakdown": get_attack_type_breakdown(db, period=period),
        "events_timeline": timeline_buckets,
        "top_attackers": get_top_attackers(db, limit=8, period=period),
        "geo_incidents": geo_incidents,
    }


def list_incidents_summary(
    db: Session,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 10,
) -> List[Dict[str, Any]]:
    """Return compact incident summaries for chatbot inspection."""
    query = db.query(Incident)
    if status:
        query = query.filter(Incident.status == status)
    if severity:
        query = query.filter(Incident.severity == severity)
    rows = (
        query.order_by(Incident.last_seen.desc(), Incident.id.desc())
        .limit(max(1, min(limit, 25)))
        .all()
    )
    return [
        {
            "id": inc.id,
            "source_ip": inc.source_ip,
            "attack_type": inc.attack_type,
            "severity": inc.severity,
            "status": inc.status,
            "event_count": inc.event_count,
            "country": inc.country,
            "last_seen": ensure_utc(inc.last_seen).isoformat(),
            "ml_score": inc.ml_score,
        }
        for inc in rows
    ]


def get_incident_summary(db: Session, incident_id: int) -> Dict[str, Any]:
    """Return detailed incident information for chatbot tool calls."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if inc is None:
        return {"found": False, "error": f"Incident #{incident_id} not found"}
    is_blocked = db.query(BlockedIP).filter(BlockedIP.ip == inc.source_ip).first() is not None
    return {
        "found": True,
        "id": inc.id,
        "source_ip": inc.source_ip,
        "attack_type": inc.attack_type,
        "severity": inc.severity,
        "status": inc.status,
        "event_count": inc.event_count,
        "country": inc.country,
        "first_seen": ensure_utc(inc.first_seen).isoformat(),
        "last_seen": ensure_utc(inc.last_seen).isoformat(),
        "ml_score": inc.ml_score,
        "evidence": inc.evidence,
        "explanation_text": inc.explanation_text,
        "recommended_action": inc.recommended_action,
        "is_ip_blocked": is_blocked,
    }


def get_events_for_ip(db: Session, ip: str, limit: int = 15) -> List[Dict[str, Any]]:
    """Return recent events associated with a specific IP address."""
    rows = (
        db.query(Event)
        .filter(Event.source_ip == ip.strip())
        .order_by(Event.timestamp.desc(), Event.id.desc())
        .limit(max(1, min(limit, 50)))
        .all()
    )
    return [
        {
            "id": ev.id,
            "timestamp": ensure_utc(ev.timestamp).isoformat(),
            "event_type": ev.event_type,
            "method": ev.method,
            "path": ev.path,
            "status_code": ev.status_code,
            "dest_port": ev.dest_port,
            "label": ev.label,
            "blocked": ev.blocked,
        }
        for ev in rows
    ]
