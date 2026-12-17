"""Independent rule-based attack detectors using sliding windows and regex signatures."""

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Set, Tuple

from sqlalchemy.orm import Session

from app.config import settings
from app.db import ensure_utc
from app.models import Event


@dataclass
class RuleDetection:
    """Structured output returned by each rule-based detector."""

    attack_type: str
    source_ip: str
    confidence: float
    evidence: str
    event_ids: List[int]


_SQLI_PATTERNS = [
    re.compile(r"\bUNION\s+(?:ALL\s+)?SELECT\b", re.IGNORECASE),
    re.compile(r"['\"`]\s*(?:OR|AND)\s+['\"`]?\d+['\"`]?\s*=\s*['\"`]?\d+", re.IGNORECASE),
    re.compile(r"\bOR\s+1\s*=\s*1\b", re.IGNORECASE),
    re.compile(r";\s*(?:DROP|DELETE|UPDATE|INSERT|ALTER)\s+(?:TABLE|DATABASE|INTO)\b", re.IGNORECASE),
    re.compile(r"/\*\*?/(?:OR|AND|UNION|SELECT)/\*\*?/", re.IGNORECASE),
    re.compile(r"\bSELECT\s+CASE\s+WHEN\b", re.IGNORECASE),
    re.compile(r"(?:--|#|/\*)\s*$"),
]

_XSS_PATTERNS = [
    re.compile(r"<\s*script\b", re.IGNORECASE),
    re.compile(r"\bon(?:error|load|click|mouseover|focus)\s*=", re.IGNORECASE),
    re.compile(r"<\s*(?:svg|iframe|img|body)\b[^>]*\b(?:on\w+\s*=|javascript:)", re.IGNORECASE),
    re.compile(r"javascript\s*:", re.IGNORECASE),
]

_PATH_TRAVERSAL_PATTERNS = [
    re.compile(r"(?:\.\./|\.\.\\){2,}"),
    re.compile(r"(?:%2e%2e%2f|%2e%2e/|%2e%2e\\|\.\.%2f|\.\.%5c){2,}", re.IGNORECASE),
    re.compile(r"/etc/(?:passwd|shadow|hosts)\b", re.IGNORECASE),
    re.compile(r"windows\\win\.ini\b", re.IGNORECASE),
]


def is_failed_login(event: Event) -> bool:
    """Return True if an event represents a failed authentication attempt."""
    if event.event_type in ("failed_login", "ssh_failed_login"):
        return True
    if event.status_code == 401 and event.path and "login" in event.path.lower():
        return True
    return False


def _match_any(text: str, patterns: List[re.Pattern]) -> bool:
    return any(p.search(text) for p in patterns)


def detect_brute_force(db: Session, new_events: List[Event]) -> List[RuleDetection]:
    """Detect >= threshold failed logins from the same IP within a sliding window."""
    candidate_ips = {ev.source_ip for ev in new_events if is_failed_login(ev)}
    if not candidate_ips:
        return []

    detections: List[RuleDetection] = []
    window_delta = timedelta(seconds=settings.BRUTE_FORCE_WINDOW_SEC)

    for ip in sorted(candidate_ips):
        ip_new = [ev for ev in new_events if ev.source_ip == ip and is_failed_login(ev)]
        latest_ts = max(ensure_utc(ev.timestamp) for ev in ip_new)
        window_start = latest_ts - window_delta

        window_events = (
            db.query(Event)
            .filter(
                Event.source_ip == ip,
                Event.timestamp >= window_start,
                Event.timestamp <= latest_ts,
            )
            .all()
        )
        failed_in_window = [ev for ev in window_events if is_failed_login(ev)]
        count = len(failed_in_window)
        if count >= settings.BRUTE_FORCE_THRESHOLD:
            confidence = min(0.99, 0.70 + 0.02 * (count - settings.BRUTE_FORCE_THRESHOLD))
            detections.append(
                RuleDetection(
                    attack_type="brute_force",
                    source_ip=ip,
                    confidence=round(confidence, 3),
                    evidence=(
                        f"{count} failed login attempts from {ip} within "
                        f"{settings.BRUTE_FORCE_WINDOW_SEC}s (threshold={settings.BRUTE_FORCE_THRESHOLD})"
                    ),
                    event_ids=[ev.id for ev in failed_in_window],
                )
            )
    return detections


def detect_port_scan(db: Session, new_events: List[Event]) -> List[RuleDetection]:
    """Detect >= threshold distinct destination ports from one IP within a sliding window."""
    candidate_ips = {ev.source_ip for ev in new_events if ev.dest_port is not None}
    if not candidate_ips:
        return []

    detections: List[RuleDetection] = []
    window_delta = timedelta(seconds=settings.PORT_SCAN_WINDOW_SEC)

    for ip in sorted(candidate_ips):
        ip_new = [ev for ev in new_events if ev.source_ip == ip and ev.dest_port is not None]
        if not ip_new:
            continue
        # Quick heuristic check: skip querying if only normal port 80/443 traffic exists in batch
        # unless there are non-web ports or multiple ports in this batch/window
        latest_ts = max(ensure_utc(ev.timestamp) for ev in ip_new)
        window_start = latest_ts - window_delta

        window_events = (
            db.query(Event)
            .filter(
                Event.source_ip == ip,
                Event.dest_port.isnot(None),
                Event.timestamp >= window_start,
                Event.timestamp <= latest_ts,
            )
            .all()
        )
        distinct_ports: Set[int] = {
            ev.dest_port for ev in window_events if ev.dest_port is not None
        }
        if len(distinct_ports) >= settings.PORT_SCAN_THRESHOLD:
            sample_ports = sorted(distinct_ports)[:10]
            confidence = min(
                0.99, 0.75 + 0.015 * (len(distinct_ports) - settings.PORT_SCAN_THRESHOLD)
            )
            detections.append(
                RuleDetection(
                    attack_type="port_scan",
                    source_ip=ip,
                    confidence=round(confidence, 3),
                    evidence=(
                        f"Probed {len(distinct_ports)} distinct ports from {ip} within "
                        f"{settings.PORT_SCAN_WINDOW_SEC}s (sample={sample_ports})"
                    ),
                    event_ids=[ev.id for ev in window_events],
                )
            )
    return detections


def _detect_payload_attack(
    new_events: List[Event],
    attack_type: str,
    patterns: List[re.Pattern],
    base_confidence: float,
    label_desc: str,
) -> List[RuleDetection]:
    """Shared detector for signature-based payload attacks grouped by source IP."""
    matches_by_ip: Dict[str, List[Event]] = {}
    for ev in new_events:
        target = ev.path or ""
        if target and _match_any(target, patterns):
            matches_by_ip.setdefault(ev.source_ip, []).append(ev)

    detections: List[RuleDetection] = []
    for ip, matched_events in sorted(matches_by_ip.items()):
        sample_path = (matched_events[0].path or "")[:120]
        confidence = min(0.99, base_confidence + 0.03 * max(0, len(matched_events) - 1))
        detections.append(
            RuleDetection(
                attack_type=attack_type,
                source_ip=ip,
                confidence=round(confidence, 3),
                evidence=(
                    f"{len(matched_events)} {label_desc} payload(s) from {ip}; "
                    f"sample path: {sample_path}"
                ),
                event_ids=[ev.id for ev in matched_events],
            )
        )
    return detections


def detect_sql_injection(new_events: List[Event]) -> List[RuleDetection]:
    """Detect SQL injection patterns in request paths and query strings."""
    return _detect_payload_attack(
        new_events,
        attack_type="sql_injection",
        patterns=_SQLI_PATTERNS,
        base_confidence=0.88,
        label_desc="SQL injection",
    )


def detect_xss(new_events: List[Event]) -> List[RuleDetection]:
    """Detect Cross-Site Scripting (XSS) payloads in request paths and query strings."""
    return _detect_payload_attack(
        new_events,
        attack_type="xss",
        patterns=_XSS_PATTERNS,
        base_confidence=0.86,
        label_desc="XSS",
    )


def detect_path_traversal(new_events: List[Event]) -> List[RuleDetection]:
    """Detect directory/path traversal sequences in request paths."""
    return _detect_payload_attack(
        new_events,
        attack_type="path_traversal",
        patterns=_PATH_TRAVERSAL_PATTERNS,
        base_confidence=0.87,
        label_desc="path traversal",
    )


def detect_ddos(db: Session, new_events: List[Event]) -> List[RuleDetection]:
    """Detect unusually high request rates across multiple IPs targeting the same path."""
    path_timestamps: Dict[str, List[datetime]] = {}
    for ev in new_events:
        if ev.path:
            path_timestamps.setdefault(ev.path, []).append(ensure_utc(ev.timestamp))

    if not path_timestamps:
        return []

    detections: List[RuleDetection] = []
    window_delta = timedelta(seconds=settings.DDOS_WINDOW_SEC)

    for target_path, ts_list in sorted(path_timestamps.items()):
        latest_ts = max(ts_list)
        window_start = latest_ts - window_delta

        window_events = (
            db.query(Event)
            .filter(
                Event.path == target_path,
                Event.timestamp >= window_start,
                Event.timestamp <= latest_ts,
            )
            .all()
        )
        unique_ips = {ev.source_ip for ev in window_events}
        if (
            len(window_events) >= settings.DDOS_MIN_EVENTS
            and len(unique_ips) >= settings.DDOS_MIN_UNIQUE_IPS
        ):
            confidence = min(
                0.98,
                0.78 + 0.005 * (len(window_events) - settings.DDOS_MIN_EVENTS),
            )
            sample_ips = sorted(unique_ips)[:5]
            detections.append(
                RuleDetection(
                    attack_type="ddos",
                    source_ip="distributed",
                    confidence=round(confidence, 3),
                    evidence=(
                        f"{len(window_events)} requests from {len(unique_ips)} unique IPs "
                        f"targeting '{target_path}' within {settings.DDOS_WINDOW_SEC}s "
                        f"(sample IPs: {sample_ips})"
                    ),
                    event_ids=[ev.id for ev in window_events],
                )
            )
    return detections


def run_rule_detectors(db: Session, new_events: List[Event]) -> List[RuleDetection]:
    """Run all 6 independent rule detectors against unprocessed events."""
    if not new_events:
        return []
    detections: List[RuleDetection] = []
    detections.extend(detect_brute_force(db, new_events))
    detections.extend(detect_sql_injection(new_events))
    detections.extend(detect_port_scan(db, new_events))
    detections.extend(detect_xss(new_events))
    detections.extend(detect_path_traversal(new_events))
    detections.extend(detect_ddos(db, new_events))
    return detections
