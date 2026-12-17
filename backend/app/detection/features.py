"""Feature extraction over 60-second per-IP sliding windows for IsolationForest."""

from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Union

import pandas as pd
from sqlalchemy.orm import Session

from app.db import ensure_utc
from app.detection.rules import is_failed_login
from app.models import Event
from app.schemas import NormalizedEvent

FEATURE_COLUMNS: List[str] = [
    "requests_per_minute",
    "failed_login_ratio",
    "distinct_paths",
    "distinct_ports",
    "http_error_ratio",
    "avg_interval_sec",
    "suspicious_char_ratio",
]

_SUSPICIOUS_CHARS = set("'\"<>();\\#`")


def _count_suspicious_chars(path: str) -> int:
    if not path:
        return 0
    count = sum(1 for ch in path if ch in _SUSPICIOUS_CHARS)
    count += 2 * path.count("..")
    count += 2 * path.lower().count("%2e")
    return count


def _is_failed_login_like(ev: Union[Event, NormalizedEvent]) -> bool:
    if isinstance(ev, Event):
        return is_failed_login(ev)
    if ev.event_type in ("failed_login", "ssh_failed_login"):
        return True
    return bool(ev.status_code == 401 and ev.path and "login" in ev.path.lower())


def extract_features_from_events(window_events: Iterable[Union[Event, NormalizedEvent]]) -> Dict[str, float]:
    """Compute the 7 behavioral features from a single IP's 60-second event window."""
    events = list(window_events)
    total = len(events)
    if total == 0:
        return {col: 0.0 for col in FEATURE_COLUMNS}

    failed_count = sum(1 for ev in events if _is_failed_login_like(ev))
    error_count = sum(
        1 for ev in events if ev.status_code is not None and ev.status_code >= 400
    )
    distinct_paths = len({ev.path or "" for ev in events})
    distinct_ports = len({ev.dest_port for ev in events if ev.dest_port is not None})

    timestamps = sorted(ensure_utc(ev.timestamp) for ev in events)
    if total > 1:
        deltas = [
            (timestamps[i + 1] - timestamps[i]).total_seconds()
            for i in range(total - 1)
        ]
        avg_interval = sum(deltas) / len(deltas)
    else:
        avg_interval = 60.0

    total_chars = sum(len(ev.path or "") for ev in events)
    suspicious_chars = sum(_count_suspicious_chars(ev.path or "") for ev in events)
    suspicious_ratio = (suspicious_chars / total_chars) if total_chars > 0 else 0.0

    return {
        "requests_per_minute": float(total),
        "failed_login_ratio": float(failed_count / total),
        "distinct_paths": float(distinct_paths),
        "distinct_ports": float(distinct_ports),
        "http_error_ratio": float(error_count / total),
        "avg_interval_sec": float(avg_interval),
        "suspicious_char_ratio": float(suspicious_ratio),
    }


def extract_ip_window_features(
    db: Session,
    source_ip: str,
    reference_time: datetime,
    window_seconds: int = 60,
) -> Dict[str, float]:
    """Query a 60-second window for `source_ip` and return its feature dictionary."""
    end_ts = ensure_utc(reference_time)
    start_ts = end_ts - timedelta(seconds=window_seconds)
    window_events = (
        db.query(Event)
        .filter(
            Event.source_ip == source_ip,
            Event.timestamp >= start_ts,
            Event.timestamp <= end_ts,
        )
        .all()
    )
    return extract_features_from_events(window_events)


def features_to_dataframe(feature_rows: List[Dict[str, float]]) -> pd.DataFrame:
    """Convert feature dictionaries into a column-aligned Pandas DataFrame."""
    return pd.DataFrame(feature_rows, columns=FEATURE_COLUMNS)
