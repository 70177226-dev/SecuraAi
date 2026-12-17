"""Log parser normalizing JSON, Nginx access logs, and SSH failed-login logs."""

import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Union

from app.config import settings
from app.schemas import NormalizedEvent

# Example Nginx combined access log:
# 198.51.100.12 - alice [17/Dec/2026:12:00:00 +0000] "GET /login HTTP/1.1" 200 512 "-" "Mozilla/5.0"
_NGINX_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+?)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

# Example SSH failed-login message:
# Dec 17 12:00:01 server sshd[1234]: Failed password for invalid user admin from 203.0.113.45 port 54321 ssh2
# Dec 17 12:00:01 server sshd[1234]: Failed password for root from 203.0.113.45 port 2222 ssh2
_SSH_FAILED_PATTERN = re.compile(
    r'^(?:(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+)?'
    r'Failed\s+(?:password|publickey)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+'
    r'from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)',
    re.IGNORECASE,
)


def _validate_ip(ip_value: str) -> str:
    try:
        ipaddress.ip_address(ip_value.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid source IP address: {ip_value!r}") from exc
    return ip_value.strip()


def _parse_timestamp(value: Any) -> datetime:
    if value is None or value == "":
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(float(value), tz=timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        for fmt in (
            None,
            "%d/%b/%Y:%H:%M:%S %z",
            "%d/%b/%Y:%H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
        ):
            try:
                if fmt is None:
                    dt = datetime.fromisoformat(text)
                else:
                    dt = datetime.strptime(text, fmt)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                continue
        # Syslog timestamp without year: "Dec 17 12:00:01"
        try:
            now = datetime.now(timezone.utc)
            dt = datetime.strptime(f"{now.year} {text}", "%Y %b %d %H:%M:%S")
            return dt.replace(tzinfo=timezone.utc)
        except ValueError as exc:
            raise ValueError(f"Unrecognized timestamp format: {value!r}") from exc
    raise ValueError(f"Unsupported timestamp type: {type(value).__name__}")


def _to_int(value: Any, field_name: str) -> int:
    """Strictly convert a JSON scalar to int, rejecting booleans and non-scalars."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError(f"Invalid integer value for '{field_name}'")
    if isinstance(value, float) and not value.is_integer():
        raise ValueError(f"Invalid integer value for '{field_name}'")
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid integer value for '{field_name}'") from exc


def _parse_json_dict(data: Dict[str, Any], raw_str: str) -> NormalizedEvent:
    source_ip = (
        data.get("source_ip")
        or data.get("ip")
        or data.get("client_ip")
        or data.get("remote_addr")
    )
    if not source_ip or not isinstance(source_ip, str):
        raise ValueError("JSON log missing required 'source_ip' (or 'ip') field")
    source_ip = _validate_ip(source_ip)

    timestamp = _parse_timestamp(data.get("timestamp") or data.get("ts") or data.get("time"))
    status_raw = data.get("status_code") if "status_code" in data else data.get("status")
    status_code = _to_int(status_raw, "status_code") if status_raw is not None else None
    port_raw = data.get("dest_port") if "dest_port" in data else data.get("port")
    dest_port = _to_int(port_raw, "dest_port") if port_raw is not None else 80
    bytes_raw = data.get("bytes")
    byte_count = _to_int(bytes_raw, "bytes") if bytes_raw is not None else None

    method = data.get("method")
    if method is not None:
        method = str(method).upper()[:16]

    path = data.get("path") or data.get("url")
    if path is not None:
        path = str(path)

    username = data.get("username") or data.get("user")
    if username in ("-", ""):
        username = None

    event_type = data.get("event_type")
    if not event_type:
        if status_code in (401, 403) and path and "login" in path.lower():
            event_type = "failed_login"
        elif dest_port == 22:
            event_type = "ssh_event"
        else:
            event_type = "http_request"

    return NormalizedEvent(
        timestamp=timestamp,
        source_ip=source_ip,
        username=str(username)[:128] if username is not None else None,
        event_type=str(event_type)[:64],
        method=method,
        path=path,
        status_code=status_code,
        dest_port=dest_port,
        user_agent=str(data.get("user_agent") or data.get("ua")) if (data.get("user_agent") or data.get("ua")) else None,
        bytes=byte_count,
        raw=raw_str,
        label=str(data.get("label") or "normal")[:64],
    )


def _parse_nginx_line(line: str) -> Optional[NormalizedEvent]:
    match = _NGINX_PATTERN.match(line)
    if not match:
        return None
    groups = match.groupdict()
    source_ip = _validate_ip(groups["ip"])
    timestamp = _parse_timestamp(groups["time"])
    user = None if groups["user"] == "-" else groups["user"]
    status_code = int(groups["status"])
    byte_count = 0 if groups["bytes"] == "-" else int(groups["bytes"])
    path = groups["path"]
    method = groups["method"].upper()
    event_type = "http_request"
    if status_code == 401 or (status_code in (401, 403) and "login" in path.lower()):
        event_type = "failed_login"

    return NormalizedEvent(
        timestamp=timestamp,
        source_ip=source_ip,
        username=user,
        event_type=event_type,
        method=method,
        path=path,
        status_code=status_code,
        dest_port=80,
        user_agent=groups.get("ua") or None,
        bytes=byte_count,
        raw=line,
        label="normal",
    )


def _parse_ssh_line(line: str) -> Optional[NormalizedEvent]:
    match = _SSH_FAILED_PATTERN.match(line)
    if not match:
        return None
    groups = match.groupdict()
    source_ip = _validate_ip(groups["ip"])
    timestamp = _parse_timestamp(groups.get("ts"))
    return NormalizedEvent(
        timestamp=timestamp,
        source_ip=source_ip,
        username=groups["user"],
        event_type="ssh_failed_login",
        method="SSH",
        path="/ssh/auth",
        status_code=401,
        dest_port=22,
        user_agent="OpenSSH",
        bytes=0,
        raw=line,
        label="normal",
    )


def parse_log(raw: Union[str, Dict[str, Any]]) -> NormalizedEvent:
    """Parse a JSON, Nginx access, or SSH failed-login log into NormalizedEvent."""
    if isinstance(raw, dict):
        raw_str = json.dumps(raw, default=str)
        if len(raw_str) > settings.MAX_RAW_LOG_LENGTH:
            raise ValueError("Log payload exceeds maximum allowed size")
        return _parse_json_dict(raw, raw_str)

    if not isinstance(raw, str):
        raise ValueError("Log entry must be a string or JSON object")

    text = raw.strip()
    if not text:
        raise ValueError("Empty log entry")
    if len(text) > settings.MAX_RAW_LOG_LENGTH:
        raise ValueError("Log line exceeds maximum allowed length")

    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed JSON log: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON log must be an object")
        return _parse_json_dict(parsed, text)

    nginx_event = _parse_nginx_line(text)
    if nginx_event is not None:
        return nginx_event

    ssh_event = _parse_ssh_line(text)
    if ssh_event is not None:
        return ssh_event

    raise ValueError("Unrecognized log format (expected JSON, Nginx access, or SSH failed-login)")
