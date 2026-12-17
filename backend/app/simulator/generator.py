"""Deterministic synthetic log generators for normal traffic and 6 attack types."""

import json
import random
from datetime import datetime, timezone
from typing import List, Optional

from app.schemas import NormalizedEvent

SYNTHETIC_USERS: List[str] = [
    "alice", "bob", "charlie", "diana", "ethan", "fatima", "george", "hana",
    "ibrahim", "julia", "kamran", "layla", "mason", "nadia", "omar", "priya",
    "quinn", "rachel", "sana", "tariq", "uma", "victor", "wendy", "xavier",
    "yasmin", "zain", "amna", "bilal", "claire", "danish",
]

# RFC 5737 reserved documentation IP ranges (synthetic only)
NORMAL_IP_POOL: List[str] = [f"192.0.2.{i}" for i in range(10, 40)]
ATTACKER_IP_POOL: List[str] = [f"203.0.113.{i}" for i in range(10, 50)]
DDOS_BOT_IPS: List[str] = [f"198.51.100.{i}" for i in range(100, 120)]

NORMAL_PATHS: List[str] = [
    "/",
    "/dashboard",
    "/api/products",
    "/api/products?category=electronics",
    "/api/profile",
    "/api/orders",
    "/api/search?q=laptop",
    "/api/search?q=keyboard(rgb)",
    "/static/app.js",
    "/static/styles.css",
]

USER_AGENTS: List[str] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605.1",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0",
]

SQLI_PAYLOADS: List[str] = [
    "/api/products?id=1' OR '1'='1",
    "/api/users?name=admin' UNION SELECT username,password FROM users--",
    "/api/search?q=1; DROP TABLE users;--",
    "/api/orders?id=10 OR 1=1--",
    "/login?user=admin'/**/OR/**/1=1#",
    "/api/items?sort=(SELECT CASE WHEN (1=1) THEN id ELSE name END)",
]

XSS_PAYLOADS: List[str] = [
    "/api/search?q=<script>alert(1)</script>",
    "/profile?bio=<img src=x onerror=alert('XSS')>",
    "/comments?text=<svg onload=alert(document.cookie)>",
    "/feedback?msg=<body onload=alert(1)>",
    "/api/search?q=javascript:alert(1)",
    "/profile?name=<iframe src='javascript:alert(1)'></iframe>",
]

PATH_TRAVERSAL_PAYLOADS: List[str] = [
    "/download?file=../../etc/passwd",
    "/static/..%2f..%2f..%2fetc%2fshadow",
    "/api/files?path=../../../etc/hosts",
    "/assets/..\\..\\..\\windows\\win.ini",
    "/view?template=....//....//etc/passwd",
    "/download?doc=%2e%2e%2f%2e%2e%2fconfig.yml",
]

COMMON_PORTS: List[int] = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
    443, 445, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9200,
]


def _make_raw(payload: dict) -> str:
    return json.dumps(payload, default=str)


def generate_normal_event(rng: random.Random) -> NormalizedEvent:
    """Generate a single realistic normal synthetic traffic event."""
    now = datetime.now(timezone.utc)
    ip = rng.choice(NORMAL_IP_POOL)
    user = rng.choice(SYNTHETIC_USERS)
    ua = rng.choice(USER_AGENTS)

    roll = rng.random()
    if roll < 0.025:
        # Occasional legitimate typo / failed login (~2.5%)
        method = "POST"
        path = "/login"
        status_code = 401
        event_type = "failed_login"
        byte_count = 184
    elif roll < 0.06:
        method = "GET"
        path = "/api/nonexistent"
        status_code = 404
        event_type = "http_request"
        byte_count = 152
    elif roll < 0.14:
        method = "POST"
        path = "/api/orders"
        status_code = 201
        event_type = "http_request"
        byte_count = rng.randint(250, 900)
    else:
        method = "GET"
        path = rng.choice(NORMAL_PATHS)
        status_code = 200
        event_type = "http_request"
        byte_count = rng.randint(320, 4800)

    dest_port = 80 if (path.startswith("/static/") or rng.random() < 0.15) else 443

    raw_dict = {
        "timestamp": now.isoformat(),
        "source_ip": ip,
        "username": user,
        "event_type": event_type,
        "method": method,
        "path": path,
        "status_code": status_code,
        "dest_port": dest_port,
        "user_agent": ua,
        "bytes": byte_count,
        "synthetic": True,
    }
    return NormalizedEvent(
        timestamp=now,
        source_ip=ip,
        username=user,
        event_type=event_type,
        method=method,
        path=path,
        status_code=status_code,
        dest_port=dest_port,
        user_agent=ua,
        bytes=byte_count,
        raw=_make_raw(raw_dict),
        label="normal",
    )


def generate_attack_events(
    attack_type: str,
    rng: random.Random,
    count: Optional[int] = None,
) -> List[NormalizedEvent]:
    """Generate a recognizable batch of synthetic events for a given attack type."""
    now = datetime.now(timezone.utc)
    attacker_ip = rng.choice(ATTACKER_IP_POOL)
    events: List[NormalizedEvent] = []

    if attack_type == "brute_force":
        n = count or 15
        targets = ["admin", "root", "alice", "operator", "ubuntu"]
        for i in range(n):
            target_user = targets[i % len(targets)]
            use_ssh = i % 3 == 0
            event_type = "ssh_failed_login" if use_ssh else "failed_login"
            method = "SSH" if use_ssh else "POST"
            path = "/ssh/auth" if use_ssh else "/login"
            dest_port = 22 if use_ssh else 443
            raw = _make_raw(
                {
                    "timestamp": now.isoformat(),
                    "source_ip": attacker_ip,
                    "username": target_user,
                    "event_type": event_type,
                    "method": method,
                    "path": path,
                    "status_code": 401,
                    "dest_port": dest_port,
                    "synthetic": True,
                }
            )
            events.append(
                NormalizedEvent(
                    timestamp=now,
                    source_ip=attacker_ip,
                    username=target_user,
                    event_type=event_type,
                    method=method,
                    path=path,
                    status_code=401,
                    dest_port=dest_port,
                    user_agent="Hydra-Synthetic/1.0",
                    bytes=180,
                    raw=raw,
                    label="normal",
                )
            )
        return events

    if attack_type == "sql_injection":
        n = count or 6
        for i in range(n):
            payload = SQLI_PAYLOADS[i % len(SQLI_PAYLOADS)]
            raw = _make_raw(
                {
                    "timestamp": now.isoformat(),
                    "source_ip": attacker_ip,
                    "event_type": "http_request",
                    "method": "GET",
                    "path": payload,
                    "status_code": 500,
                    "dest_port": 443,
                    "synthetic": True,
                }
            )
            events.append(
                NormalizedEvent(
                    timestamp=now,
                    source_ip=attacker_ip,
                    username=None,
                    event_type="http_request",
                    method="GET",
                    path=payload,
                    status_code=500,
                    dest_port=443,
                    user_agent="sqlmap-synthetic/1.7",
                    bytes=512,
                    raw=raw,
                    label="normal",
                )
            )
        return events

    if attack_type == "port_scan":
        n = count or 20
        ports = list(COMMON_PORTS)
        rng.shuffle(ports)
        for i in range(n):
            port = ports[i] if i < len(ports) else 10000 + i
            raw = _make_raw(
                {
                    "timestamp": now.isoformat(),
                    "source_ip": attacker_ip,
                    "event_type": "port_probe",
                    "method": "TCP",
                    "path": f"port://{port}",
                    "status_code": 403,
                    "dest_port": port,
                    "synthetic": True,
                }
            )
            events.append(
                NormalizedEvent(
                    timestamp=now,
                    source_ip=attacker_ip,
                    username=None,
                    event_type="port_probe",
                    method="TCP",
                    path=f"port://{port}",
                    status_code=403,
                    dest_port=port,
                    user_agent="nmap-synthetic/7.9",
                    bytes=64,
                    raw=raw,
                    label="normal",
                )
            )
        return events

    if attack_type == "xss":
        n = count or 6
        for i in range(n):
            payload = XSS_PAYLOADS[i % len(XSS_PAYLOADS)]
            raw = _make_raw(
                {
                    "timestamp": now.isoformat(),
                    "source_ip": attacker_ip,
                    "event_type": "http_request",
                    "method": "GET",
                    "path": payload,
                    "status_code": 400,
                    "dest_port": 443,
                    "synthetic": True,
                }
            )
            events.append(
                NormalizedEvent(
                    timestamp=now,
                    source_ip=attacker_ip,
                    username=None,
                    event_type="http_request",
                    method="GET",
                    path=payload,
                    status_code=400,
                    dest_port=443,
                    user_agent="Mozilla/5.0 (XSS-Test-Synthetic)",
                    bytes=320,
                    raw=raw,
                    label="normal",
                )
            )
        return events

    if attack_type == "path_traversal":
        n = count or 6
        for i in range(n):
            payload = PATH_TRAVERSAL_PAYLOADS[i % len(PATH_TRAVERSAL_PAYLOADS)]
            raw = _make_raw(
                {
                    "timestamp": now.isoformat(),
                    "source_ip": attacker_ip,
                    "event_type": "http_request",
                    "method": "GET",
                    "path": payload,
                    "status_code": 403,
                    "dest_port": 443,
                    "synthetic": True,
                }
            )
            events.append(
                NormalizedEvent(
                    timestamp=now,
                    source_ip=attacker_ip,
                    username=None,
                    event_type="http_request",
                    method="GET",
                    path=payload,
                    status_code=403,
                    dest_port=443,
                    user_agent="curl-synthetic/8.5",
                    bytes=240,
                    raw=raw,
                    label="normal",
                )
            )
        return events

    if attack_type == "ddos":
        n = count or 45
        target_path = "/api/search?q=stress_test"
        for i in range(n):
            bot_ip = DDOS_BOT_IPS[i % len(DDOS_BOT_IPS)]
            raw = _make_raw(
                {
                    "timestamp": now.isoformat(),
                    "source_ip": bot_ip,
                    "event_type": "http_request",
                    "method": "GET",
                    "path": target_path,
                    "status_code": 503 if i % 2 == 0 else 200,
                    "dest_port": 443,
                    "synthetic": True,
                }
            )
            events.append(
                NormalizedEvent(
                    timestamp=now,
                    source_ip=bot_ip,
                    username=None,
                    event_type="http_request",
                    method="GET",
                    path=target_path,
                    status_code=503 if i % 2 == 0 else 200,
                    dest_port=443,
                    user_agent="DDoS-Flood-Synthetic/1.0",
                    bytes=128,
                    raw=raw,
                    label="normal",
                )
            )
        return events

    raise ValueError(f"Unsupported attack simulation type: {attack_type}")
