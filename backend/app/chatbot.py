"""AI Security Chatbot with DB-backed tools, confirmation flow, rate limit, and fallback."""

import ipaddress
import logging
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional

from sqlalchemy.orm import Session

from app.analytics import (
    get_attack_type_breakdown,
    get_events_for_ip,
    get_incident_summary,
    get_stats_summary,
    get_top_attackers,
    list_incidents_summary,
)
from app.config import settings
from app.incidents import block_ip
from app.llm import ask_llm
from app.models import Incident, User
from app.schemas import ChatMessageIn, ChatResponse, PendingBlockAction

logger = logging.getLogger(__name__)

# Per-user sliding window rate limiter and short-lived pending block confirmation store
_RATE_LOCK = threading.Lock()
_USER_TIMESTAMPS: Dict[str, Deque[float]] = defaultdict(deque)

_CONFIRM_LOCK = threading.Lock()
_PENDING_CONFIRMATIONS: Dict[str, Dict[str, Any]] = {}
_CONFIRM_TTL_SEC = 300.0


def reset_chatbot_state() -> None:
    """Clear rate limits and pending confirmations (for isolated automated tests)."""
    with _RATE_LOCK:
        _USER_TIMESTAMPS.clear()
    with _CONFIRM_LOCK:
        _PENDING_CONFIRMATIONS.clear()


def check_rate_limit(username: str) -> bool:
    """Return True if user is within CHAT_RATE_LIMIT_PER_MIN, False otherwise."""
    now = time.monotonic()
    cutoff = now - 60.0
    limit = max(1, settings.CHAT_RATE_LIMIT_PER_MIN)
    with _RATE_LOCK:
        bucket = _USER_TIMESTAMPS[username]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            return False
        bucket.append(now)
        return True


def _create_pending_block(username: str, ip: str, reason: str) -> PendingBlockAction:
    """Create a one-time confirmation token; never blocks the IP immediately."""
    clean_ip = ip.strip()
    ipaddress.ip_address(clean_ip)
    token = secrets.token_urlsafe(24)
    now = time.monotonic()

    with _CONFIRM_LOCK:
        # Prune expired tokens
        expired = [
            k for k, v in _PENDING_CONFIRMATIONS.items() if now - v["created_at"] > _CONFIRM_TTL_SEC
        ]
        for k in expired:
            _PENDING_CONFIRMATIONS.pop(k, None)

        _PENDING_CONFIRMATIONS[token] = {
            "username": username,
            "ip": clean_ip,
            "reason": reason.strip() or "Requested via SecuraAI Chatbot",
            "created_at": now,
        }

    return PendingBlockAction(
        ip=clean_ip,
        reason=reason.strip() or "Requested via SecuraAI Chatbot",
        confirmation_token=token,
        requires_admin=True,
    )


def consume_pending_block(
    db: Session, current_user: User, confirmation_token: str, confirm: bool
) -> Dict[str, Any]:
    """Verify user identity, admin role, and confirmation token before calling block_ip()."""
    if current_user.role != "admin":
        raise PermissionError("Administrator privileges required to confirm IP blocking")

    with _CONFIRM_LOCK:
        entry = _PENDING_CONFIRMATIONS.pop(confirmation_token, None)

    if entry is None:
        raise KeyError("Confirmation token not found or expired")
    if time.monotonic() - entry["created_at"] > _CONFIRM_TTL_SEC:
        raise KeyError("Confirmation token expired")
    if entry["username"] != current_user.username:
        raise PermissionError("Confirmation token belongs to another user")

    if not confirm:
        return {"status": "cancelled", "message": f"Block request for {entry['ip']} cancelled."}

    inc = (
        db.query(Incident)
        .filter(Incident.source_ip == entry["ip"], Incident.status == "open")
        .order_by(Incident.last_seen.desc())
        .first()
    )
    blocked = block_ip(
        db=db,
        ip=entry["ip"],
        reason=entry["reason"],
        blocked_by=current_user.username,
        incident_id=inc.id if inc else None,
    )
    return {
        "status": "blocked",
        "message": f"Simulated block applied to {blocked.ip}.",
        "ip": blocked.ip,
        "reason": blocked.reason,
    }


CHATBOT_TOOLS: List[Dict[str, Any]] = [
    {
        "type": "function",
        "name": "get_stats",
        "description": "Retrieve live SOC statistics from the database for a time period (1h, 6h, 24h, 7d).",
        "parameters": {
            "type": "object",
            "properties": {
                "period": {"type": "string", "enum": ["1h", "6h", "24h", "7d"]},
            },
            "required": ["period"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "top_attackers",
        "description": "List top attacking source IPs ranked by detected attack event count.",
        "parameters": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["limit"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "list_incidents",
        "description": "List security incidents filtered optionally by status and severity.",
        "parameters": {
            "type": "object",
            "properties": {
                "status": {"type": ["string", "null"], "enum": ["open", "mitigated", "resolved", None]},
                "severity": {"type": ["string", "null"], "enum": ["Low", "Medium", "High", "Critical", None]},
                "limit": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["status", "severity", "limit"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "get_incident",
        "description": "Fetch full details and explanation for a specific incident ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "minimum": 1},
            },
            "required": ["id"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "events_for_ip",
        "description": "Fetch recent events recorded for a given source IP address.",
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {"type": "string"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50},
            },
            "required": ["ip", "limit"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "attack_type_breakdown",
        "description": "Get counts of detected attacks grouped by attack type over a period.",
        "parameters": {
            "type": "object",
            "properties": {
                "period": {"type": "string", "enum": ["1h", "6h", "24h", "7d"]},
            },
            "required": ["period"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "request_block_ip",
        "description": (
            "Stage a simulated IP block request that REQUIRES explicit user confirmation before executing. "
            "Never claims the IP is already blocked."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ip": {"type": "string"},
                "reason": {"type": "string"},
            },
            "required": ["ip", "reason"],
            "additionalProperties": False,
        },
    },
]


def _detect_roman_urdu(text: str) -> bool:
    lower = text.lower()
    markers = ("abhi", "kya", "hua", "kitne", "kaunsa", "batao", "karo", "dikhao", "urdu", "masla")
    return any(re.search(rf"\b{m}\b", lower) for m in markers)


def _fallback_chat_response(
    db: Session,
    current_user: User,
    user_message: str,
) -> ChatResponse:
    """Deterministic tool-backed fallback when OpenAI is unavailable or unconfigured."""
    text = user_message.strip()
    lower = text.lower()
    urdu = _detect_roman_urdu(text)
    tools_called: List[str] = []
    pending_action: Optional[PendingBlockAction] = None

    # 1. Block IP request intent
    if "block" in lower:
        if current_user.role != "admin":
            tools_called.append("request_block_ip")
            reply = (
                "Sirf administrator IP block kar sakte hain. Aap ke account ke paas block permission nahi hai."
                if urdu
                else "Only administrators can block IPs. Your account has read-only analyst permissions."
            )
            return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
        target_ip: Optional[str] = ip_match.group(0) if ip_match else None
        reason = "Requested via SecuraAI Chatbot"

        if target_ip is None:
            tools_called.append("top_attackers")
            attackers = get_top_attackers(db, limit=1)
            if attackers:
                target_ip = attackers[0]["source_ip"]
                reason = f"Top attacker ({attackers[0]['top_attack_type']}, {attackers[0]['attack_count']} attacks)"

        if not target_ip:
            reply = (
                "Koi attacker IP nahi mila jisay block kiya ja sake."
                if urdu
                else "No attacker IP was found in the database to stage a block request."
            )
            return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

        tools_called.append("request_block_ip")
        try:
            pending_action = _create_pending_block(current_user.username, target_ip, reason)
        except ValueError:
            return ChatResponse(
                reply=f"'{target_ip}' is not a valid single IP address to block.",
                used_llm=False,
                tools_called=tools_called,
            )

        reply = (
            f"IP {target_ip} ko simulated block karne ke liye aap ki confirmation zaroori hai. "
            f"Wajah: {reason}. Barah-e-karam neechay Confirm button dabayein."
            if urdu
            else f"Confirmation required before applying a simulated block to {target_ip} (Reason: {reason}). "
                 f"Please confirm below to proceed."
        )
        return ChatResponse(
            reply=reply,
            used_llm=False,
            tools_called=tools_called,
            pending_action=pending_action,
        )

    # 2. Specific incident explanation: "incident 3" or "incident #3"
    inc_match = re.search(r"\bincident\s*#?\s*(\d+)\b", lower)
    if inc_match:
        inc_id = int(inc_match.group(1))
        tools_called.append("get_incident")
        detail = get_incident_summary(db, inc_id)
        if not detail.get("found"):
            reply = (
                f"Incident #{inc_id} database mein nahi mila."
                if urdu
                else f"Incident #{inc_id} was not found in the database."
            )
        else:
            reply = (
                f"Incident #{detail['id']}: {detail['attack_type']} from {detail['source_ip']} "
                f"({detail['country']}), Severity: {detail['severity']}, Status: {detail['status']}, "
                f"Events: {detail['event_count']}. Evidence: {detail.get('evidence') or 'N/A'}"
            )
        return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

    # 3. Events for a specific IP
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    if ip_match:
        ip_addr = ip_match.group(0)
        tools_called.append("events_for_ip")
        evs = get_events_for_ip(db, ip_addr, limit=10)
        if not evs:
            reply = f"No events recorded for IP {ip_addr}."
        else:
            labels = ", ".join(sorted({e["label"] for e in evs}))
            reply = f"Found {len(evs)} recent event(s) for {ip_addr} (labels: {labels}). Latest path: {evs[0].get('path') or 'N/A'}."
        return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

    # 4. Top attacker
    if "most" in lower or "top" in lower or "attacker" in lower:
        tools_called.append("top_attackers")
        attackers = get_top_attackers(db, limit=5)
        if not attackers:
            reply = (
                "Abhi tak koi attacker IP record nahi hua."
                if urdu
                else "No attack events have been recorded yet."
            )
        else:
            top = attackers[0]
            reply = (
                f"Sab se zyada attack {top['source_ip']} ({top['country']}) se aaye hain: "
                f"{top['attack_count']} events (zyada tar {top['top_attack_type']})."
                if urdu
                else f"Top attacker is {top['source_ip']} ({top['country']}) with {top['attack_count']} attack events "
                     f"(primary type: {top['top_attack_type']}, blocked={top['is_blocked']})."
            )
        return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

    # 5. Attack type breakdown
    if "common" in lower or "breakdown" in lower or "attack type" in lower:
        tools_called.append("attack_type_breakdown")
        breakdown = get_attack_type_breakdown(db, period="24h")
        if not breakdown:
            reply = "No detected attacks in the last 24 hours."
        else:
            summary = ", ".join(f"{b['attack_type']}: {b['count']}" for b in breakdown[:5])
            reply = f"24h attack breakdown — {summary}. Most common: {breakdown[0]['attack_type']}."
        return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

    # 6. Latest / critical incidents
    if "incident" in lower or "critical" in lower or "latest" in lower:
        sev = "Critical" if "critical" in lower else None
        status_f = "open" if "open" in lower else None
        tools_called.append("list_incidents")
        incs = list_incidents_summary(db, status=status_f, severity=sev, limit=5)
        if not incs:
            reply = (
                "Is waqt matching incidents open nahi hain."
                if urdu
                else "No matching incidents were found."
            )
        else:
            lines = [
                f"#{i['id']} {i['attack_type']} ({i['severity']}, {i['status']}) from {i['source_ip']} [{i['event_count']} events]"
                for i in incs
            ]
            reply = f"Found {len(incs)} incident(s): " + "; ".join(lines)
        return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)

    # 7. Default live overview ("Abhi kya hua?" / stats)
    tools_called.append("get_stats")
    stats = get_stats_summary(db, period="24h")
    if urdu:
        reply = (
            f"Abhi system threat level '{stats['threat_level']}' hai. "
            f"Pichle 24 ghanto mein {stats['total_events_24h']} events aur {stats['total_attacks_24h']} attack events record hue, "
            f"{stats['open_incidents']} open incidents hain (Critical: {stats['critical_open_incidents']}), "
            f"aur {stats['blocked_ips_count']} IP(s) simulated block list mein hain."
        )
    else:
        reply = (
            f"Current threat level is {stats['threat_level']}. In the last 24h: {stats['total_events_24h']} total events, "
            f"{stats['total_attacks_24h']} attack events, {stats['open_incidents']} open incidents "
            f"(Critical: {stats['critical_open_incidents']}, High: {stats['high_open_incidents']}), "
            f"and {stats['blocked_ips_count']} simulated blocked IP(s)."
        )
    return ChatResponse(reply=reply, used_llm=False, tools_called=tools_called)


def handle_chat_message(
    db: Session,
    current_user: User,
    message: str,
    history: Optional[List[ChatMessageIn]] = None,
) -> ChatResponse:
    """Process a chatbot message using DB tools + OpenAI Responses API (or fallback)."""
    pending_box: Dict[str, Optional[PendingBlockAction]] = {"action": None}

    def _tool_get_stats(args: Dict[str, Any]) -> Dict[str, Any]:
        return get_stats_summary(db, period=str(args.get("period") or "24h"))

    def _tool_top_attackers(args: Dict[str, Any]) -> List[Dict[str, Any]]:
        limit = int(args.get("limit") or 5)
        return get_top_attackers(db, limit=max(1, min(limit, 20)))

    def _tool_list_incidents(args: Dict[str, Any]) -> List[Dict[str, Any]]:
        return list_incidents_summary(
            db,
            status=args.get("status"),
            severity=args.get("severity"),
            limit=int(args.get("limit") or 10),
        )

    def _tool_get_incident(args: Dict[str, Any]) -> Dict[str, Any]:
        return get_incident_summary(db, incident_id=int(args.get("id") or 0))

    def _tool_events_for_ip(args: Dict[str, Any]) -> List[Dict[str, Any]]:
        return get_events_for_ip(
            db, ip=str(args.get("ip") or ""), limit=int(args.get("limit") or 15)
        )

    def _tool_attack_breakdown(args: Dict[str, Any]) -> List[Dict[str, Any]]:
        return get_attack_type_breakdown(db, period=str(args.get("period") or "24h"))

    def _tool_request_block_ip(args: Dict[str, Any]) -> Dict[str, Any]:
        if current_user.role != "admin":
            return {
                "allowed": False,
                "error": "Permission denied: administrator role is required to block IPs.",
            }
        ip = str(args.get("ip") or "").strip()
        reason = str(args.get("reason") or "Requested via SecuraAI Chatbot").strip()
        try:
            pending = _create_pending_block(current_user.username, ip, reason)
        except ValueError:
            return {"allowed": False, "error": f"Invalid or non-single IP address: {ip}"}
        pending_box["action"] = pending
        return {
            "status": "confirmation_required",
            "ip": pending.ip,
            "reason": pending.reason,
            "message": (
                "Block request staged. Tell the user that explicit confirmation is required "
                "using the confirmation button before any simulated IP block is applied."
            ),
        }

    tool_handlers = {
        "get_stats": _tool_get_stats,
        "top_attackers": _tool_top_attackers,
        "list_incidents": _tool_list_incidents,
        "get_incident": _tool_get_incident,
        "events_for_ip": _tool_events_for_ip,
        "attack_type_breakdown": _tool_attack_breakdown,
        "request_block_ip": _tool_request_block_ip,
    }

    trimmed_history = (history or [])[-settings.CHAT_MAX_HISTORY :]
    llm_messages = [{"role": m.role, "content": m.content} for m in trimmed_history]
    llm_messages.append({"role": "user", "content": message})

    system_prompt = (
        f"You are SecuraAI, a cybersecurity assistant for a mini SOC platform. "
        f"Current authenticated user: '{current_user.username}' (role='{current_user.role}'). "
        "Rules: "
        "1. ALWAYS call backend tools to fetch real database statistics, incidents, or events. Never invent numbers. "
        "2. Never claim an IP was blocked unless confirmed by the user and executed via confirmation. "
        "3. Use request_block_ip only to stage a confirmation request, and respect user role permissions. "
        "4. Respond clearly in English, or in Roman Urdu if the user writes in Roman Urdu."
    )

    llm_res = ask_llm(
        system=system_prompt,
        messages=llm_messages,
        tools=CHATBOT_TOOLS,
        tool_handlers=tool_handlers,
    )

    if llm_res.used_llm and llm_res.text:
        return ChatResponse(
            reply=llm_res.text,
            used_llm=True,
            tools_called=llm_res.tools_called,
            pending_action=pending_box["action"],
        )

    return _fallback_chat_response(db, current_user, message)
