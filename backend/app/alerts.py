"""Optional Telegram and UltraMSG WhatsApp alerting for High/Critical incidents."""

import logging
import threading
import time
from typing import Dict, Optional

import httpx

from app.config import settings
from app.models import Incident

logger = logging.getLogger(__name__)

_WHATSAPP_COOLDOWN_LOCK = threading.Lock()
_WHATSAPP_LAST_SENT: Dict[str, float] = {}


def reset_alert_cooldowns() -> None:
    """Clear in-memory alert cooldown state (for isolated automated tests)."""
    with _WHATSAPP_COOLDOWN_LOCK:
        _WHATSAPP_LAST_SENT.clear()


def is_telegram_configured() -> bool:
    return bool(settings.TELEGRAM_BOT_TOKEN.strip() and settings.TELEGRAM_CHAT_ID.strip())


def is_whatsapp_configured() -> bool:
    return bool(
        settings.ULTRAMSG_INSTANCE_ID.strip()
        and settings.ULTRAMSG_TOKEN.strip()
        and settings.MY_WHATSAPP_TO.strip()
    )


def format_incident_alert(incident: Incident, event_reason: str) -> str:
    """Format a concise Telegram alert message without leaking secrets."""
    return (
        f"[SecuraAI SOC Alert — {event_reason}]\n"
        f"Incident #{incident.id} | Severity: {incident.severity}\n"
        f"Attack: {incident.attack_type}\n"
        f"Source IP: {incident.source_ip} ({incident.country or 'Unknown'})\n"
        f"Events: {incident.event_count} | Status: {incident.status}\n"
        f"Evidence: {(incident.evidence or 'N/A')[:240]}"
    )


def format_whatsapp_alert(incident: Incident) -> str:
    """Format WhatsApp alert body with Incident ID, Attack Type, Source, and Severity."""
    source_desc = (
        f"{incident.source_ip} ({incident.country})"
        if incident.country
        else incident.source_ip
    )
    return (
        "SecuraAI Security Alert\n"
        f"Incident ID: #{incident.id}\n"
        f"Attack Type: {incident.attack_type}\n"
        f"Source: {source_desc}\n"
        f"Severity: {incident.severity}"
    )


def send_telegram_alert(
    incident: Incident,
    event_reason: str = "New High/Critical Incident",
    client: Optional[httpx.Client] = None,
) -> bool:
    """Send a Telegram alert if credentials are configured; safely no-op otherwise."""
    if not is_telegram_configured():
        return False

    token = settings.TELEGRAM_BOT_TOKEN.strip()
    chat_id = settings.TELEGRAM_CHAT_ID.strip()
    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": format_incident_alert(incident, event_reason),
    }

    try:
        if client is not None:
            resp = client.post(url, json=payload, timeout=5.0)
        else:
            with httpx.Client(timeout=5.0) as http_client:
                resp = http_client.post(url, json=payload)

        if resp.status_code >= 400:
            logger.warning(
                "Telegram alert delivery returned HTTP %s for incident #%s",
                resp.status_code,
                incident.id,
            )
            return False
        return True
    except Exception:
        # Never log token or crash incident pipeline when Telegram is unreachable
        logger.warning(
            "Telegram alert delivery failed for incident #%s; continuing normally.",
            incident.id,
        )
        return False


def send_whatsapp_alert(
    incident: Incident,
    client: Optional[httpx.Client] = None,
) -> bool:
    """Send an UltraMSG WhatsApp alert for new High/Critical incidents with 2-min cooldown per attack type."""
    if incident.severity not in ("High", "Critical"):
        return False
    if not is_whatsapp_configured():
        return False

    attack_key = (incident.attack_type or "unknown").strip().lower()
    now = time.monotonic()
    cooldown = max(0, settings.WHATSAPP_COOLDOWN_SEC)

    with _WHATSAPP_COOLDOWN_LOCK:
        last_sent = _WHATSAPP_LAST_SENT.get(attack_key)
        if last_sent is not None and (now - last_sent) < cooldown:
            logger.info(
                "Skipping WhatsApp alert for attack_type='%s' (cooldown active)",
                attack_key,
            )
            return False
        _WHATSAPP_LAST_SENT[attack_key] = now

    instance_id = settings.ULTRAMSG_INSTANCE_ID.strip().lstrip("/")
    token = settings.ULTRAMSG_TOKEN.strip()
    to_number = settings.MY_WHATSAPP_TO.strip()
    url = f"https://api.ultramsg.com/{instance_id}/messages/chat"
    form_data = {
        "token": token,
        "to": to_number,
        "body": format_whatsapp_alert(incident),
    }

    try:
        if client is not None:
            resp = client.post(url, data=form_data, timeout=5.0)
        else:
            with httpx.Client(timeout=5.0) as http_client:
                resp = http_client.post(url, data=form_data)

        if resp.status_code >= 400:
            logger.warning(
                "UltraMSG WhatsApp alert returned HTTP %s for incident #%s",
                resp.status_code,
                incident.id,
            )
            return False
        return True
    except Exception:
        # Never log token or crash incident pipeline when UltraMSG is unreachable
        logger.warning(
            "UltraMSG WhatsApp alert failed for incident #%s; continuing normally.",
            incident.id,
        )
        return False
