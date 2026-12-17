"""External log ingestion router protected by X-API-Key."""

import hmac
import json
import logging
from typing import Any, Callable, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.models import BlockedIP, Event
from app.parser import parse_log
from app.schemas import EventOut, IngestResponse, NormalizedEvent
from app.stream_manager import stream_manager

logger = logging.getLogger(__name__)
router = APIRouter(tags=["Ingestion"])

MAX_PAYLOAD_BYTES = 1_048_576  # 1 MiB

# Pipeline hooks wired in Phase 2 (detection) and Phase 3 (SSE stream)
_post_ingest_hook: Optional[Callable[[Session, List[Event]], None]] = None


def set_post_ingest_hook(hook: Optional[Callable[[Session, List[Event]], None]]) -> None:
    global _post_ingest_hook
    _post_ingest_hook = hook


def require_ingest_api_key(
    x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
) -> str:
    """Validate X-API-Key header using constant-time comparison."""
    configured_key = settings.INGEST_API_KEY
    if not configured_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Ingestion API key is not configured on the server",
        )
    if not x_api_key or not hmac.compare_digest(x_api_key, configured_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key",
        )
    return x_api_key


@router.post("/ingest", response_model=IngestResponse, status_code=status.HTTP_201_CREATED)
async def ingest_logs(
    request: Request,
    _: str = Depends(require_ingest_api_key),
    db: Session = Depends(get_db),
) -> IngestResponse:
    """Ingest a single log event or a batch of logs (JSON, Nginx, or SSH)."""
    content_length_hdr = request.headers.get("content-length")
    if content_length_hdr:
        try:
            if int(content_length_hdr) > MAX_PAYLOAD_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail="Payload exceeds maximum 1 MiB limit",
                )
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header",
            )

    raw_body = await request.body()
    if len(raw_body) > MAX_PAYLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Payload exceeds maximum 1 MiB limit",
        )
    if not raw_body.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Request body cannot be empty",
        )

    content_type = (request.headers.get("content-type") or "").lower()
    items: List[Any]
    if "application/json" in content_type or raw_body.lstrip().startswith((b"{", b"[", b'"')):
        try:
            body_data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid JSON payload: {exc}",
            ) from exc

        if isinstance(body_data, dict) and "events" in body_data:
            if not isinstance(body_data["events"], list):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail="'events' field must be a list of log records",
                )
            items = body_data["events"]
        elif isinstance(body_data, list):
            items = body_data
        else:
            items = [body_data]
    else:
        try:
            text_body = raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Payload must be UTF-8 encoded",
            ) from exc
        items = [line for line in text_body.splitlines() if line.strip()]

    if not items:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="No log records provided",
        )
    if len(items) > settings.MAX_INGEST_BATCH_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Batch exceeds maximum size of {settings.MAX_INGEST_BATCH_SIZE} events",
        )

    parsed_events: List[NormalizedEvent] = []
    for idx, item in enumerate(items):
        try:
            parsed_events.append(parse_log(item))
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=f"Invalid log record at index {idx}: {exc}",
            ) from exc

    ips = {ev.source_ip for ev in parsed_events}
    blocked_set = {
        row[0]
        for row in db.query(BlockedIP.ip).filter(BlockedIP.ip.in_(ips)).all()
    }

    saved_events: List[Event] = []
    blocked_count = 0
    for ev in parsed_events:
        is_blocked = ev.source_ip in blocked_set
        if is_blocked:
            blocked_count += 1
        record = Event(
            timestamp=ev.timestamp,
            source_ip=ev.source_ip,
            username=ev.username,
            event_type=ev.event_type,
            method=ev.method,
            path=ev.path,
            status_code=ev.status_code,
            dest_port=ev.dest_port,
            user_agent=ev.user_agent,
            bytes=ev.bytes,
            raw=ev.raw,
            label=ev.label,
            blocked=is_blocked,
        )
        db.add(record)
        saved_events.append(record)

    try:
        db.flush()
        event_ids = [record.id for record in saved_events]
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        logger.exception("Database error persisting ingested events")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to persist ingested events",
        ) from exc

    if _post_ingest_hook is not None:
        try:
            _post_ingest_hook(db, saved_events)
        except Exception:
            logger.exception("Post-ingest hook failed after events were committed")

    stream_manager.publish(
        "events_batch",
        {
            "count": len(saved_events),
            "events": [
                EventOut.model_validate(ev).model_dump(mode="json")
                for ev in saved_events[:50]
            ],
        },
    )

    return IngestResponse(
        ingested_count=len(saved_events),
        blocked_count=blocked_count,
        event_ids=event_ids,
    )
