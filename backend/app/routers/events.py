"""Authenticated event listing router."""

from typing import List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.auth import get_current_user
from app.db import get_db
from app.models import Event, User
from app.schemas import EventOut

router = APIRouter(prefix="/events", tags=["Events"])


@router.get("", response_model=List[EventOut])
def list_events(
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    source_ip: Optional[str] = Query(default=None),
    event_type: Optional[str] = Query(default=None),
    label: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[EventOut]:
    """Return recent security events ordered newest-first."""
    query = db.query(Event)
    if source_ip:
        query = query.filter(Event.source_ip == source_ip)
    if event_type:
        query = query.filter(Event.event_type == event_type)
    if label:
        query = query.filter(Event.label == label)
    rows = (
        query.order_by(Event.timestamp.desc(), Event.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    return [EventOut.model_validate(row) for row in rows]
