"""Incident management and simulated IP blocklist routes."""

from typing import List, Optional

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.auth import get_current_user, require_admin
from app.db import get_db
from app.explainer import generate_incident_explanation
from app.incidents import (
    block_ip,
    incident_to_schema,
    resolve_incident,
    unblock_ip,
)
from app.models import BlockedIP, Incident, User
from app.schemas import (
    ActionStatusResponse,
    BlockedIPOut,
    BlockIncidentRequest,
    EventOut,
    IncidentDetailOut,
    IncidentExplanation,
    IncidentOut,
)

router = APIRouter(tags=["Incidents & Blocking"])


@router.get("/incidents", response_model=List[IncidentOut])
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    severity: Optional[str] = Query(default=None),
    attack_type: Optional[str] = Query(default=None),
    source_ip: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[IncidentOut]:
    """List detected incidents with optional status, severity, attack type, and IP filters."""
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if severity:
        query = query.filter(Incident.severity == severity)
    if attack_type:
        query = query.filter(Incident.attack_type == attack_type)
    if source_ip:
        query = query.filter(Incident.source_ip == source_ip)

    rows = (
        query.order_by(Incident.last_seen.desc(), Incident.id.desc())
        .offset(offset)
        .limit(limit)
        .all()
    )
    ips = {row.source_ip for row in rows}
    blocked_set = (
        {
            r[0]
            for r in db.query(BlockedIP.ip).filter(BlockedIP.ip.in_(ips)).all()
        }
        if ips
        else set()
    )
    return [incident_to_schema(row, blocked_set) for row in rows]


@router.get("/incidents/{incident_id}", response_model=IncidentDetailOut)
def get_incident_detail(
    incident_id: int,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> IncidentDetailOut:
    """Return full details and related events for a specific incident."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )
    blocked = (
        db.query(BlockedIP).filter(BlockedIP.ip == incident.source_ip).first()
        is not None
    )
    base = incident_to_schema(incident, {incident.source_ip} if blocked else set())
    related_events = sorted(
        incident.events, key=lambda e: (e.timestamp, e.id), reverse=True
    )
    return IncidentDetailOut(
        **base.model_dump(),
        events=[EventOut.model_validate(ev) for ev in related_events],
    )


@router.post("/incidents/{incident_id}/block", response_model=ActionStatusResponse)
def block_incident_ip(
    incident_id: int,
    payload: Optional[BlockIncidentRequest] = Body(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> ActionStatusResponse:
    """Apply a simulated application-level IP block for an incident's source IP (admin only)."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )

    reason = (
        payload.reason
        if payload and payload.reason
        else f"Simulated block for incident #{incident.id} ({incident.attack_type})"
    )
    try:
        entry = block_ip(
            db=db,
            ip=incident.source_ip,
            reason=reason,
            blocked_by=current_user.username,
            incident_id=incident.id,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    db.refresh(incident)
    return ActionStatusResponse(
        status="blocked",
        message=f"Simulated block applied to {entry.ip}",
        incident=incident_to_schema(incident, {entry.ip}),
        blocked_ip=BlockedIPOut.model_validate(entry),
    )


@router.post("/incidents/{incident_id}/resolve", response_model=ActionStatusResponse)
def resolve_incident_route(
    incident_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> ActionStatusResponse:
    """Mark an incident as resolved (admin only)."""
    incident = resolve_incident(
        db=db, incident_id=incident_id, resolved_by=current_user.username
    )
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )
    blocked = (
        db.query(BlockedIP).filter(BlockedIP.ip == incident.source_ip).first()
        is not None
    )
    return ActionStatusResponse(
        status="resolved",
        message=f"Incident #{incident.id} marked resolved",
        incident=incident_to_schema(
            incident, {incident.source_ip} if blocked else set()
        ),
    )


@router.post("/incidents/{incident_id}/explain", response_model=IncidentExplanation)
def explain_incident_route(
    incident_id: int,
    force_refresh: bool = Query(default=False),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> IncidentExplanation:
    """Return cached or freshly generated AI explanation for an incident."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident {incident_id} not found",
        )
    return generate_incident_explanation(db, incident, force_refresh=force_refresh)


@router.get("/blocked-ips", response_model=List[BlockedIPOut])
def list_blocked_ips(
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> List[BlockedIPOut]:
    """Return all currently simulated blocked IPs."""
    rows = db.query(BlockedIP).order_by(BlockedIP.blocked_at.desc()).all()
    return [BlockedIPOut.model_validate(row) for row in rows]


@router.delete("/blocked-ips/{ip}", response_model=ActionStatusResponse)
def delete_blocked_ip(
    ip: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
) -> ActionStatusResponse:
    """Remove a simulated IP block (admin only)."""
    removed = unblock_ip(db=db, ip=ip, unblocked_by=current_user.username)
    if not removed:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"IP '{ip}' is not in the simulated blocklist",
        )
    return ActionStatusResponse(
        status="unblocked",
        message=f"Simulated block removed for {ip}",
    )
