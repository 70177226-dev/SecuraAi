"""Synthetic traffic and attack simulator control router."""

from typing import Optional

from fastapi import APIRouter, Body, Depends

from app.auth import get_current_user, require_admin
from app.models import User
from app.schemas import (
    AttackTypeLiteral,
    SimulatorAttackRequest,
    SimulatorStartRequest,
    SimulatorStatusResponse,
)
from app.simulator.runner import simulator_runner

router = APIRouter(prefix="/simulator", tags=["Simulator"])


@router.get("/status", response_model=SimulatorStatusResponse)
async def get_simulator_status(
    _: User = Depends(get_current_user),
) -> SimulatorStatusResponse:
    """Return current synthetic simulator state."""
    return simulator_runner.status()


@router.post("/start", response_model=SimulatorStatusResponse)
async def start_simulator(
    payload: Optional[SimulatorStartRequest] = Body(default=None),
    _: User = Depends(require_admin),
) -> SimulatorStatusResponse:
    """Start synthetic normal traffic generation (admin only)."""
    return await simulator_runner.start(
        events_per_sec=payload.events_per_sec if payload else None,
        seed=payload.seed if payload else None,
    )


@router.post("/stop", response_model=SimulatorStatusResponse)
async def stop_simulator(
    _: User = Depends(require_admin),
) -> SimulatorStatusResponse:
    """Stop synthetic traffic generation cleanly (admin only)."""
    return await simulator_runner.stop()


@router.post("/attack/{attack_type}")
async def trigger_attack_simulation(
    attack_type: AttackTypeLiteral,
    payload: Optional[SimulatorAttackRequest] = Body(default=None),
    _: User = Depends(require_admin),
) -> dict:
    """Generate a synthetic attack burst in the database (admin only)."""
    events = await simulator_runner.trigger_attack(
        attack_type=attack_type,
        count=payload.count if payload else None,
        seed=payload.seed if payload else None,
    )
    return {
        "attack_type": attack_type,
        "generated_count": len(events),
        "event_ids": [ev.id for ev in events],
        "synthetic": True,
    }
