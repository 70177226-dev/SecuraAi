"""Live SOC statistics router for dashboard KPIs, charts, and geo map."""

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.analytics import get_stats_summary
from app.auth import get_current_user
from app.db import get_db
from app.models import User
from app.schemas import StatsResponse

router = APIRouter(tags=["Statistics"])


@router.get("/stats", response_model=StatsResponse)
def read_stats(
    period: str = Query(default="24h", pattern="^(1h|6h|24h|7d)$"),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
) -> StatsResponse:
    """Return aggregated SOC statistics directly from the database."""
    return StatsResponse(**get_stats_summary(db, period=period))
