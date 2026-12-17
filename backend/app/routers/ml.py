"""Machine Learning anomaly model management routes."""

import asyncio
from typing import Optional

from fastapi import APIRouter, Body, Depends, HTTPException, status

from app.auth import get_current_user, require_admin
from app.detection.ml import ml_detector
from app.models import User
from app.schemas import MLRetrainRequest, MLRetrainResponse, MLStatusResponse

router = APIRouter(prefix="/ml", tags=["Machine Learning"])


@router.get("/status", response_model=MLStatusResponse)
def get_ml_status(_: User = Depends(get_current_user)) -> MLStatusResponse:
    """Return current IsolationForest model readiness and metadata."""
    return MLStatusResponse(
        model_ready=ml_detector.is_ready,
        metadata=ml_detector.metadata,
    )


@router.post("/retrain", response_model=MLRetrainResponse)
async def retrain_ml_model(
    payload: Optional[MLRetrainRequest] = Body(default=None),
    _: User = Depends(require_admin),
) -> MLRetrainResponse:
    """Explicitly retrain the IsolationForest model on synthetic normal traffic (admin only)."""
    try:
        summary = await asyncio.to_thread(
            ml_detector.retrain,
            payload.num_events if payload else None,
            payload.seed if payload else 42,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"ML retraining failed: {exc}",
        ) from exc

    return MLRetrainResponse(
        status="retrained",
        training_events=summary.training_events,
        training_windows=summary.training_windows,
        normal_fp_rate=summary.normal_fp_rate,
        attack_detection_rate=summary.attack_detection_rate,
        model_path=summary.model_path,
        trained_at=summary.trained_at,
        sklearn_version=summary.sklearn_version,
    )
