"""Authenticated Server-Sent Events (SSE) router for live dashboard updates."""

import asyncio
from typing import AsyncGenerator

from fastapi import APIRouter, Depends, Request
from fastapi.responses import StreamingResponse

from app.auth import get_current_user
from app.config import settings
from app.models import User
from app.stream_manager import stream_manager

router = APIRouter(tags=["Live Stream"])


@router.get("/stream")
async def event_stream(
    request: Request,
    current_user: User = Depends(get_current_user),
) -> StreamingResponse:
    """Stream live events, incident updates, IP blocks, and simulator state via SSE."""
    queue = stream_manager.subscribe()

    async def generator() -> AsyncGenerator[str, None]:
        try:
            # Initial connection confirmation event
            yield stream_manager.format_sse(
                "connected",
                {"user": current_user.username, "role": current_user.role},
            )
            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(
                        queue.get(), timeout=settings.SSE_HEARTBEAT_SEC
                    )
                    yield stream_manager.format_sse(item["event"], item["data"])
                except asyncio.TimeoutError:
                    # Periodic heartbeat keeps connection alive without closing
                    yield ": heartbeat\n\n"
        except asyncio.CancelledError:
            raise
        finally:
            stream_manager.unsubscribe(queue)

    return StreamingResponse(
        generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
