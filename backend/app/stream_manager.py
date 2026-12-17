"""Thread-safe bounded Server-Sent Events (SSE) pub/sub manager."""

import asyncio
import json
import logging
import threading
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set

from app.config import settings

logger = logging.getLogger(__name__)


class StreamManager:
    """Manages authenticated SSE client queues with bounded capacity."""

    def __init__(self, max_queue_size: int = settings.SSE_QUEUE_MAXSIZE) -> None:
        self._max_queue_size = max_queue_size
        self._subscribers: Set[asyncio.Queue] = set()
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock = threading.Lock()

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Bind the main FastAPI asyncio loop for thread-safe publishing."""
        with self._lock:
            self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        """Register a new bounded subscriber queue on the active event loop."""
        loop = asyncio.get_running_loop()
        with self._lock:
            self._loop = loop
            queue: asyncio.Queue = asyncio.Queue(maxsize=self._max_queue_size)
            self._subscribers.add(queue)
            return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        """Remove a subscriber queue cleanly on disconnect."""
        with self._lock:
            self._subscribers.discard(queue)

    @property
    def subscriber_count(self) -> int:
        with self._lock:
            return len(self._subscribers)

    def _enqueue_on_loop(self, message: Dict[str, Any]) -> None:
        with self._lock:
            queues = list(self._subscribers)
        for queue in queues:
            if queue.full():
                try:
                    queue.get_nowait()  # Drop oldest event so queue remains bounded
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                pass

    def publish(self, event_name: str, data: Dict[str, Any]) -> None:
        """Publish an event to all SSE subscribers safely from any thread."""
        message = {
            "event": event_name,
            "data": data,
            "ts": datetime.now(timezone.utc).isoformat(),
        }
        with self._lock:
            loop = self._loop
            has_subscribers = bool(self._subscribers)

        if not has_subscribers or loop is None or loop.is_closed():
            return

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None

        if running is loop:
            self._enqueue_on_loop(message)
        else:
            loop.call_soon_threadsafe(self._enqueue_on_loop, message)

    @staticmethod
    def format_sse(event_name: str, data: Dict[str, Any]) -> str:
        """Format a dictionary payload as an SSE frame."""
        serialized = json.dumps(data, default=str)
        return f"event: {event_name}\ndata: {serialized}\n\n"


stream_manager = StreamManager()
