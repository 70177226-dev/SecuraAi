"""Managed background runner for synthetic traffic and attack simulation."""

import asyncio
import logging
import random
from typing import Callable, List, Optional

from sqlalchemy.orm import Session

from app.config import settings
from app.db import SessionLocal
from app.models import BlockedIP, Event
from app.schemas import EventOut, NormalizedEvent, SimulatorStatusResponse
from app.simulator.generator import generate_attack_events, generate_normal_event
from app.stream_manager import stream_manager

logger = logging.getLogger(__name__)

# Optional callback wired in later phases for detection / SSE publishing
EventBatchHook = Callable[[Session, List[Event]], None]


class SimulatorRunner:
    """Controls normal traffic generation and bounded attack simulation tasks."""

    MAX_CONCURRENT_ATTACKS = 5

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._attack_semaphore: Optional[asyncio.Semaphore] = None
        self._normal_task: Optional[asyncio.Task] = None
        self._active_attacks: int = 0
        self._running: bool = False
        self._events_per_sec: float = settings.SIM_DEFAULT_RATE
        self._seed: Optional[int] = None
        self._rng: random.Random = random.Random()
        self._total_generated: int = 0
        self._on_events_saved: Optional[EventBatchHook] = None
        self._detection_hook: Optional[EventBatchHook] = None

    def set_event_hook(self, hook: Optional[EventBatchHook]) -> None:
        """Register a lightweight hook called on the event loop after synthetic events are persisted."""
        self._on_events_saved = hook

    def set_detection_hook(self, hook: Optional[EventBatchHook]) -> None:
        """Register a DB detection hook executed inside the worker thread after persist."""
        self._detection_hook = hook

    def reset_stats(self) -> None:
        """Reset generated counters (primarily for isolated automated tests)."""
        self._total_generated = 0
        self._active_attacks = 0

    def status(self) -> SimulatorStatusResponse:
        running = self._running and self._normal_task is not None and not self._normal_task.done()
        return SimulatorStatusResponse(
            running=running,
            events_per_sec=self._events_per_sec,
            seed=self._seed,
            total_generated=self._total_generated,
            active_attack_tasks=self._active_attacks,
        )

    def _persist_events(self, normalized_events: List[NormalizedEvent]) -> List[Event]:
        """Persist generated events synchronously using a short-lived DB session."""
        if not normalized_events:
            return []
        db = SessionLocal()
        try:
            ips = {ev.source_ip for ev in normalized_events}
            blocked_set = {
                row[0]
                for row in db.query(BlockedIP.ip).filter(BlockedIP.ip.in_(ips)).all()
            }
            created: List[Event] = []
            for item in normalized_events:
                ev = Event(
                    timestamp=item.timestamp,
                    source_ip=item.source_ip,
                    username=item.username,
                    event_type=item.event_type,
                    method=item.method,
                    path=item.path,
                    status_code=item.status_code,
                    dest_port=item.dest_port,
                    user_agent=item.user_agent,
                    bytes=item.bytes,
                    raw=item.raw,
                    label=item.label,
                    blocked=item.source_ip in blocked_set,
                )
                db.add(ev)
                created.append(ev)
            db.flush()
            db.commit()
            if self._detection_hook is not None:
                try:
                    self._detection_hook(db, created)
                except Exception:
                    logger.exception("Simulator detection hook failed")
            return created
        except Exception:
            db.rollback()
            logger.exception("Error persisting simulated events")
            return []
        finally:
            db.close()

    def _run_event_hook(self, created: List[Event]) -> None:
        """Run optional post-persist hook on the asyncio event loop with attached ORM rows."""
        if not created or self._on_events_saved is None:
            return
        event_ids = [ev.id for ev in created]
        db = SessionLocal()
        try:
            attached = db.query(Event).filter(Event.id.in_(event_ids)).all()
            if attached:
                self._on_events_saved(db, attached)
        except Exception:
            logger.exception("Error executing simulator event hook")
        finally:
            db.close()

    async def _persist_and_notify(self, normalized_events: List[NormalizedEvent]) -> List[Event]:
        created = await asyncio.to_thread(self._persist_events, normalized_events)
        if created:
            self._total_generated += len(created)
            self._run_event_hook(created)
            stream_manager.publish(
                "events_batch",
                {
                    "count": len(created),
                    "events": [
                        EventOut.model_validate(ev).model_dump(mode="json")
                        for ev in created[:50]
                    ],
                },
            )
        return created

    async def _normal_loop(self) -> None:
        logger.info(
            "Starting synthetic normal traffic loop at %.2f events/sec",
            self._events_per_sec,
        )
        try:
            while self._running:
                interval = 1.0 / max(self._events_per_sec, 0.2)
                event = generate_normal_event(self._rng)
                await self._persist_and_notify([event])
                await asyncio.sleep(interval)
        except asyncio.CancelledError:
            logger.info("Synthetic normal traffic loop cancelled cleanly.")
            raise

    async def start(
        self,
        events_per_sec: Optional[float] = None,
        seed: Optional[int] = None,
    ) -> SimulatorStatusResponse:
        """Start the normal traffic generator if not already running."""
        async with self._lock:
            if events_per_sec is not None:
                self._events_per_sec = float(events_per_sec)
            if seed is not None:
                self._seed = seed
                self._rng = random.Random(seed)
            if self._normal_task is not None and not self._normal_task.done():
                return self.status()
            self._running = True
            self._normal_task = asyncio.create_task(
                self._normal_loop(), name="secura-sim-normal"
            )
            status_out = self.status()
            stream_manager.publish("simulator_status", status_out.model_dump(mode="json"))
            return status_out

    async def stop(self) -> SimulatorStatusResponse:
        """Stop the normal traffic generator cleanly."""
        async with self._lock:
            self._running = False
            if self._normal_task is not None and not self._normal_task.done():
                self._normal_task.cancel()
                await asyncio.gather(self._normal_task, return_exceptions=True)
            self._normal_task = None
            status_out = self.status()
            stream_manager.publish("simulator_status", status_out.model_dump(mode="json"))
            return status_out

    async def trigger_attack(
        self,
        attack_type: str,
        count: Optional[int] = None,
        seed: Optional[int] = None,
    ) -> List[Event]:
        """Generate and persist a bounded synthetic attack burst."""
        if self._attack_semaphore is None:
            self._attack_semaphore = asyncio.Semaphore(self.MAX_CONCURRENT_ATTACKS)

        async with self._attack_semaphore:
            self._active_attacks += 1
            try:
                rng = random.Random(seed) if seed is not None else self._rng
                events = generate_attack_events(attack_type, rng=rng, count=count)
                return await self._persist_and_notify(events)
            finally:
                self._active_attacks = max(0, self._active_attacks - 1)


simulator_runner = SimulatorRunner()
