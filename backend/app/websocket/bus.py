"""Real-time event bus.

Events are persisted first (``assessment_events`` table gives a durable,
ordered history keyed by an autoincrement sequence), then fanned out to live
WebSocket subscribers. Producers may run in worker threads (the agent runs in
its own thread/event loop), so delivery hops onto the API event loop with
``call_soon_threadsafe``.
"""
from __future__ import annotations

import asyncio
import threading
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from app.core.logging import get_logger
from app.database.session import session_scope
from app.models import AssessmentEvent, new_id

log = get_logger(__name__)

EVENT_TYPES = {
    "assessment.created",
    "assessment.started",
    "assessment.progress",
    "browser.navigation",
    "browser.blocked_request",
    "page.discovered",
    "agent.reasoning",
    "agent.action_selected",
    "agent.action_completed",
    "finding.discovered",
    "finding.updated",
    "assessment.paused",
    "assessment.resumed",
    "assessment.completed",
    "assessment.failed",
    "assessment.cancelled",
    "assessment.stopped",
    "log",
}


def serialize_event(ev: AssessmentEvent) -> dict[str, Any]:
    ts = ev.timestamp
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return {
        "seq": ev.id,
        "event_id": ev.event_id,
        "assessment_id": ev.assessment_id,
        "type": ev.type,
        "timestamp": ts.isoformat(),
        "payload": ev.payload or {},
    }


class EventBus:
    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._subscribers: dict[str, set[asyncio.Queue]] = defaultdict(set)
        self._lock = threading.Lock()

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self, assessment_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        with self._lock:
            self._subscribers[assessment_id].add(q)
        return q

    def unsubscribe(self, assessment_id: str, q: asyncio.Queue) -> None:
        with self._lock:
            self._subscribers[assessment_id].discard(q)
            if not self._subscribers[assessment_id]:
                self._subscribers.pop(assessment_id, None)

    def publish(self, assessment_id: str, type_: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        if type_ not in EVENT_TYPES:
            raise ValueError(f"Unknown event type {type_}")
        with session_scope() as db:
            ev = AssessmentEvent(
                event_id=new_id(),
                assessment_id=assessment_id,
                type=type_,
                timestamp=datetime.now(timezone.utc),
                payload=payload or {},
            )
            db.add(ev)
            db.flush()
            data = serialize_event(ev)
        self._fan_out(assessment_id, data)
        return data

    def _fan_out(self, assessment_id: str, data: dict[str, Any]) -> None:
        with self._lock:
            queues = list(self._subscribers.get(assessment_id, ()))
        if not queues or self._loop is None or self._loop.is_closed():
            return

        def _deliver() -> None:
            for q in queues:
                try:
                    q.put_nowait(data)
                except asyncio.QueueFull:
                    # Slow consumer: it will recover missed events from persisted history on reconnect.
                    log.warning("Dropping live event for slow subscriber (assessment=%s)", assessment_id)

        try:
            self._loop.call_soon_threadsafe(_deliver)
        except RuntimeError:
            log.warning("Event loop unavailable for live delivery; event persisted only")


bus = EventBus()
