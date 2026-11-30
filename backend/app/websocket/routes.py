"""WebSocket endpoint with history replay.

Clients connect to ``/ws/assessments/{id}?after=<seq>``. The server first
replays persisted events with ``seq > after`` (so a reconnecting client loses
nothing), then streams live events. Duplicates across the replay/live boundary
are filtered by sequence number.
"""
from __future__ import annotations

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import select

from app.core.config import get_settings
from app.core.logging import get_logger
from app.database.session import SessionLocal
from app.models import Assessment, AssessmentEvent
from app.websocket.bus import bus, serialize_event

log = get_logger(__name__)
router = APIRouter()


def _history(assessment_id: str, after: int) -> list[dict]:
    db = SessionLocal()
    try:
        rows = db.execute(select(AssessmentEvent).where(AssessmentEvent.assessment_id == assessment_id,
                                                        AssessmentEvent.id > after)
                          .order_by(AssessmentEvent.id).limit(5000)).scalars().all()
        return [serialize_event(e) for e in rows]
    finally:
        db.close()


def _exists(assessment_id: str) -> bool:
    db = SessionLocal()
    try:
        return db.get(Assessment, assessment_id) is not None
    finally:
        db.close()


@router.websocket("/ws/assessments/{assessment_id}")
async def assessment_ws(websocket: WebSocket, assessment_id: str):
    origin = websocket.headers.get("origin")
    allowed = set(get_settings().cors_origins)
    host = websocket.headers.get("host", "")
    if origin and origin not in allowed and origin.split("://", 1)[-1] != host:
        await websocket.close(code=4403)
        return
    if not await asyncio.to_thread(_exists, assessment_id):
        await websocket.close(code=4404)
        return
    await websocket.accept()
    try:
        after = int(websocket.query_params.get("after", "0"))
    except ValueError:
        after = 0
    queue = bus.subscribe(assessment_id)
    last_seq = after
    try:
        for ev in await asyncio.to_thread(_history, assessment_id, after):
            await websocket.send_json(ev)
            last_seq = max(last_seq, ev["seq"])
        await websocket.send_json({"type": "stream.ready", "seq": last_seq})
        while True:
            try:
                ev = await asyncio.wait_for(queue.get(), timeout=20)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
                continue
            if ev["seq"] <= last_seq:
                continue
            await websocket.send_json(ev)
            last_seq = ev["seq"]
    except WebSocketDisconnect:
        pass
    except Exception as exc:
        log.info("WebSocket closed: %s", exc.__class__.__name__)
    finally:
        bus.unsubscribe(assessment_id, queue)
