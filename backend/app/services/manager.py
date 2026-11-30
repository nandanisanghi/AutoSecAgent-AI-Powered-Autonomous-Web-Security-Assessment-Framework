"""Assessment lifecycle manager: start / pause / resume / stop / cancel."""
from __future__ import annotations

import threading
from typing import Any

from sqlalchemy import select

from app.core.config import get_settings
from app.core.errors import ConflictError, NotFoundError
from app.core.logging import get_logger
from app.database.session import session_scope
from app.models import Assessment, utcnow
from app.services.runner import AssessmentRunner
from app.websocket.bus import bus

log = get_logger(__name__)

ACTIVE = ("queued", "running", "paused")
TERMINAL = ("completed", "failed", "cancelled", "stopped")


class AssessmentManager:
    def __init__(self) -> None:
        self._runners: dict[str, AssessmentRunner] = {}
        self._lock = threading.Lock()
        self.llm_client_factory = None  # tests may inject a fake LLM client

    def _finished(self, assessment_id: str) -> None:
        with self._lock:
            self._runners.pop(assessment_id, None)

    def active_ids(self) -> list[str]:
        with self._lock:
            return [k for k, r in self._runners.items() if r.is_alive()]

    def start(self, assessment_id: str) -> dict[str, Any]:
        settings = get_settings()
        with self._lock:
            with session_scope() as db:
                a = db.get(Assessment, assessment_id)
                if a is None:
                    raise NotFoundError("Assessment not found")
                if not a.authorization_confirmed:
                    raise ConflictError("Authorization has not been confirmed for this assessment")
                if a.status in ACTIVE:
                    raise ConflictError(f"Assessment is already {a.status}")
                if a.status in TERMINAL:
                    raise ConflictError("Assessment already finished; create a new assessment to re-run it")
                live = [k for k, r in self._runners.items() if r.is_alive()]
                if len(live) >= settings.max_concurrent_assessments:
                    raise ConflictError(f"Concurrency limit reached ({settings.max_concurrent_assessments} active assessments)")
                same_target = db.execute(select(Assessment.id).where(Assessment.id.in_(live),
                                                                     Assessment.target_url == a.target_url)).first() if live else None
                if same_target:
                    raise ConflictError("Another assessment is already running against this target")
                a.status = "queued"
            client = self.llm_client_factory() if self.llm_client_factory else None
            runner = AssessmentRunner(assessment_id, on_finish=self._finished, llm_client=client)
            self._runners[assessment_id] = runner
            runner.start()
        return {"id": assessment_id, "status": "queued"}

    def _runner(self, assessment_id: str) -> AssessmentRunner:
        with self._lock:
            r = self._runners.get(assessment_id)
        if r is None or not r.is_alive():
            raise ConflictError("Assessment is not running")
        return r

    def pause(self, assessment_id: str) -> dict[str, Any]:
        r = self._runner(assessment_id)
        r.pause()
        return {"id": assessment_id, "status": "pausing"}

    def resume(self, assessment_id: str) -> dict[str, Any]:
        r = self._runner(assessment_id)
        r.resume()
        return {"id": assessment_id, "status": "resuming"}

    def stop(self, assessment_id: str) -> dict[str, Any]:
        r = self._runner(assessment_id)
        r.stop()
        return {"id": assessment_id, "status": "stopping"}

    def cancel(self, assessment_id: str) -> dict[str, Any]:
        with self._lock:
            r = self._runners.get(assessment_id)
        if r is not None and r.is_alive():
            r.cancel()
            return {"id": assessment_id, "status": "cancelling"}
        with session_scope() as db:
            a = db.get(Assessment, assessment_id)
            if a is None:
                raise NotFoundError("Assessment not found")
            if a.status in TERMINAL:
                raise ConflictError(f"Assessment already {a.status}")
            a.status = "cancelled"
            a.completed_at = utcnow()
            a.stop_reason = "Cancelled before start"
        bus.publish(assessment_id, "assessment.cancelled", {"stop_reason": "Cancelled before start"})
        return {"id": assessment_id, "status": "cancelled"}

    def is_running(self, assessment_id: str) -> bool:
        with self._lock:
            r = self._runners.get(assessment_id)
        return bool(r and r.is_alive())

    def wait(self, assessment_id: str, timeout: float | None = None) -> None:
        with self._lock:
            r = self._runners.get(assessment_id)
        if r is not None:
            r.join(timeout)

    def shutdown(self, timeout: float = 15.0) -> None:
        with self._lock:
            runners = list(self._runners.values())
        for r in runners:
            r.cancel()
        for r in runners:
            r.join(timeout)

    @staticmethod
    def recover_interrupted() -> int:
        """Assessments left active by a crash/restart are marked failed (never faked as complete)."""
        n = 0
        with session_scope() as db:
            for a in db.execute(select(Assessment).where(Assessment.status.in_(ACTIVE))).scalars():
                a.status = "failed"
                a.error_message = "Interrupted: the server stopped while this assessment was active"
                a.completed_at = utcnow()
                n += 1
        if n:
            log.warning("Marked %d interrupted assessment(s) as failed", n)
        return n


manager = AssessmentManager()
