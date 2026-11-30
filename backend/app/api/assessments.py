"""Assessment API: CRUD, lifecycle control, events, browser activity."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.errors import ConflictError, NotFoundError
from app.core.scope import build_scope_policy
from app.database.session import get_db
from app.models import (AgentAction, AgentDecision, Assessment, AssessmentEvent, BrowserSession, DiscoveredEndpoint,
                        DiscoveredForm, LLMUsage, PageObservation, SecurityFinding)
from app.schemas.assessment import AssessmentCreate, ScopeValidateRequest
from app.services.assessments import create_assessment
from app.services.credentials import vault
from app.services.findings import serialize_finding
from app.services.manager import ACTIVE, manager
from app.services.serializers import iso, serialize_assessment
from app.websocket.bus import bus, serialize_event

router = APIRouter(prefix="/api", tags=["assessments"])


def _get(db: Session, assessment_id: str) -> Assessment:
    a = db.get(Assessment, assessment_id)
    if a is None:
        raise NotFoundError("Assessment not found")
    return a


@router.post("/scope/validate")
def validate_scope(body: ScopeValidateRequest):
    policy = build_scope_policy(body.target_url, body.environment, extra_hosts=body.allowed_hosts)
    return {"valid": True, "normalized_target": policy.target.url, "scope": policy.to_dict(),
            "resolved_ips": sorted({ip for h in policy.allowed_hosts for ip in policy.resolve(h)})}


@router.post("/assessments", status_code=201)
def create(body: AssessmentCreate, db: Session = Depends(get_db)):
    a = create_assessment(db, body)
    bus.publish(a.id, "assessment.created", {"name": a.name, "target": a.target_url})
    if body.start_immediately:
        manager.start(a.id)
        db.refresh(a)
    return serialize_assessment(a, findings_count=0, detail=True)


@router.get("/assessments")
def list_assessments(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status: str | None = Query(None, max_length=20),
    q: str | None = Query(None, max_length=200),
):
    stmt = select(Assessment)
    if status:
        stmt = stmt.where(Assessment.status == status)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(Assessment.name.ilike(like) | Assessment.target_url.ilike(like))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(Assessment.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).scalars().all()
    counts = dict(db.execute(select(SecurityFinding.assessment_id, func.count())
                             .where(SecurityFinding.assessment_id.in_([r.id for r in rows]))
                             .group_by(SecurityFinding.assessment_id)).all()) if rows else {}
    return {"items": [serialize_assessment(r, findings_count=counts.get(r.id, 0)) for r in rows],
            "total": total, "page": page, "page_size": page_size}


@router.get("/assessments/{assessment_id}")
def get_assessment(assessment_id: str, db: Session = Depends(get_db)):
    a = _get(db, assessment_id)
    n = db.execute(select(func.count()).where(SecurityFinding.assessment_id == a.id)).scalar_one()
    out = serialize_assessment(a, findings_count=n, detail=True)
    out["running"] = manager.is_running(a.id)
    return out


@router.post("/assessments/{assessment_id}/start", status_code=202)
def start(assessment_id: str):
    return manager.start(assessment_id)


@router.post("/assessments/{assessment_id}/pause", status_code=202)
def pause(assessment_id: str):
    return manager.pause(assessment_id)


@router.post("/assessments/{assessment_id}/resume", status_code=202)
def resume(assessment_id: str):
    return manager.resume(assessment_id)


@router.post("/assessments/{assessment_id}/stop", status_code=202)
def stop(assessment_id: str):
    return manager.stop(assessment_id)


@router.post("/assessments/{assessment_id}/cancel", status_code=202)
def cancel(assessment_id: str):
    return manager.cancel(assessment_id)


@router.delete("/assessments/{assessment_id}", status_code=204)
def delete(assessment_id: str, db: Session = Depends(get_db)):
    a = _get(db, assessment_id)
    if a.status in ACTIVE or manager.is_running(a.id):
        raise ConflictError("Stop or cancel the assessment before deleting it")
    db.delete(a)
    db.commit()
    vault.wipe(assessment_id)
    shots = get_settings().screenshots_dir / assessment_id
    if shots.is_dir():
        for p in shots.glob("*.jpg"):
            p.unlink(missing_ok=True)
        shots.rmdir()
    return None


@router.get("/assessments/{assessment_id}/events")
def events(assessment_id: str, db: Session = Depends(get_db), after: int = Query(0, ge=0),
           limit: int = Query(500, ge=1, le=2000), type: str | None = Query(None, max_length=64)):
    _get(db, assessment_id)
    stmt = select(AssessmentEvent).where(AssessmentEvent.assessment_id == assessment_id, AssessmentEvent.id > after)
    if type:
        stmt = stmt.where(AssessmentEvent.type == type)
    rows = db.execute(stmt.order_by(AssessmentEvent.id).limit(limit)).scalars().all()
    return {"items": [serialize_event(e) for e in rows], "last_seq": rows[-1].id if rows else after}


@router.get("/assessments/{assessment_id}/findings")
def assessment_findings(assessment_id: str, db: Session = Depends(get_db)):
    _get(db, assessment_id)
    rows = db.execute(select(SecurityFinding).where(SecurityFinding.assessment_id == assessment_id)
                      .order_by(SecurityFinding.created_at)).scalars().all()
    return {"items": [serialize_finding(f) for f in rows], "total": len(rows)}


@router.get("/assessments/{assessment_id}/activity")
def activity(assessment_id: str, db: Session = Depends(get_db)):
    """Browser activity, MDP decisions/actions, discovered endpoints/forms and LLM usage."""
    a = _get(db, assessment_id)
    decisions = db.execute(select(AgentDecision).where(AgentDecision.assessment_id == a.id).order_by(AgentDecision.id)).scalars().all()
    actions = db.execute(select(AgentAction).where(AgentAction.assessment_id == a.id).order_by(AgentAction.id)).scalars().all()
    pages = db.execute(select(PageObservation).where(PageObservation.assessment_id == a.id).order_by(PageObservation.id)).scalars().all()
    eps = db.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.assessment_id == a.id).order_by(DiscoveredEndpoint.id)).scalars().all()
    forms = db.execute(select(DiscoveredForm).where(DiscoveredForm.assessment_id == a.id).order_by(DiscoveredForm.id)).scalars().all()
    llm = db.execute(select(LLMUsage).where(LLMUsage.assessment_id == a.id).order_by(LLMUsage.id)).scalars().all()
    sessions = db.execute(select(BrowserSession).where(BrowserSession.assessment_id == a.id)).scalars().all()
    return {
        "decisions": [{"id": d.id, "step": d.step, "source": d.source, "reasoning_summary": d.reasoning_summary,
                       "selected_action": d.selected_action, "action_id": d.action_id, "target_element": d.target_element,
                       "objective": d.objective, "risk_level": d.risk_level, "confidence": d.confidence,
                       "expected_observation": d.expected_observation, "candidates": d.candidates,
                       "policy_verdict": d.policy_verdict, "policy_reason": d.policy_reason, "created_at": iso(d.created_at),
                       "state_hash": d.state_hash} for d in decisions],
        "actions": [{"id": x.id, "step": x.step, "decision_id": x.decision_id, "action_type": x.action_type, "target": x.target,
                     "status": x.status, "duration_ms": x.duration_ms, "reward": x.reward, "reward_components": x.reward_components,
                     "deviation_score": x.deviation_score, "result_summary": x.result_summary, "error": x.error,
                     "state_hash_before": x.state_hash_before, "state_hash_after": x.state_hash_after,
                     "started_at": iso(x.started_at)} for x in actions],
        "pages": [{"id": p.id, "url": p.url, "final_url": p.final_url, "status_code": p.status_code, "title": p.title,
                   "depth": p.depth, "state_hash": p.state_hash, "forms_count": p.forms_count, "links_count": p.links_count,
                   "content_length": p.content_length, "response_time_ms": p.response_time_ms, "headers": p.headers,
                   "cookies": p.cookies, "dom_summary": p.dom_summary, "technologies": p.technologies,
                   "screenshot": p.screenshot_path, "created_at": iso(p.created_at)} for p in pages],
        "endpoints": [{"url": e.url, "source": e.source, "depth": e.depth, "visited": e.visited, "status_code": e.status_code}
                      for e in eps],
        "forms": [{"form_key": f.form_key, "page_url": f.page_url, "action_url": f.action_url, "method": f.method,
                   "inputs": f.inputs, "has_password": f.has_password, "has_csrf_token": f.has_csrf_token,
                   "tested": f.tested} for f in forms],
        "llm_usage": [{"step": u.decision_step, "model": u.model, "prompt_tokens": u.prompt_tokens,
                       "completion_tokens": u.completion_tokens, "total_tokens": u.total_tokens, "cost_usd": u.cost_usd,
                       "latency_ms": u.latency_ms, "attempts": u.attempts, "success": u.success, "error": u.error}
                      for u in llm],
        "browser_sessions": [{"id": s.id, "status": s.status, "browser_version": s.browser_version, "user_agent": s.user_agent,
                              "started_at": iso(s.started_at), "ended_at": iso(s.ended_at), "pages_loaded": s.pages_loaded,
                              "requests_made": s.requests_made, "requests_blocked": s.requests_blocked,
                              "console_errors": s.console_errors, "network_errors": s.network_errors,
                              "blocked_requests": s.blocked_requests, "error": s.error} for s in sessions],
    }


@router.get("/assessments/{assessment_id}/screenshots/{name}")
def screenshot(assessment_id: str, name: str, db: Session = Depends(get_db)):
    _get(db, assessment_id)
    # Strict allowlist on the filename prevents path traversal.
    import re
    if not re.fullmatch(r"shot_\d{4}\.jpg", name):
        raise NotFoundError("Screenshot not found")
    path = get_settings().screenshots_dir / assessment_id / name
    if not path.is_file():
        raise NotFoundError("Screenshot not found")
    return FileResponse(path, media_type="image/jpeg")
