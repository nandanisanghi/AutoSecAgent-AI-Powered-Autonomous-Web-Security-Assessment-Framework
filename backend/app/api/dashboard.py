"""Dashboard metrics -- computed from the database only (no synthetic numbers)."""
from __future__ import annotations

from collections import defaultdict

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models import Assessment, SecurityFinding
from app.services.serializers import duration_seconds, serialize_assessment

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/metrics")
def metrics(db: Session = Depends(get_db)):
    by_status = dict(db.execute(select(Assessment.status, func.count()).group_by(Assessment.status)).all())
    total = sum(by_status.values())
    findings_total = db.execute(select(func.count()).select_from(SecurityFinding)).scalar_one()
    high = db.execute(select(func.count()).where(SecurityFinding.severity.in_(["critical", "high"]))).scalar_one()
    verified = db.execute(select(func.count()).where(SecurityFinding.verification_status == "verified")).scalar_one()
    finished = db.execute(select(Assessment).where(Assessment.status.in_(["completed", "stopped"]))).scalars().all()
    durations = [d for d in (duration_seconds(a) for a in finished) if d is not None]
    coverages = [a.coverage for a in finished if a.coverage is not None]
    recent = db.execute(select(Assessment).order_by(Assessment.created_at.desc()).limit(6)).scalars().all()
    counts = dict(db.execute(select(SecurityFinding.assessment_id, func.count())
                             .where(SecurityFinding.assessment_id.in_([r.id for r in recent]))
                             .group_by(SecurityFinding.assessment_id)).all()) if recent else {}
    return {
        "total_assessments": total,
        "completed_assessments": by_status.get("completed", 0),
        "active_assessments": sum(by_status.get(s, 0) for s in ("queued", "running", "paused")),
        "failed_assessments": by_status.get("failed", 0),
        "total_findings": findings_total,
        "high_severity_findings": high,
        "verified_findings": verified,
        "average_duration_seconds": round(sum(durations) / len(durations), 1) if durations else None,
        "average_coverage": round(sum(coverages) / len(coverages), 4) if coverages else None,
        "status_breakdown": by_status,
        "recent_assessments": [serialize_assessment(a, findings_count=counts.get(a.id, 0)) for a in recent],
    }


@router.get("/charts")
def charts(db: Session = Depends(get_db)):
    sev = dict(db.execute(select(SecurityFinding.severity, func.count()).group_by(SecurityFinding.severity)).all())
    cat = db.execute(select(SecurityFinding.category, func.count()).group_by(SecurityFinding.category)
                     .order_by(func.count().desc())).all()
    status = dict(db.execute(select(SecurityFinding.verification_status, func.count())
                             .group_by(SecurityFinding.verification_status)).all())
    assessments = db.execute(select(Assessment).order_by(Assessment.created_at)).scalars().all()
    fcount = dict(db.execute(select(SecurityFinding.assessment_id, func.count()).group_by(SecurityFinding.assessment_id)).all())

    history: dict[str, dict[str, int]] = defaultdict(lambda: {"assessments": 0, "findings": 0, "completed": 0, "failed": 0})
    for a in assessments:
        day = (a.created_at.date().isoformat()) if a.created_at else "unknown"
        h = history[day]
        h["assessments"] += 1
        h["findings"] += fcount.get(a.id, 0)
        if a.status in ("completed", "stopped"):
            h["completed"] += 1
        if a.status == "failed":
            h["failed"] += 1
    finished = [a for a in assessments if a.status in ("completed", "stopped", "failed", "cancelled")]
    success = [a for a in finished if a.status in ("completed", "stopped")]
    coverage = [{"name": a.name[:30], "id": a.id, "coverage": round(a.coverage or 0, 4),
                 "page_coverage": (a.stats or {}).get("page_coverage"), "form_coverage": (a.stats or {}).get("form_coverage"),
                 "analysis_coverage": (a.stats or {}).get("analysis_coverage")}
                for a in assessments if a.status in ("completed", "stopped")][-12:]
    order = ["critical", "high", "medium", "low", "informational"]
    return {
        "findings_by_severity": [{"severity": s, "count": sev.get(s, 0)} for s in order],
        "findings_by_category": [{"category": c, "count": n} for c, n in cat],
        "findings_by_status": [{"status": s, "count": status.get(s, 0)} for s in ("verified", "likely", "suspected")],
        "assessment_history": [{"date": d, **v} for d, v in sorted(history.items())],
        "coverage_by_assessment": coverage,
        "success_rate": {"finished": len(finished), "successful": len(success),
                         "rate": round(len(success) / len(finished), 4) if finished else None},
    }
