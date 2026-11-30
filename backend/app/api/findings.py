"""Findings explorer API."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session, selectinload

from app.core.errors import NotFoundError
from app.database.session import get_db
from app.models import Assessment, SecurityFinding
from app.services.findings import serialize_finding

router = APIRouter(prefix="/api/findings", tags=["findings"])

SEVERITY_RANK = case(
    (SecurityFinding.severity == "critical", 4), (SecurityFinding.severity == "high", 3),
    (SecurityFinding.severity == "medium", 2), (SecurityFinding.severity == "low", 1), else_=0,
)
SORTS = {
    "severity": SEVERITY_RANK.desc(),
    "-severity": SEVERITY_RANK.asc(),
    "category": SecurityFinding.category.asc(),
    "-category": SecurityFinding.category.desc(),
    "confidence": SecurityFinding.confidence.desc(),
    "created": SecurityFinding.created_at.desc(),
}


@router.get("")
def list_findings(
    db: Session = Depends(get_db),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
    q: str | None = Query(None, max_length=200),
    severity: list[str] | None = Query(None),
    category: str | None = Query(None, max_length=120),
    status: str | None = Query(None, max_length=16),
    assessment_id: str | None = Query(None, max_length=32),
    sort: str = Query("severity"),
):
    stmt = select(SecurityFinding)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(SecurityFinding.title.ilike(like) | SecurityFinding.affected_url.ilike(like)
                          | SecurityFinding.description.ilike(like))
    if severity:
        stmt = stmt.where(SecurityFinding.severity.in_(severity))
    if category:
        stmt = stmt.where(SecurityFinding.category == category)
    if status:
        stmt = stmt.where(SecurityFinding.verification_status == status)
    if assessment_id:
        stmt = stmt.where(SecurityFinding.assessment_id == assessment_id)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    order = SORTS.get(sort, SORTS["severity"])
    rows = db.execute(stmt.order_by(order, SecurityFinding.created_at.desc()).offset((page - 1) * page_size).limit(page_size)).scalars().all()
    names = dict(db.execute(select(Assessment.id, Assessment.name).where(Assessment.id.in_({r.assessment_id for r in rows}))).all()) if rows else {}
    items = []
    for r in rows:
        d = serialize_finding(r)
        d["assessment_name"] = names.get(r.assessment_id)
        items.append(d)
    categories = [c for (c,) in db.execute(select(SecurityFinding.category).distinct().order_by(SecurityFinding.category)).all()]
    return {"items": items, "total": total, "page": page, "page_size": page_size, "categories": categories}


@router.get("/{finding_id}")
def get_finding(finding_id: str, db: Session = Depends(get_db)):
    f = db.execute(select(SecurityFinding).options(selectinload(SecurityFinding.evidence))
                   .where(SecurityFinding.id == finding_id)).scalar_one_or_none()
    if f is None:
        raise NotFoundError("Finding not found")
    out = serialize_finding(f, with_evidence=True)
    a = db.get(Assessment, f.assessment_id)
    out["assessment_name"] = a.name if a else None
    return out
