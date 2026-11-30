"""Finding persistence with deduplication and confidence re-scoring."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.evaluation.confidence import score_confidence
from app.models import Evidence, SecurityFinding, utcnow
from app.scanner.checks import FindingCandidate

MAX_EVIDENCE_PER_FINDING = 6


def serialize_finding(f: SecurityFinding, with_evidence: bool = False) -> dict[str, Any]:
    out = {
        "id": f.id,
        "assessment_id": f.assessment_id,
        "check_id": f.check_id,
        "title": f.title,
        "category": f.category,
        "owasp": f.owasp,
        "cwe": f.cwe,
        "severity": f.severity,
        "affected_url": f.affected_url,
        "description": f.description,
        "detection_method": f.detection_method,
        "confidence": f.confidence,
        "confidence_components": f.confidence_components,
        "verification_status": f.verification_status,
        "remediation": f.remediation,
        "occurrences": f.occurrences,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "updated_at": f.updated_at.isoformat() if f.updated_at else None,
    }
    if with_evidence:
        out["evidence"] = [
            {"id": e.id, "kind": e.kind, "summary": e.summary, "data": e.data,
             "created_at": e.created_at.isoformat() if e.created_at else None}
            for e in f.evidence
        ]
    return out


def upsert_finding(db: Session, assessment_id: str, cand: FindingCandidate, *, independent: bool,
                   weights: dict[str, float] | None) -> tuple[SecurityFinding, str | None]:
    """Insert or merge a finding. Returns (finding, event_type or None if unchanged)."""
    existing = db.execute(
        select(SecurityFinding).where(SecurityFinding.assessment_id == assessment_id,
                                      SecurityFinding.finding_key == cand.key)
    ).scalar_one_or_none()
    info = cand.info
    if existing is None:
        conf = score_confidence(cand.detection, cand.evidence_quality, cand.reproducibility, weights, cap_status=info.cap_status)
        f = SecurityFinding(
            assessment_id=assessment_id, finding_key=cand.key, check_id=cand.check_id, title=cand.title[:300],
            category=info.category, owasp=info.owasp, cwe=info.cwe, severity=cand.severity, affected_url=cand.url[:2048],
            description=cand.description, detection_method=cand.detection_method, confidence=conf.value,
            confidence_components=conf.components, verification_status=conf.status, remediation=info.remediation,
        )
        db.add(f)
        db.flush()
        for ev in cand.evidence[:MAX_EVIDENCE_PER_FINDING]:
            db.add(Evidence(finding_id=f.id, kind=ev["kind"], summary=ev["summary"][:500], data=ev.get("data", {})))
        db.flush()
        return f, "finding.discovered"

    old = existing.confidence_components or {}
    different_url = cand.url != existing.affected_url
    reproduced = independent or different_url
    d = max(float(old.get("D", 0)), cand.detection)
    e = max(float(old.get("E", 0)), cand.evidence_quality)
    r = max(float(old.get("R", 0)), cand.reproducibility, 1.0 if reproduced else 0.0)
    conf = score_confidence(d, e, r, weights, cap_status=info.cap_status)
    changed = conf.status != existing.verification_status or abs(conf.value - existing.confidence) > 1e-6
    if reproduced:
        existing.occurrences += 1
        n_ev = len(existing.evidence)
        if n_ev < MAX_EVIDENCE_PER_FINDING:
            for ev in cand.evidence[: MAX_EVIDENCE_PER_FINDING - n_ev]:
                summary = ev["summary"] + (" (independent re-observation)" if independent else f" (also seen at {cand.url})")
                db.add(Evidence(finding_id=existing.id, kind=ev["kind"], summary=summary[:500], data=ev.get("data", {})))
    existing.confidence = conf.value
    existing.confidence_components = conf.components
    existing.verification_status = conf.status
    existing.updated_at = utcnow()
    db.flush()
    return existing, ("finding.updated" if changed else None)


def mark_not_reproduced(db: Session, assessment_id: str, key: str, weights: dict[str, float] | None) -> SecurityFinding | None:
    f = db.execute(select(SecurityFinding).where(SecurityFinding.assessment_id == assessment_id,
                                                  SecurityFinding.finding_key == key)).scalar_one_or_none()
    if f is None or f.verification_status == "verified":
        return None
    c = f.confidence_components or {}
    conf = score_confidence(float(c.get("D", 0)), float(c.get("E", 0)), 0.0, weights)
    f.confidence, f.confidence_components, f.verification_status = conf.value, conf.components, conf.status
    db.add(Evidence(finding_id=f.id, kind="verification", summary="Independent re-check did not reproduce this finding", data={}))
    db.flush()
    return f
