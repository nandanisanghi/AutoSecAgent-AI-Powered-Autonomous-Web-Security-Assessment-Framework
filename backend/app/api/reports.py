"""Report download endpoints."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.reporting.builder import collect_report, render_html, render_pdf

router = APIRouter(prefix="/api/reports", tags=["reports"])


def _filename(report: dict, ext: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_-]+", "-", report["assessment"]["name"]).strip("-")[:60] or "assessment"
    return f"autosecagent-{slug}-{report['assessment']['id'][:8]}.{ext}"


@router.get("/{assessment_id}/json")
def report_json(assessment_id: str, download: bool = False, db: Session = Depends(get_db)):
    r = collect_report(db, assessment_id)
    headers = {"Content-Disposition": f'attachment; filename="{_filename(r, "json")}"'} if download else {}
    return JSONResponse(r, headers=headers)


@router.get("/{assessment_id}/html")
def report_html(assessment_id: str, download: bool = False, db: Session = Depends(get_db)):
    r = collect_report(db, assessment_id)
    headers = {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
               "X-Content-Type-Options": "nosniff"}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="{_filename(r, "html")}"'
    return HTMLResponse(render_html(r), headers=headers)


@router.get("/{assessment_id}/pdf")
def report_pdf(assessment_id: str, db: Session = Depends(get_db)):
    r = collect_report(db, assessment_id)
    return Response(render_pdf(r), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{_filename(r, "pdf")}"'})
