"""Report generation: JSON, HTML (Jinja2, autoescaped) and PDF (ReportLab)."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.errors import NotFoundError
from app.models import AgentAction, AgentDecision, Assessment, LLMUsage, SecurityFinding
from app.scanner.catalog import SEVERITY_ORDER
from app.services.findings import serialize_finding
from app.services.serializers import serialize_assessment

TEMPLATES = Path(__file__).parent / "templates"
_env = Environment(loader=FileSystemLoader(str(TEMPLATES)), autoescape=select_autoescape(["html", "xml"]))

DISCLAIMER = ("This report was produced by an automated, non-destructive assessment of an explicitly authorized target. "
              "Automated assessment does not guarantee complete vulnerability detection: absence of a finding is not "
              "evidence of absence of a vulnerability. Suspected and likely findings require manual confirmation.")

METHODOLOGY = [
    "Scope validation: the target and every navigation, sub-request and redirect were checked against the approved "
    "host/path/port scope with SSRF and DNS-rebinding protections.",
    "Reconnaissance: an isolated headless Chromium session recorded headers, cookies, DOM structure, forms, links and technologies.",
    "Decision-making: the assessment was modelled as a Markov Decision Process; actions were selected by the configured "
    "strategy (rule-based baseline, MDP weighted-utility epsilon-greedy policy, or LLM selection among MDP-shortlisted actions) "
    "and every proposal was approved by a deterministic policy engine.",
    "Access control: with authorized test accounts, each account signs in once in an isolated session and "
    "resources linked only for the higher-privileged role are re-requested as the lower-privileged role and anonymously.",
    "Testing: passive checks (headers, cookies, disclosure, transport, forms, page source) and benign probes only "
    "(a non-executing marker tag for reflection; a single quote for database-error disclosure with baseline comparison).",
    "Verification: findings were re-observed with independent requests where possible; confidence = aD + bE + gR "
    "(detection consistency, evidence quality, reproducibility).",
]

LIMITATIONS = [
    "Only server-rendered responses to benign probes were analysed; DOM-only (client-side) sinks may be missed.",
    "Role-based access checks run only when authorized test accounts are supplied; they compare one higher- and one "
    "lower-privileged account on resources linked for the higher role, so unlinked endpoints and horizontal "
    "(same-role, other-user) access are not covered.",
    "Exploration is bounded by depth, action, request and time budgets; unreached pages were not tested.",
    "Heuristic indicators (missing CSRF token, autocomplete) can be false positives where other defences exist.",
    "No exploitation was attempted; severity reflects potential impact, not demonstrated impact.",
]


def collect_report(db: Session, assessment_id: str) -> dict[str, Any]:
    a = db.get(Assessment, assessment_id)
    if a is None:
        raise NotFoundError("Assessment not found")
    findings = db.execute(select(SecurityFinding).options(selectinload(SecurityFinding.evidence))
                          .where(SecurityFinding.assessment_id == a.id)).scalars().all()
    findings = sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), -f.confidence))
    n_actions = len(db.execute(select(AgentAction.id).where(AgentAction.assessment_id == a.id)).all())
    n_decisions = len(db.execute(select(AgentDecision.id).where(AgentDecision.assessment_id == a.id)).all())
    usage = db.execute(select(LLMUsage).where(LLMUsage.assessment_id == a.id)).scalars().all()
    sev_counts = {s: 0 for s in ("critical", "high", "medium", "low", "informational")}
    status_counts = {"verified": 0, "likely": 0, "suspected": 0}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        status_counts[f.verification_status] = status_counts.get(f.verification_status, 0) + 1
    meta = serialize_assessment(a, findings_count=len(findings), detail=True)
    stats = a.stats or {}
    risk = "High" if sev_counts["critical"] or sev_counts["high"] else "Medium" if sev_counts["medium"] else "Low"
    exec_summary = (
        f"AutoSecAgent assessed {a.target_url} ({a.environment}) using the '{a.strategy}' strategy and '{a.profile}' profile. "
        f"The assessment ended with status '{a.status}'"
        + (f" ({a.stop_reason})" if a.stop_reason else "")
        + f". {stats.get('pages_visited', a.pages_visited)} page(s) were visited and {stats.get('actions', a.actions_executed)} "
        f"agent action(s) executed. {len(findings)} finding(s) were recorded "
        f"({status_counts['verified']} verified, {status_counts['likely']} likely, {status_counts['suspected']} suspected); "
        f"{sev_counts['critical'] + sev_counts['high']} are high or critical severity. Overall indicative risk: {risk}."
    )
    if a.status == "failed":
        exec_summary += f" NOTE: the assessment failed ({a.error_message}); results are incomplete."
    return {
        "report_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "AutoSecAgent",
        "assessment": meta,
        "executive_summary": exec_summary,
        "overall_risk": risk,
        "scope_and_methodology": {"scope": meta.get("scope"), "configuration": meta.get("configuration"), "methodology": METHODOLOGY},
        "statistics": {**stats, "actions_recorded": n_actions, "decisions_recorded": n_decisions,
                       "llm_calls": len(usage), "llm_tokens": sum(u.total_tokens for u in usage),
                       "llm_cost_usd": round(sum(u.cost_usd for u in usage), 6)},
        "findings_summary": {"by_severity": sev_counts, "by_status": status_counts, "total": len(findings)},
        "findings": [serialize_finding(f, with_evidence=True) for f in findings],
        "risk_analysis": _risk_analysis(findings),
        "remediation_recommendations": _recommendations(findings),
        "limitations": LIMITATIONS,
        "conclusion": _conclusion(findings, a.status),
        "disclaimer": DISCLAIMER,
    }


def _risk_analysis(findings: list[SecurityFinding]) -> list[dict[str, Any]]:
    by_cat: dict[str, list[SecurityFinding]] = {}
    for f in findings:
        by_cat.setdefault(f.category, []).append(f)
    out = []
    for cat, items in by_cat.items():
        top = max(items, key=lambda f: SEVERITY_ORDER.get(f.severity, 0))
        out.append({"category": cat, "owasp": top.owasp, "count": len(items), "highest_severity": top.severity,
                    "verified": sum(1 for f in items if f.verification_status == "verified")})
    return sorted(out, key=lambda r: -SEVERITY_ORDER.get(r["highest_severity"], 0))


def _recommendations(findings: list[SecurityFinding]) -> list[dict[str, str]]:
    seen: dict[str, dict[str, str]] = {}
    for f in findings:
        if f.check_id not in seen:
            seen[f.check_id] = {"title": f.title.split(" (")[0], "severity": f.severity, "remediation": f.remediation}
    return sorted(seen.values(), key=lambda r: -SEVERITY_ORDER.get(r["severity"], 0))


def _conclusion(findings: list[SecurityFinding], status: str) -> str:
    if not findings:
        return ("No issues were detected within the explored scope and budget. This does not prove the application is secure; "
                "consider manual testing and a larger exploration budget.")
    hi = [f for f in findings if f.severity in ("critical", "high")]
    txt = f"{len(findings)} issue(s) were identified."
    if hi:
        txt += f" Prioritise the {len(hi)} high/critical item(s), starting with verified ones, then address configuration hardening."
    else:
        txt += " No high-severity issues were found; address the configuration hardening items."
    if status != "completed":
        txt += f" The assessment ended as '{status}', so coverage may be partial."
    return txt


def render_html(report: dict[str, Any]) -> str:
    return _env.get_template("report.html").render(r=report)


def render_pdf(report: dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"AutoSecAgent report - {report['assessment']['name']}", author="AutoSecAgent")
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], textColor=colors.HexColor("#0b3d91"))
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], textColor=colors.HexColor("#0b3d91"), spaceBefore=10)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], spaceBefore=8)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, leading=10, textColor=colors.HexColor("#444444"))
    sev_color = {"critical": "#7f1d1d", "high": "#dc2626", "medium": "#d97706", "low": "#2563eb", "informational": "#6b7280"}

    def P(text: Any, style=body) -> Paragraph:
        return Paragraph(escape(str(text if text is not None else "")), style)

    def table(rows: list[list[Any]], widths=None) -> Table:
        t = Table([[P(c, small) for c in r] for r in rows], colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8eefc")),
                               ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c7d2fe")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        return t

    a = report["assessment"]
    st = report["statistics"]
    story: list[Any] = [P("AutoSecAgent Security Assessment Report", h1), P(a["name"], h3),
                        P(f"Target: {a['target_url']}  |  Environment: {a['environment']}  |  Status: {a['status']}"),
                        P(f"Generated: {report['generated_at']}", small), Spacer(1, 6),
                        P("Executive summary", h2), P(report["executive_summary"]),
                        P("Scope and methodology", h2)]
    scope = report["scope_and_methodology"].get("scope") or {}
    story.append(table([["Allowed hosts", "Path prefixes", "Excluded", "Ports"],
                        [", ".join(scope.get("allowed_hosts", [])), ", ".join(scope.get("allowed_path_prefixes", [])),
                         ", ".join(scope.get("excluded_paths", [])) or "-", ", ".join(map(str, scope.get("allowed_ports", [])))]]))
    for m in report["scope_and_methodology"]["methodology"]:
        story.append(P(f"• {m}"))
    story.append(P("Assessment statistics", h2))
    keys = [("Strategy", "strategy"), ("LLM mode", "llm_mode"), ("Duration (s)", "duration_seconds"), ("Actions", "actions"),
            ("Pages visited", "pages_visited"), ("Endpoints discovered", "endpoints_discovered"), ("Forms", "forms_discovered"),
            ("Fields tested", "fields_tested"), ("Unique states", "unique_states"), ("Coverage", "coverage"),
            ("Requests made", "requests_made"), ("Requests blocked by scope", "requests_blocked"),
            ("LLM tokens", "llm_tokens"), ("LLM cost (USD)", "llm_cost_usd")]
    story.append(table([["Metric", "Value"]] + [[k, st.get(v, "-")] for k, v in keys], widths=[70 * mm, 90 * mm]))
    fs = report["findings_summary"]
    story.append(P("Findings summary", h2))
    story.append(table([["Critical", "High", "Medium", "Low", "Info", "Verified", "Likely", "Suspected"],
                        [fs["by_severity"].get(s, 0) for s in ("critical", "high", "medium", "low", "informational")]
                        + [fs["by_status"].get(s, 0) for s in ("verified", "likely", "suspected")]]))
    if report["findings"]:
        story.append(Spacer(1, 4))
        story.append(table([["#", "Severity", "Title", "Status", "Conf."]] +
                           [[i + 1, f["severity"], f["title"], f["verification_status"], f["confidence"]]
                            for i, f in enumerate(report["findings"])], widths=[8 * mm, 20 * mm, 95 * mm, 20 * mm, 14 * mm]))
    story.append(P("Risk analysis", h2))
    story.append(table([["Category", "OWASP", "Count", "Highest", "Verified"]] +
                       [[r["category"], r["owasp"], r["count"], r["highest_severity"], r["verified"]] for r in report["risk_analysis"]]
                       or [["-", "-", 0, "-", 0]]))
    story.append(PageBreak())
    story.append(P("Detailed findings", h2))
    for i, f in enumerate(report["findings"], 1):
        color = sev_color.get(f["severity"], "#333333")
        story.append(Paragraph(f"<font color='{color}'>[{escape(f['severity'].upper())}]</font> {i}. {escape(f['title'])}", h3))
        story.append(P(f"Category: {f['category']} | {f['owasp']} | {f['cwe'] or ''} | Status: {f['verification_status']} | "
                       f"Confidence: {f['confidence']} (D={f['confidence_components'].get('D')}, E={f['confidence_components'].get('E')}, "
                       f"R={f['confidence_components'].get('R')})", small))
        story.append(P(f"Affected URL: {f['affected_url']}", small))
        story.append(P(f["description"]))
        story.append(P(f"Detection method: {f['detection_method']}", small))
        for ev in f.get("evidence", [])[:4]:
            data = ", ".join(f"{k}={str(v)[:160]}" for k, v in (ev.get("data") or {}).items())[:600]
            story.append(P(f"Evidence [{ev['kind']}]: {ev['summary']} — {data}", small))
        story.append(P(f"Remediation: {f['remediation']}"))
    story.append(P("Remediation recommendations", h2))
    for r in report["remediation_recommendations"]:
        story.append(P(f"• [{r['severity']}] {r['title']}: {r['remediation']}"))
    story.append(P("Limitations", h2))
    for l in report["limitations"]:
        story.append(P(f"• {l}"))
    story.append(P("Conclusion", h2))
    story.append(P(report["conclusion"]))
    story.append(Spacer(1, 8))
    story.append(P("Disclaimer: " + report["disclaimer"], small))

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#666666"))
        canvas.drawString(18 * mm, 10 * mm, "AutoSecAgent — automated assessment; manual confirmation recommended")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
