from app.models import Assessment, AssessmentConfiguration, AssessmentScope, SecurityFinding
from app.reporting.builder import collect_report, render_html, render_pdf
from app.scanner import checks
from app.services.benchmark import score_against_ground_truth
from app.services.findings import upsert_finding


def make_assessment(db, name="report"):
    a = Assessment(name=name, target_url="http://127.0.0.1:8090/", environment="local_lab", authorization_confirmed=True,
                   status="completed")
    a.scope = AssessmentScope(allowed_hosts=["127.0.0.1"], allowed_path_prefixes=["/"], excluded_paths=[], allowed_ports=[8090])
    a.configuration = AssessmentConfiguration()
    db.add(a)
    db.commit()
    return a


def test_upsert_dedupes_and_upgrades_on_independent_observation(db):
    a = make_assessment(db, "dedupe")
    cand = checks.check_security_headers("http://127.0.0.1:8090/", {"content-type": "text/html"})[0]
    f1, ev1 = upsert_finding(db, a.id, cand, independent=False, weights=None)
    assert ev1 == "finding.discovered" and f1.verification_status == "likely"
    again = checks.check_security_headers("http://127.0.0.1:8090/", {"content-type": "text/html"})[0]
    f2, ev2 = upsert_finding(db, a.id, again, independent=False, weights=None)
    assert f2.id == f1.id and ev2 is None  # same URL, not independent -> unchanged
    other = checks.check_security_headers("http://127.0.0.1:8090/other", {"content-type": "text/html"})[0]
    f3, ev3 = upsert_finding(db, a.id, other, independent=False, weights=None)
    db.commit()
    assert f3.id == f1.id and ev3 == "finding.updated" and f3.verification_status == "verified" and f3.occurrences == 2
    assert db.query(SecurityFinding).filter_by(assessment_id=a.id).count() == 1


def test_capped_checks_never_verified(db):
    a = make_assessment(db, "cap")
    form = {"action": "http://127.0.0.1:8090/c", "method": "POST", "inputs": [{"name": "m", "type": "text"}]}
    cand = checks.check_form("http://127.0.0.1:8090/c", form)[0]
    cand.reproducibility = 1.0
    f, _ = upsert_finding(db, a.id, cand, independent=True, weights=None)
    assert f.check_id == "missing_csrf_token" and f.verification_status != "verified"


def test_reports_render_all_formats(db):
    a = make_assessment(db, "render <script>")
    for c in checks.check_cookies("http://127.0.0.1:8090/", ["sessionid=1; Path=/"]):
        upsert_finding(db, a.id, c, independent=False, weights=None)
    db.commit()
    r = collect_report(db, a.id)
    for key in ("executive_summary", "scope_and_methodology", "statistics", "findings_summary", "findings", "risk_analysis",
                "remediation_recommendations", "limitations", "conclusion", "disclaimer"):
        assert key in r
    assert "does not guarantee complete vulnerability detection" in r["disclaimer"]
    html = render_html(r)
    assert "<script>" not in html and "render &lt;script&gt;" in html  # output encoding
    pdf = render_pdf(r)
    assert pdf[:4] == b"%PDF" and len(pdf) > 2000


def test_ground_truth_scoring():
    gt = {"expected": [{"check_id": "a"}, {"check_id": "b", "path_regex": "^/x"}], "tolerated": [{"check_id": "t"}]}
    fs = [{"check_id": "a", "affected_url": "http://h/", "title": "A"},
          {"check_id": "b", "affected_url": "http://h/y", "title": "B"},
          {"check_id": "t", "affected_url": "http://h/", "title": "T"}]
    s = score_against_ground_truth(fs, gt)
    assert s["true_positives"] == 1 and s["false_positives"] == 1 and s["recall"] == 0.5
