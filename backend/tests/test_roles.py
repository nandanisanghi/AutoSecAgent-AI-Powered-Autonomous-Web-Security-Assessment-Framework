"""Role-based access-control checks with authorized test accounts."""
import json
import time
from pathlib import Path

import pytest

from app.agent.decision.actions import Action, generate_candidates, privileged_candidates
from app.agent.execution.policy import PolicyEngine
from app.scanner import checks
from app.services.benchmark import score_against_ground_truth
from app.services.credentials import vault
from tests.conftest import H, PROJECT
from tests.test_mdp import TARGET, kb_with_page, scope

LAB_ACCOUNTS = json.loads((PROJECT / "lab" / "vulnerable_demo_app" / "test_accounts.json").read_text())["accounts"]


def accounts_payload(base_url: str, **override):
    out = []
    for a in LAB_ACCOUNTS:
        d = {"role": a["role"], "privilege": a["privilege"], "login_url": base_url + "login", "username": a["username"],
             "password": a["password"]}
        d.update(override.get(a["role"], {}))
        out.append(d)
    return out


def r(status=200, url="http://h/manage/reports", body="<table>data</table>", final=None):
    final = final or url
    return {"status": status, "final_url": final, "body": body, "granted": checks.access_granted(url, status, final, body)}


# ---------------------------------------------------------------- analyzer
def test_access_granted_heuristic():
    assert checks.access_granted("http://h/x", 200, "http://h/x", "<p>report</p>")
    assert not checks.access_granted("http://h/x", 403, "http://h/x", "denied")
    assert not checks.access_granted("http://h/x", 200, "http://h/login", "<form>")  # redirected to login
    assert not checks.access_granted("http://h/x", 200, "http://h/x", "<p>Access denied: administrators only</p>")


def test_role_violation_detected_only_on_matching_pattern():
    url = "http://h/manage/reports"
    anon_denied = r(200, url, "<input type=password>", final="http://h/login")
    low_dev = {"score": 0.05}
    hit = checks.analyze_role_access(url, high_role="admin", low_role="user", high=r(url=url), low=r(url=url),
                                     anon=anon_denied, deviation=low_dev)
    assert [f.check_id for f in hit] == ["role_access_violation"]
    assert "user" in hit[0].title
    # low role denied -> enforced, no finding
    assert not checks.analyze_role_access(url, high_role="admin", low_role="user", high=r(url=url), low=r(403, url, "Forbidden"),
                                          anon=anon_denied, deviation=None)
    # anonymous also allowed -> public page, not a role issue (covered by other checks)
    assert not checks.analyze_role_access(url, high_role="admin", low_role="user", high=r(url=url), low=r(url=url),
                                          anon=r(url=url), deviation=low_dev)
    # very different content per role -> role-aware rendering, not flagged
    assert not checks.analyze_role_access(url, high_role="admin", low_role="user", high=r(url=url), low=r(url=url),
                                          anon=anon_denied, deviation={"score": 0.8})


# ---------------------------------------------------------------- candidates / policy
def test_privileged_candidates_are_high_minus_low_without_logout():
    kb = kb_with_page()
    assert privileged_candidates(kb) == []  # no sessions yet
    kb.role_sessions = {"admin": "high", "user": "low"}
    kb.role_links = {"admin": {TARGET + "account", TARGET + "manage/users", TARGET + "logout"},
                     "user": {TARGET + "account"}}
    assert privileged_candidates(kb) == [TARGET + "manage/users"]
    kb.role_checked.add(TARGET + "manage/users")
    assert privileged_candidates(kb) == []


def test_one_login_attempt_per_account_enforced():
    kb = kb_with_page()
    kb.test_accounts = [{"role": "admin", "privilege": "high", "login_url": TARGET + "login", "username": "x"}]
    pol = PolicyEngine(scope(), "standard", max_depth=2)
    login = Action("role_login", "admin", {"login_url": TARGET + "login"})
    assert login.id in {a.id for a in generate_candidates(kb, "standard")}
    assert pol.validate(login, kb, 10).approved
    kb.role_login_attempted.add("admin")
    assert not pol.validate(login, kb, 10).approved
    assert not pol.validate(Action("role_login", "ghost", {"login_url": TARGET + "login"}), kb, 10).approved
    assert not pol.validate(Action("role_login", "admin", {"login_url": "https://evil.example/login"}), kb, 10).approved
    assert "role_login" not in {a.type for a in generate_candidates(kb, "passive")}


def test_ground_truth_role_item_only_scored_with_accounts():
    gt = {"expected": [{"check_id": "a"}, {"check_id": "role_access_violation", "requires_test_accounts": True}]}
    fs = [{"check_id": "a", "affected_url": "http://h/", "title": "A"}]
    assert score_against_ground_truth(fs, gt)["recall"] == 1.0
    assert score_against_ground_truth(fs, gt, with_test_accounts=True)["recall"] == 0.5


# ---------------------------------------------------------------- API validation / secrecy
def base(lab_url, **kw):
    p = {"name": "roles", "target_url": lab_url, "authorization_confirmed": True}
    p.update(kw)
    return p


def test_account_validation(client, lab_url):
    one = accounts_payload(lab_url)[:1]
    assert client.post("/api/assessments", headers=H, json=base(lab_url, test_accounts=one)).status_code == 422
    out = accounts_payload(lab_url, user={"login_url": "https://example.com/login"})
    resp = client.post("/api/assessments", headers=H, json=base(lab_url, test_accounts=out))
    assert resp.status_code == 422 and resp.json()["error"]["code"] == "scope_violation"
    passive = client.post("/api/assessments", headers=H, json=base(lab_url, profile="passive", test_accounts=accounts_payload(lab_url)))
    assert passive.status_code == 422
    bad = client.post("/api/assessments", headers=H, json=base(lab_url, test_accounts=accounts_payload(lab_url, user={"password": ""})))
    assert bad.status_code == 422 and "lab-" not in bad.text  # validation errors never echo passwords


def test_passwords_kept_in_memory_only(client, lab_url, db):
    from app.models import AssessmentConfiguration

    resp = client.post("/api/assessments", headers=H, json=base(lab_url, test_accounts=accounts_payload(lab_url)))
    assert resp.status_code == 201
    aid = resp.json()["id"]
    assert all(a["password"] not in resp.text for a in LAB_ACCOUNTS)
    assert {t["role"] for t in resp.json()["configuration"]["test_accounts"]} == {"admin", "user"}
    cfg = db.query(AssessmentConfiguration).filter_by(assessment_id=aid).one()
    assert all("password" not in t for t in cfg.test_accounts)
    assert vault.get(aid) == {a["role"]: a["password"] for a in LAB_ACCOUNTS}
    assert client.delete(f"/api/assessments/{aid}", headers=H).status_code == 204
    assert not vault.has(aid)


# ---------------------------------------------------------------- end to end
@pytest.mark.integration
@pytest.mark.browser
def test_role_based_assessment_end_to_end(client, lab_url):
    from tests.conftest import _TMP

    resp = client.post("/api/assessments", headers=H, json=base(lab_url, name="roles-e2e", max_actions=150, request_delay_ms=0,
                                                                 strategy="mdp_adaptive", test_accounts=accounts_payload(lab_url)))
    aid = resp.json()["id"]
    client.post(f"/api/assessments/{aid}/start", headers=H)
    deadline = time.time() + 240
    while time.time() < deadline and client.get(f"/api/assessments/{aid}").json()["status"] in ("queued", "running"):
        time.sleep(0.5)
    a = client.get(f"/api/assessments/{aid}").json()
    assert a["status"] == "completed", a["error_message"]
    act = client.get(f"/api/assessments/{aid}/activity").json()
    logins = [x for x in act["actions"] if x["action_type"] == "role_login"]
    assert len(logins) == 2 and all(x["result_summary"]["logged_in"] for x in logins)
    checked = {x["target"]: x["result_summary"]["verdict"] for x in act["actions"] if x["action_type"] == "role_access_check"}
    assert checked.get(lab_url + "manage/reports") == "violation"
    assert checked.get(lab_url + "manage/users") == "enforced"
    assert checked.get(lab_url + "manage/audit") == "enforced"
    roles = [f for f in client.get(f"/api/assessments/{aid}/findings").json()["items"] if f["check_id"] == "role_access_violation"]
    assert [f["affected_url"] for f in roles] == [lab_url + "manage/reports"]
    assert roles[0]["verification_status"] == "verified"
    assert not vault.has(aid)  # wiped after the run
    # secrets never persisted or emitted anywhere
    events = client.get(f"/api/assessments/{aid}/events", params={"limit": 2000}).text
    report = client.get(f"/api/reports/{aid}/json").text
    db_bytes = b"".join(p.read_bytes() for p in Path(_TMP).glob("test.db*"))
    for acct in LAB_ACCOUNTS:
        assert acct["password"] not in events and acct["password"] not in report and acct["password"] not in json.dumps(act)
        assert acct["password"].encode() not in db_bytes
