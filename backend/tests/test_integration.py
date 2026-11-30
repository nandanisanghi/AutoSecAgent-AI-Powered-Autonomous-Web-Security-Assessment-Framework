"""End-to-end: API -> runner -> Playwright -> lab app -> findings -> events -> reports."""
import time

import pytest

from tests.conftest import H

pytestmark = [pytest.mark.integration, pytest.mark.browser]


def wait_status(client, aid, statuses, timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        a = client.get(f"/api/assessments/{aid}").json()
        if a["status"] in statuses:
            return a
        time.sleep(0.3)
    raise AssertionError(f"timeout waiting for {statuses}; last={a['status']}")


def create(client, lab_url, **kw):
    body = {"name": "it", "target_url": lab_url, "authorization_confirmed": True, "max_actions": 120, "max_depth": 3,
            "timeout_seconds": 240, "request_delay_ms": 0}
    body.update(kw)
    r = client.post("/api/assessments", headers=H, json=body)
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_full_assessment_detects_lab_scenarios(client, lab_url):
    # This test checks detection capability, so the budget covers the whole lab. Action order depends on observed
    # latency (cost term of the reward), so a tight budget can push individual probes past the cutoff;
    # efficiency under tight budgets is measured by the benchmark instead.
    aid = create(client, lab_url, name="e2e-mdp", strategy="mdp_adaptive", max_actions=180)
    assert client.post(f"/api/assessments/{aid}/start", headers=H).status_code == 202
    a = wait_status(client, aid, {"completed", "failed", "stopped"})
    assert a["status"] == "completed", a["error_message"]
    fs = client.get(f"/api/assessments/{aid}/findings").json()["items"]
    found = {f["check_id"] for f in fs}
    for expected in ("missing_csp", "cookie_no_httponly", "server_version_disclosure", "error_disclosure",
                     "reflected_input", "sql_error_disclosure", "missing_csrf_token", "password_in_get", "secret_in_source"):
        assert expected in found, f"{expected} not detected; got {sorted(found)}"
    # the hardened control page must not produce an unencoded-reflection finding
    assert not any(f["check_id"] == "reflected_input" and "/secure" in f["affected_url"] for f in fs)
    assert any(f["verification_status"] == "verified" for f in fs)
    stats = a["stats"]
    assert stats["pages_visited"] >= 8 and stats["requests_blocked"] >= 1 and stats["llm_mode"] == "disabled"
    act = client.get(f"/api/assessments/{aid}/activity").json()
    assert all(d["policy_verdict"] in ("approved", "rejected") for d in act["decisions"])
    assert act["decisions"] and act["decisions"][0]["source"] == "mdp"
    assert any(b["reason"].startswith("out-of-scope") for b in act["browser_sessions"][0]["blocked_requests"])
    types = {e["type"] for e in client.get(f"/api/assessments/{aid}/events", params={"limit": 2000}).json()["items"]}
    assert {"assessment.started", "browser.navigation", "agent.action_selected", "finding.discovered",
            "assessment.completed"} <= types
    assert client.get(f"/api/reports/{aid}/pdf").content[:4] == b"%PDF"
    finding = client.get(f"/api/findings/{fs[0]['id']}").json()
    assert finding["evidence"]


def test_pause_resume_stop_lifecycle(client, lab_url):
    aid = create(client, lab_url, name="lifecycle", max_actions=200, strategy="rule_based")
    client.post(f"/api/assessments/{aid}/start", headers=H)
    wait_status(client, aid, {"running"})
    assert client.post(f"/api/assessments/{aid}/pause", headers=H).status_code == 202
    a = wait_status(client, aid, {"paused"}, timeout=60)
    n = a["actions_executed"]
    time.sleep(1.5)
    assert client.get(f"/api/assessments/{aid}").json()["actions_executed"] == n  # really paused
    assert client.post(f"/api/assessments/{aid}/resume", headers=H).status_code == 202
    wait_status(client, aid, {"running"}, timeout=30)
    assert client.post(f"/api/assessments/{aid}/stop", headers=H).status_code == 202
    a = wait_status(client, aid, {"stopped", "completed"}, timeout=60)
    assert a["stop_reason"] in ("Stopped by user",) or a["status"] == "completed"
    types = [e["type"] for e in client.get(f"/api/assessments/{aid}/events", params={"limit": 2000}).json()["items"]]
    assert "assessment.paused" in types and "assessment.resumed" in types


def test_cancel_running(client, lab_url):
    aid = create(client, lab_url, name="cancel", max_actions=200, strategy="rule_based")
    client.post(f"/api/assessments/{aid}/start", headers=H)
    wait_status(client, aid, {"running"})
    client.post(f"/api/assessments/{aid}/cancel", headers=H)
    a = wait_status(client, aid, {"cancelled"}, timeout=60)
    assert a["status"] == "cancelled"
    # browser session must be closed
    act = client.get(f"/api/assessments/{aid}/activity").json()
    assert act["browser_sessions"][0]["ended_at"] is not None


def test_websocket_replays_history(client, lab_url):
    aid = create(client, lab_url, name="ws", max_actions=6, strategy="rule_based")
    client.post(f"/api/assessments/{aid}/start", headers=H)
    wait_status(client, aid, {"completed", "stopped"})
    with client.websocket_connect(f"/ws/assessments/{aid}?after=0") as ws:
        seen = []
        while True:
            msg = ws.receive_json()
            if msg["type"] == "stream.ready":
                break
            seen.append(msg)
    assert seen[0]["type"] == "assessment.created"
    assert [m["seq"] for m in seen] == sorted(m["seq"] for m in seen)
    assert any(m["type"] == "assessment.completed" for m in seen)
    last = seen[3]["seq"]
    with client.websocket_connect(f"/ws/assessments/{aid}?after={last}") as ws:
        first = ws.receive_json()
        assert first["seq"] > last  # reconnect resumes after last seen event


def test_passive_profile_sends_no_probes(client, lab_url):
    aid = create(client, lab_url, name="passive", profile="passive", max_actions=40)
    client.post(f"/api/assessments/{aid}/start", headers=H)
    wait_status(client, aid, {"completed", "stopped"})
    act = client.get(f"/api/assessments/{aid}/activity").json()
    assert not {"analyze_input", "validation_check", "access_check"} & {x["action_type"] for x in act["actions"]}


def test_llm_assisted_without_key_is_labelled_fallback(client, lab_url):
    aid = create(client, lab_url, name="llm-fallback", strategy="llm_assisted", max_actions=5)
    client.post(f"/api/assessments/{aid}/start", headers=H)
    a = wait_status(client, aid, {"completed", "stopped"})
    assert a["llm_mode_effective"] == "fallback"
    act = client.get(f"/api/assessments/{aid}/activity").json()
    assert {d["source"] for d in act["decisions"]} == {"fallback"}
