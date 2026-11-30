from tests.conftest import H


def base_payload(**kw):
    p = {"name": "api test", "target_url": "http://127.0.0.1:8090/", "authorization_confirmed": True}
    p.update(kw)
    return p


def test_health_and_settings_do_not_leak_secrets(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json()["database"] == "ok"
    s = client.get("/api/settings").json()
    assert s["llm"]["api_key_configured"] is False and s["llm"]["api_key_masked"] is None
    assert "openai_api_key" not in str(s).lower().replace("openai_api_key environment", "")
    assert r.headers["x-content-type-options"] == "nosniff"


def test_masked_key():
    from app.core.config import Settings
    assert Settings(OPENAI_API_KEY="sk-abcdefghijklmnop1234").masked_api_key == "sk-…1234"


def test_csrf_header_required(client):
    r = client.post("/api/assessments", json=base_payload())
    assert r.status_code == 403 and r.json()["error"]["code"] == "csrf_header_missing"


def test_authorization_must_be_confirmed(client):
    r = client.post("/api/assessments", headers=H, json=base_payload(authorization_confirmed=False))
    assert r.status_code == 422 and r.json()["error"]["code"] == "invalid_request"


def test_out_of_scope_targets_rejected(client):
    for url in ("https://example.com/", "http://169.254.169.254/", "http://127.1/", "file:///etc/passwd",
                "http://127.0.0.1:8700/"):
        r = client.post("/api/assessments", headers=H, json=base_payload(target_url=url))
        assert r.status_code == 422, url
        assert r.json()["error"]["code"] in ("scope_violation", "invalid_request")


def test_unknown_fields_and_bad_ablation_rejected(client):
    assert client.post("/api/assessments", headers=H, json=base_payload(evil=1)).status_code == 422
    assert client.post("/api/assessments", headers=H, json=base_payload(ablation={"x": True})).status_code == 422
    assert client.post("/api/assessments", headers=H, json=base_payload(max_actions=0)).status_code == 422


def test_create_list_get_delete(client):
    r = client.post("/api/assessments", headers=H, json=base_payload(name="crud"))
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["status"] == "created" and a["scope"]["allowed_hosts"] == ["127.0.0.1"]
    lst = client.get("/api/assessments", params={"q": "crud", "page_size": 5}).json()
    assert lst["total"] >= 1 and lst["page_size"] == 5
    assert client.get(f"/api/assessments/{a['id']}").json()["name"] == "crud"
    assert client.get(f"/api/assessments/{a['id']}/events").json()["items"][0]["type"] == "assessment.created"
    # controls on a non-running assessment are conflicts, not silent successes
    assert client.post(f"/api/assessments/{a['id']}/pause", headers=H).status_code == 409
    assert client.delete(f"/api/assessments/{a['id']}", headers=H).status_code == 204
    assert client.get(f"/api/assessments/{a['id']}").status_code == 404


def test_cancel_before_start(client):
    a = client.post("/api/assessments", headers=H, json=base_payload(name="cancel-early")).json()
    r = client.post(f"/api/assessments/{a['id']}/cancel", headers=H)
    assert r.json()["status"] == "cancelled"
    assert client.post(f"/api/assessments/{a['id']}/start", headers=H).status_code == 409


def test_error_format_and_404(client):
    r = client.get("/api/findings/doesnotexist")
    assert r.status_code == 404 and set(r.json()["error"]) >= {"code", "message"}
    assert client.get("/api/nope").status_code == 404


def test_dashboard_and_findings_endpoints(client):
    m = client.get("/api/dashboard/metrics").json()
    for k in ("total_assessments", "total_findings", "high_severity_findings", "average_coverage", "recent_assessments"):
        assert k in m
    c = client.get("/api/dashboard/charts").json()
    assert [x["severity"] for x in c["findings_by_severity"]] == ["critical", "high", "medium", "low", "informational"]
    f = client.get("/api/findings", params={"severity": ["high"], "sort": "category"}).json()
    assert "items" in f and "categories" in f


def test_settings_update_validation(client):
    assert client.put("/api/settings", headers=H, json={"default_max_actions": 0}).status_code == 422
    r = client.put("/api/settings", headers=H, json={"default_max_actions": 77})
    assert r.json()["assessment_defaults"]["default_max_actions"] == 77


def test_scope_validate_endpoint(client):
    ok = client.post("/api/scope/validate", headers=H, json={"target_url": "http://localhost:8090/"}).json()
    assert ok["valid"] and ok["normalized_target"] == "http://localhost:8090/"
    bad = client.post("/api/scope/validate", headers=H, json={"target_url": "http://10.0.0.1/"})
    assert bad.status_code == 422


def test_screenshot_path_traversal_blocked(client):
    a = client.post("/api/assessments", headers=H, json=base_payload(name="shots")).json()
    assert client.get(f"/api/assessments/{a['id']}/screenshots/..%2F..%2Fsecret").status_code == 404
    assert client.get(f"/api/assessments/{a['id']}/screenshots/shot_0001.jpg").status_code == 404
