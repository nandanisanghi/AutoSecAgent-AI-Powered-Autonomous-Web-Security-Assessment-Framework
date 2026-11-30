"""HTTPS lab scenario: TLS checks, HTTPS-only weaknesses, and strict-TLS failure handling."""
import importlib.util
import threading
import time
from types import SimpleNamespace

import pytest
import uvicorn

from app.scanner import checks
from app.scanner.tls import describe_verify_error, probe_tls
from app.services.benchmark import load_ground_truth, score_against_ground_truth
from tests.conftest import H, PROJECT, _free_port

LAB_DIR = PROJECT / "lab" / "vulnerable_demo_app"


def _load(name: str, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def https_lab_url(tmp_path_factory):
    tls = _load("autosec_lab_tls", LAB_DIR / "tls.py")
    cert, key = tls.ensure_cert(tmp_path_factory.mktemp("certs"))
    lab = _load("autosec_lab_app_https", LAB_DIR / "app.py")
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(lab.app, host="127.0.0.1", port=port, log_level="error", loop="asyncio",
                                           ssl_certfile=str(cert), ssl_keyfile=str(key)))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    deadline = time.time() + 15
    while time.time() < deadline and not server.started:
        time.sleep(0.1)
    yield f"https://127.0.0.1:{port}/"
    server.should_exit = True
    t.join(5)


# ---------------------------------------------------------------- unit
def test_describe_verify_error():
    assert describe_verify_error("self-signed certificate") == "self-signed certificate"
    assert describe_verify_error("certificate has expired") == "expired certificate"
    assert describe_verify_error("Hostname mismatch, certificate is not valid for 'x'") == "certificate does not match the host name"


def test_check_tls_findings():
    bad = SimpleNamespace(host="h", port=443, verified=False, verify_error="self-signed certificate", protocol="TLSv1.1", cipher="X")
    ids = sorted(f.check_id for f in checks.check_tls("https://h/", bad, lab_host=False))
    assert ids == ["untrusted_tls_certificate", "weak_tls_protocol"]
    good = SimpleNamespace(host="h", port=443, verified=True, verify_error=None, protocol="TLSv1.3", cipher="X")
    assert checks.check_tls("https://h/", good, lab_host=False) == []
    lab = checks.check_tls("https://h/", bad, lab_host=True)
    assert next(f for f in lab if f.check_id == "untrusted_tls_certificate").severity == "low"


def test_probe_tls_against_self_signed_lab(https_lab_url):
    port = int(https_lab_url.rsplit(":", 1)[1].strip("/"))
    info = probe_tls("127.0.0.1", port)
    assert info.verified is False and "self" in describe_verify_error(info.verify_error)
    assert info.protocol in ("TLSv1.2", "TLSv1.3")


def test_ground_truth_is_scheme_aware():
    gt = load_ground_truth()
    http_ids = {e["check_id"] for e in gt["expected"] if e.get("scheme", "http") == "http"}
    https_ids = {e["check_id"] for e in gt["expected"] if e.get("scheme", "https") == "https"}
    assert "plaintext_http" in http_ids and "plaintext_http" not in https_ids
    assert {"missing_hsts", "mixed_content", "untrusted_tls_certificate"} <= https_ids - http_ids
    plain = [{"check_id": "plaintext_http", "affected_url": "https://h/", "title": "x"}]
    assert score_against_ground_truth(plain, gt, scheme="https")["false_positives"] == 1


# ---------------------------------------------------------------- API validation
def test_self_signed_option_only_for_local_lab(client, https_lab_url):
    body = {"name": "x", "target_url": https_lab_url, "authorization_confirmed": True, "accept_self_signed_tls": True}
    assert client.post("/api/assessments", headers=H, json={**body, "environment": "staging"}).status_code == 422
    r = client.post("/api/assessments", headers=H, json=body)
    assert r.status_code == 201 and r.json()["configuration"]["accept_self_signed_tls"] is True


# ---------------------------------------------------------------- end to end
def _run(client, body, timeout=240):
    aid = client.post("/api/assessments", headers=H, json=body).json()["id"]
    assert client.post(f"/api/assessments/{aid}/start", headers=H).status_code == 202
    deadline = time.time() + timeout
    while time.time() < deadline:
        a = client.get(f"/api/assessments/{aid}").json()
        if a["status"] not in ("queued", "running"):
            return aid, a
        time.sleep(0.5)
    raise AssertionError("assessment did not finish")


@pytest.mark.integration
@pytest.mark.browser
def test_strict_tls_fails_with_clear_error(client, https_lab_url):
    _, a = _run(client, {"name": "strict", "target_url": https_lab_url, "authorization_confirmed": True, "max_actions": 10,
                         "request_delay_ms": 0})
    assert a["status"] == "failed"  # never reported as completed when nothing could be loaded
    assert "TLS certificate error" in a["error_message"] and "self-signed" in a["error_message"]


@pytest.mark.integration
@pytest.mark.browser
def test_https_lab_assessment(client, https_lab_url):
    aid, a = _run(client, {"name": "https-e2e", "target_url": https_lab_url, "authorization_confirmed": True,
                           "max_actions": 120, "request_delay_ms": 0, "accept_self_signed_tls": True})
    assert a["status"] == "completed", a["error_message"]
    found = {f["check_id"]: f for f in client.get(f"/api/assessments/{aid}/findings").json()["items"]}
    for expected in ("missing_hsts", "mixed_content", "untrusted_tls_certificate", "cookie_no_secure", "missing_csp"):
        assert expected in found, f"{expected} not detected; got {sorted(found)}"
    assert found["cookie_no_secure"]["severity"] == "medium"  # HTTPS site: a missing Secure flag matters more
    assert "plaintext_http" not in found and "password_over_http" not in found  # HTTP-only checks must not fire
    act = client.get(f"/api/assessments/{aid}/activity").json()
    blocked = act["browser_sessions"][0]["blocked_requests"]
    assert any(":8090" in b["url"] for b in blocked)  # mixed-content resource on another port stays out of scope
