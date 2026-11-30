import pytest

from app.browser.engine import BrowserEngine, NavigationFailed, NavigationTimeout, OutOfScope
from app.core.scope import build_scope_policy

pytestmark = pytest.mark.browser


async def engine_for(url, **kw):
    e = BrowserEngine(build_scope_policy(url, "local_lab"), request_delay_ms=0, **kw)
    await e.start()
    return e


async def test_navigation_dom_forms_and_cookies(lab_url):
    e = await engine_for(lab_url)
    try:
        assert e.running and e.browser_version
        snap = await e.navigate(lab_url + "login", screenshot=False)
        assert snap.status == 200 and "Login" in snap.dom["title"]
        form = snap.dom["forms"][0]
        assert form["method"] == "POST" and {i["name"] for i in form["inputs"]} >= {"username", "password"}
        assert any(c.startswith("sessionid=") for c in snap.set_cookie)
        assert all("value" not in c for c in snap.cookies)  # values are never kept
        assert any(l["href"].startswith("https://example.com") for l in snap.dom["links"])
    finally:
        await e.close()
    assert not e.running


async def test_out_of_scope_redirect_is_blocked(lab_url):
    e = await engine_for(lab_url)
    try:
        snap = await e.navigate(lab_url + "redirect?next=https://example.org/", screenshot=False)
        assert snap.dom["blocked"] is True
        assert any("example.org" in b["url"] for b in e.blocked_requests)
        raw = await e.http_request("GET", lab_url + "redirect?next=https://example.org/")
        assert raw.blocked_redirect and "example.org" in raw.blocked_redirect
        with pytest.raises(OutOfScope):
            await e.navigate("https://example.org/")
    finally:
        await e.close()


async def test_metadata_redirect_and_loop(edge_url):
    e = await engine_for(edge_url)
    try:
        raw = await e.http_request("GET", edge_url + "out")
        assert raw.blocked_redirect and "169.254.169.254" in raw.blocked_redirect
        with pytest.raises(NavigationFailed):
            await e.http_request("GET", edge_url + "loop")
    finally:
        await e.close()


async def test_navigation_timeout(edge_url):
    e = await engine_for(edge_url, navigation_timeout_ms=1500)
    try:
        with pytest.raises((NavigationTimeout, NavigationFailed)):
            await e.navigate(edge_url + "slow", screenshot=False)
        snap = await e.navigate(edge_url, screenshot=False)  # engine still usable afterwards
        assert snap.status == 200
    finally:
        await e.close()


async def test_request_budget(lab_url):
    from app.browser.engine import RequestBudgetExceeded

    e = await engine_for(lab_url, max_requests=2)
    try:
        await e.http_request("GET", lab_url)
        await e.http_request("GET", lab_url)
        with pytest.raises(RequestBudgetExceeded):
            await e.http_request("GET", lab_url)
    finally:
        await e.close()


async def test_screenshot_written(lab_url, tmp_path):
    e = await engine_for(lab_url, screenshot_dir=tmp_path)
    try:
        snap = await e.navigate(lab_url)
        assert snap.screenshot_path and (tmp_path / snap.screenshot_path).stat().st_size > 1000
    finally:
        await e.close()
