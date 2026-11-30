"""Module C: Browser Interaction Engine (Playwright / Chromium).

* One isolated, non-persistent browser context per assessment (no shared
  profile, service workers blocked, downloads refused).
* Every request the page makes -- including each redirect hop -- is
  intercepted and re-validated against the scope policy. Playwright does not
  call route handlers for redirect hops, so the handler fetches with
  ``max_redirects=0`` and validates ``Location`` itself before handing the
  redirect to the browser.
* Direct HTTP probes (for form checks) use the context's request API with
  manual, scope-checked redirect following.
* A request budget and a minimum delay between requests protect the target.
"""
from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from playwright.async_api import Browser, BrowserContext, Error as PlaywrightError, Page, Playwright, Route
from playwright.async_api import TimeoutError as PlaywrightTimeoutError
from playwright.async_api import async_playwright

from app.browser.dom import EXTRACT_DOM_JS
from app.core.logging import get_logger
from app.core.scope import ScopePolicy, ScopeViolation

log = get_logger(__name__)

MAX_BODY_BYTES = 512_000
MAX_REDIRECTS = 5


class BrowserError(Exception):
    kind = "browser_error"


class BrowserLaunchError(BrowserError):
    kind = "launch_failed"


class NavigationTimeout(BrowserError):
    kind = "navigation_timeout"


class NavigationFailed(BrowserError):
    kind = "navigation_failed"


class BrowserCrashed(BrowserError):
    kind = "browser_crashed"


class RequestBudgetExceeded(BrowserError):
    kind = "request_budget_exceeded"


class OutOfScope(BrowserError):
    kind = "out_of_scope"


@dataclass
class RawResponse:
    url: str
    final_url: str
    method: str
    status: int
    headers: dict[str, str]
    set_cookie: list[str]
    body: str
    elapsed_ms: float
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    blocked_redirect: str | None = None


@dataclass
class PageSnapshot:
    requested_url: str
    final_url: str
    status: int | None
    headers: dict[str, str]
    set_cookie: list[str]
    html: str
    dom: dict[str, Any]
    cookies: list[dict[str, Any]]
    elapsed_ms: float
    redirect_chain: list[dict[str, Any]]
    blocked_redirect: str | None
    screenshot_path: str | None
    console_errors: list[str]


def _classify_playwright_error(exc: Exception, url: str) -> BrowserError:
    msg = str(exc)
    if isinstance(exc, PlaywrightTimeoutError):
        return NavigationTimeout(f"Navigation timed out: {url}")
    if "Target page, context or browser has been closed" in msg or "Browser has been closed" in msg or "crash" in msg.lower():
        return BrowserCrashed("Browser crashed or was closed")
    for token, text in (
        ("ERR_NAME_NOT_RESOLVED", "DNS resolution failed"),
        ("ERR_CONNECTION_REFUSED", "Connection refused (target unavailable)"),
        ("ERR_CERT", "TLS certificate error"),
        ("ERR_SSL", "TLS/SSL error"),
        ("ERR_TOO_MANY_REDIRECTS", "Redirect loop"),
        ("ERR_BLOCKED_BY_CLIENT", "Request blocked by scope policy"),
        ("ERR_FAILED", "Request failed or was blocked"),
        ("ERR_ABORTED", "Navigation aborted"),
    ):
        if token in msg:
            return NavigationFailed(f"{text}: {url}")
    first_line = msg.splitlines()[0] if msg else exc.__class__.__name__
    return NavigationFailed(f"Navigation failed: {first_line[:200]}")


class BrowserEngine:
    def __init__(
        self,
        scope: ScopePolicy,
        *,
        headless: bool = True,
        navigation_timeout_ms: int = 15000,
        ignore_https_errors: bool = False,
        request_delay_ms: int = 100,
        max_requests: int = 400,
        screenshot_dir: Path | None = None,
    ) -> None:
        self.scope = scope
        self.headless = headless
        self.timeout_ms = navigation_timeout_ms
        self.ignore_https_errors = ignore_https_errors
        self.request_delay = max(0, request_delay_ms) / 1000.0
        self.max_requests = max_requests
        self.screenshot_dir = screenshot_dir
        self._pw: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._page: Page | None = None
        self._last_request_at = 0.0
        self._req_lock = asyncio.Lock()
        self.requests_made = 0
        self.requests_blocked = 0
        self.pages_loaded = 0
        self.blocked_requests: list[dict[str, str]] = []
        self.console_errors: list[str] = []
        self.network_errors: list[str] = []
        self.browser_version: str | None = None
        self.user_agent: str | None = None
        self._shot_counter = 0
        self._nav_set_cookies: list[str] = []
        self._role_contexts: dict[str, BrowserContext] = {}

    # ------------------------------------------------------------------ lifecycle
    async def start(self) -> None:
        try:
            self._pw = await async_playwright().start()
            self._browser = await self._pw.chromium.launch(
                headless=self.headless,
                args=["--disable-dev-shm-usage", "--no-first-run", "--disable-extensions", "--disable-background-networking"],
            )
        except Exception as exc:  # launch failures: missing browser binaries, sandbox issues...
            await self.close()
            hint = " Run `python -m playwright install chromium`." if "Executable doesn't exist" in str(exc) else ""
            raise BrowserLaunchError(f"Chromium failed to launch: {str(exc).splitlines()[0][:200]}.{hint}") from exc
        self.browser_version = self._browser.version
        await self._new_context()

    async def _new_context(self) -> None:
        assert self._browser is not None
        self._context = await self._browser.new_context(
            ignore_https_errors=self.ignore_https_errors,
            accept_downloads=False,
            service_workers="block",
            viewport={"width": 1280, "height": 800},
            user_agent=None,
        )
        self._context.set_default_navigation_timeout(self.timeout_ms)
        self._context.set_default_timeout(self.timeout_ms)
        await self._context.route("**/*", self._route_handler)
        self._page = await self._context.new_page()
        self._page.on("console", self._on_console)
        self._page.on("pageerror", lambda err: self._remember(self.console_errors, f"pageerror: {err}"))
        self._page.on("requestfailed", lambda req: self._remember(self.network_errors, f"{req.method} {req.url[:200]} -> {req.failure}"))
        self._page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
        self.user_agent = await self._page.evaluate("navigator.userAgent")

    async def restart(self) -> None:
        """Recover from a crashed browser/context."""
        log.warning("Restarting browser after failure")
        await self.close()
        await self.start()

    async def tls_probe(self, url: str):
        """One scope-checked TLS handshake against the target origin (no application data)."""
        from app.scanner.tls import probe_tls

        try:
            u = self.scope.require(url)
        except ScopeViolation as exc:
            raise OutOfScope(exc.message) from exc
        await self._throttle()
        return await asyncio.to_thread(probe_tls, u.host, u.port, min(10.0, self.timeout_ms / 1000))

    # ------------------------------------------------------------------ test-account sessions
    async def open_role_session(self, role: str) -> None:
        """Create a separate, isolated context for one authorized test account."""
        if self._browser is None:
            raise BrowserCrashed("Browser is not running")
        old = self._role_contexts.pop(role, None)
        if old is not None:
            await old.close()
        ctx = await self._browser.new_context(ignore_https_errors=self.ignore_https_errors, accept_downloads=False,
                                              service_workers="block")
        ctx.set_default_timeout(self.timeout_ms)
        self._role_contexts[role] = ctx

    async def role_cookie_names(self, role: str) -> set[str]:
        ctx = self._role_contexts.get(role)
        return {c["name"] for c in await ctx.cookies()} if ctx else set()

    async def close(self) -> None:
        for ctx in list(self._role_contexts.values()):
            try:
                await ctx.close()
            except Exception as exc:
                log.debug("Error closing role context: %s", exc)
        self._role_contexts.clear()
        for closer in (self._context, self._browser):
            if closer is not None:
                try:
                    await closer.close()
                except Exception as exc:
                    log.debug("Error while closing browser resource: %s", exc)
        self._context = None
        self._browser = None
        self._page = None
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception as exc:
                log.debug("Error stopping playwright: %s", exc)
            self._pw = None

    @property
    def running(self) -> bool:
        return self._browser is not None and self._browser.is_connected()

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _remember(bucket: list[str], item: str, limit: int = 200) -> None:
        if len(bucket) < limit:
            bucket.append(item[:500])

    def _on_console(self, msg) -> None:
        if msg.type in ("error", "warning"):
            self._remember(self.console_errors, f"{msg.type}: {msg.text}")

    def _record_block(self, url: str, reason: str) -> None:
        self.requests_blocked += 1
        if len(self.blocked_requests) < 200:
            self.blocked_requests.append({"url": url[:500], "reason": reason})

    async def _throttle(self) -> None:
        async with self._req_lock:
            if self.requests_made >= self.max_requests:
                raise RequestBudgetExceeded(f"Request budget of {self.max_requests} exhausted")
            wait = self.request_delay - (time.monotonic() - self._last_request_at)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_request_at = time.monotonic()
            self.requests_made += 1

    async def _route_handler(self, route: Route) -> None:
        request = route.request
        url = request.url
        if url.startswith(("data:", "blob:", "about:")):
            await route.continue_()
            return
        decision = self.scope.check(url)
        if not decision.allowed:
            self._record_block(url, decision.reason)
            await route.abort("blockedbyclient")
            return
        try:
            await self._throttle()
        except RequestBudgetExceeded:
            self._record_block(url, "request budget exhausted")
            await route.abort("blockedbyclient")
            return
        try:
            response = await route.fetch(max_redirects=0, timeout=self.timeout_ms)
        except Exception as exc:
            first = str(exc).splitlines()[0][:200] if str(exc) else exc.__class__.__name__
            self._remember(self.network_errors, f"{request.method} {url[:200]} -> {first}")
            if request.is_navigation_request():
                self._last_nav_fetch_error = first  # lets navigate() report the real cause (e.g. TLS)
            try:
                await route.abort("failed")
            except PlaywrightError:
                pass
            return
        try:
            if request.is_navigation_request() and request.frame == self._page.main_frame:
                for h in response.headers_array:
                    if h["name"].lower() == "set-cookie":
                        self._nav_set_cookies.extend(v for v in h["value"].split("\n") if v)
        except Exception:
            pass
        if 300 <= response.status < 400:
            location = response.headers.get("location")
            if location:
                nxt = urljoin(url, location)
                d2 = self.scope.check(nxt)
                if not d2.allowed:
                    self._record_block(nxt, f"out-of-scope redirect: {d2.reason}")
                    await route.fulfill(
                        status=200,
                        content_type="text/html",
                        body=(
                            "<html><head><title>Blocked by AutoSecAgent scope policy</title></head>"
                            "<body data-autosec-blocked='1'>Out-of-scope redirect blocked.</body></html>"
                        ),
                        headers={"x-autosec-blocked-redirect": nxt[:500]},
                    )
                    return
        await route.fulfill(response=response)

    # ------------------------------------------------------------------ actions
    async def navigate(self, url: str, *, screenshot: bool = True) -> PageSnapshot:
        try:
            self.scope.require(url)
        except ScopeViolation as exc:
            self._record_block(url, exc.message)
            raise OutOfScope(exc.message) from exc
        if not self.running or self._page is None:
            raise BrowserCrashed("Browser is not running")
        page = self._page
        started = time.perf_counter()
        self._nav_set_cookies = []
        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            try:
                await page.wait_for_load_state("networkidle", timeout=min(3000, self.timeout_ms))
            except PlaywrightTimeoutError:
                pass  # long-polling pages never go idle; DOM is already loaded
        except Exception as exc:
            err = _classify_playwright_error(exc, url)
            cause = getattr(self, "_last_nav_fetch_error", None)
            if cause and isinstance(err, NavigationFailed) and not isinstance(err, NavigationTimeout):
                tls = re.search(r"(cert|ssl|tls|self.signed)", cause, re.I)
                hint = (" For a local lab with a self-signed certificate, enable 'accept self-signed certificate'."
                        if tls else "")
                err = NavigationFailed(f"{'TLS certificate error' if tls else 'Request failed'}: {cause}.{hint}")
            self._last_nav_fetch_error = None
            raise err from exc
        elapsed = (time.perf_counter() - started) * 1000
        self.pages_loaded += 1

        status = response.status if response else None
        headers: dict[str, str] = {}
        set_cookie: list[str] = []
        chain: list[dict[str, Any]] = []
        blocked_redirect = None
        if response is not None:
            try:
                for h in await response.headers_array():
                    name = h["name"].lower()
                    if name == "set-cookie":
                        set_cookie.extend(v for v in h["value"].split("\n") if v)
                    else:
                        headers[name] = h["value"] if name not in headers else f"{headers[name]}, {h['value']}"
            except PlaywrightError:
                headers = dict(response.headers)
            blocked_redirect = headers.get("x-autosec-blocked-redirect")
            # Set-Cookie seen by the route handler (the browser strips it from fulfilled responses).
            for c in self._nav_set_cookies:
                if c not in set_cookie:
                    set_cookie.append(c)
            req = response.request.redirected_from
            while req is not None:
                chain.insert(0, {"url": req.url})
                req = req.redirected_from
        final_url = page.url
        if not final_url.startswith(("about:", "data:")):
            d = self.scope.check(final_url)
            if not d.allowed:
                self._record_block(final_url, f"final URL out of scope: {d.reason}")
                await page.goto("about:blank")
                raise OutOfScope(f"Navigation ended out of scope: {d.reason}")
        try:
            html = await page.content()
            dom = await page.evaluate(EXTRACT_DOM_JS)
            raw_cookies = await self._context.cookies() if self._context else []
        except Exception as exc:
            raise _classify_playwright_error(exc, url) from exc
        cookies = [
            {
                "name": c.get("name"),
                "domain": c.get("domain"),
                "path": c.get("path"),
                "secure": c.get("secure"),
                "httpOnly": c.get("httpOnly"),
                "sameSite": c.get("sameSite"),
                "value_length": len(c.get("value") or ""),  # never store cookie values
            }
            for c in raw_cookies
        ]
        shot = await self._screenshot() if screenshot else None
        return PageSnapshot(
            requested_url=url,
            final_url=final_url,
            status=status,
            headers=headers,
            set_cookie=set_cookie,
            html=html[:MAX_BODY_BYTES],
            dom=dom,
            cookies=cookies,
            elapsed_ms=elapsed,
            redirect_chain=chain,
            blocked_redirect=blocked_redirect,
            screenshot_path=shot,
            console_errors=list(self.console_errors[-20:]),
        )

    async def _screenshot(self) -> str | None:
        if self.screenshot_dir is None or self._page is None:
            return None
        self.screenshot_dir.mkdir(parents=True, exist_ok=True)
        self._shot_counter += 1
        path = self.screenshot_dir / f"shot_{self._shot_counter:04d}.jpg"
        try:
            await self._page.screenshot(path=str(path), type="jpeg", quality=60, full_page=False, timeout=5000)
        except Exception as exc:
            log.warning("Screenshot failed: %s", str(exc).splitlines()[0][:200])
            return None
        return path.name

    async def http_request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        form: dict[str, str] | None = None,
        role: str | None = None,
    ) -> RawResponse:
        """Scope-checked HTTP request with manual, validated redirects.

        ``role`` selects an isolated, authenticated test-account context instead of
        the main (anonymous) context.
        """
        context = self._role_contexts.get(role) if role else self._context
        if context is None:
            raise BrowserCrashed(f"Browser context for {'role ' + role if role else 'main session'} is not running")
        method = method.upper()
        if method not in ("GET", "POST", "HEAD"):
            raise OutOfScope(f"HTTP method {method} is not permitted by policy")
        chain: list[dict[str, Any]] = []
        current = url
        started = time.perf_counter()
        for _hop in range(MAX_REDIRECTS + 1):
            try:
                self.scope.require(current)
            except ScopeViolation as exc:
                self._record_block(current, exc.message)
                if chain:
                    last = chain[-1]
                    return RawResponse(url, chain[-1]["url"], method, last["status"], last["headers"], [], "",
                                       (time.perf_counter() - started) * 1000, chain, blocked_redirect=current)
                raise OutOfScope(exc.message) from exc
            await self._throttle()
            try:
                resp = await context.request.fetch(
                    current,
                    method=method,
                    params=params if method == "GET" else None,
                    form=form if method == "POST" else None,
                    max_redirects=0,
                    timeout=self.timeout_ms,
                    fail_on_status_code=False,
                )
            except Exception as exc:
                raise _classify_playwright_error(exc, current) from exc
            headers: dict[str, str] = {}
            set_cookie: list[str] = []
            for h in resp.headers_array:
                name = h["name"].lower()
                if name == "set-cookie":
                    set_cookie.extend(v for v in h["value"].split("\n") if v)
                else:
                    headers[name] = h["value"]
            if 300 <= resp.status < 400 and headers.get("location"):
                chain.append({"url": current, "status": resp.status, "headers": headers})
                current = urljoin(current, headers["location"])
                method, params, form = "GET", None, None
                await resp.dispose()
                continue
            try:
                body_bytes = await resp.body()
            except Exception:
                body_bytes = b""
            await resp.dispose()
            body = body_bytes[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
            return RawResponse(url, current, method, resp.status, headers, set_cookie, body,
                               (time.perf_counter() - started) * 1000, chain)
        raise NavigationFailed(f"Redirect loop or too many redirects: {url}")

    async def page_dom(self) -> dict[str, Any]:
        if self._page is None:
            raise BrowserCrashed("No page")
        return await self._page.evaluate(EXTRACT_DOM_JS)
