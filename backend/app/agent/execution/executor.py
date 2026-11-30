"""Action executor: runs a policy-approved action against the browser engine and
returns a structured observation (``ActionOutcome``)."""
from __future__ import annotations

import random
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from app.agent.decision.actions import LOGOUT_PATH, Action
from app.agent.decision.state import FormInfo, KnowledgeBase, PageRecord, canonical_url, compute_state_hash
from app.agent.evaluation.deviation import ResponseProfile, compute_deviation
from app.browser.engine import (BrowserCrashed, BrowserEngine, NavigationFailed, NavigationTimeout, OutOfScope,
                                PageSnapshot, RequestBudgetExceeded)
from app.core.logging import get_logger
from app.scanner import checks
from app.scanner.checks import FindingCandidate
from app.scanner.probes import BENIGN_BASELINE, SQL_PROBE, build_form_data, reflection_payload, testable_fields
from app.scanner.recon import detect_technologies, looks_authenticated

log = get_logger(__name__)
COMMENT_RE = re.compile(r"<!--(.*?)-->", re.S)


@dataclass
class ActionOutcome:
    status: str = "completed"  # completed | failed | blocked
    summary: dict[str, Any] = field(default_factory=dict)
    findings: list[FindingCandidate] = field(default_factory=list)
    independent_keys: set[str] = field(default_factory=set)  # findings re-observed independently (R = 1)
    failed_verification: set[str] = field(default_factory=set)
    new_endpoints: list[str] = field(default_factory=list)
    new_forms: list[FormInfo] = field(default_factory=list)
    page: PageRecord | None = None
    snapshot: PageSnapshot | None = None
    deviation: dict[str, Any] | None = None
    new_state: bool = False
    state_hash: str | None = None
    error: str | None = None
    blocked_redirect: str | None = None


def _describe(url: str, r: dict) -> str:
    """Human-readable outcome, e.g. '200', '403', '302 -> /login'."""
    if urlsplit(r["final_url"]).path != urlsplit(url).path:
        return f"redirected -> {urlsplit(r['final_url']).path}"
    return f"{r['status']}{'' if r['granted'] or r['status'] != 200 else ' (denied page)'}"


class ActionExecutor:
    def __init__(self, engine: BrowserEngine, kb: KnowledgeBase, *, lab_host: bool, seed: int = 7,
                 enable_verification: bool = True, enable_deviation: bool = True,
                 passwords: dict[str, str] | None = None) -> None:
        self.engine = engine
        self._passwords = dict(passwords or {})  # in memory only; never logged or returned
        self.kb = kb
        self.lab_host = lab_host
        self.rng = random.Random(seed + 1000)
        self.enable_verification = enable_verification
        self.enable_deviation = enable_deviation

    async def execute(self, action: Action) -> ActionOutcome:
        handler = getattr(self, f"_do_{action.type}", None)
        if handler is None:
            return ActionOutcome(status="failed", error=f"No executor for {action.type}")
        try:
            return await handler(action)
        except OutOfScope as exc:
            return ActionOutcome(status="blocked", error=str(exc), summary={"blocked": str(exc)})
        except (NavigationTimeout, NavigationFailed) as exc:
            return ActionOutcome(status="failed", error=str(exc), summary={"error_kind": exc.kind})
        except (BrowserCrashed, RequestBudgetExceeded):
            raise
        except Exception as exc:  # one faulty action must not abort the assessment; it is logged and recorded
            log.exception("Action %s failed", action.id)
            return ActionOutcome(status="failed", error=f"Internal action error: {exc.__class__.__name__}")

    # ------------------------------------------------------------ navigation
    async def _navigate(self, url: str, depth: int) -> ActionOutcome:
        cu = canonical_url(url)
        if cu not in self.kb.endpoints:
            self.kb.add_endpoint(cu, depth, "navigation")
        ep = self.kb.endpoints[cu]
        try:
            snap = await self.engine.navigate(url)
        except (NavigationTimeout, NavigationFailed, OutOfScope):
            ep.fetch_failed = True
            raise
        ep.visited = True
        ep.status = snap.status
        dom = snap.dom
        if dom.get("blocked"):
            ep.fetch_failed = True
            return ActionOutcome(status="blocked", error="Out-of-scope redirect blocked", blocked_redirect=snap.blocked_redirect,
                                 summary={"blocked_redirect": snap.blocked_redirect})
        forms_keys = [checks.form_key(snap.final_url, f) for f in dom.get("forms", [])]
        link_paths = [urlsplit(l["href"]).path for l in dom.get("links", [])]
        auth = looks_authenticated(dom)
        shash = compute_state_hash(snap.final_url, forms_keys, link_paths, auth)
        new_state = self.kb.visited_states[shash] == 0
        self.kb.visited_states[shash] += 1
        record = PageRecord(cu, snap.final_url, snap.status, snap.headers, snap.set_cookie, snap.html, dom, depth, shash, auth)
        self.kb.pages[cu] = record
        self.kb.current_url = cu
        self.kb.authenticated = auth
        self.kb.last_status = snap.status
        fcu = canonical_url(snap.final_url)
        if fcu != cu and fcu not in self.kb.endpoints:
            self.kb.add_endpoint(fcu, depth, "redirect")
            self.kb.endpoints[fcu].visited = True
        new_eps = []
        out_of_scope = 0
        for link in dom.get("links", []):
            href = link["href"].split("#", 1)[0]
            if not self.engine.scope.check(href).allowed:
                out_of_scope += 1
                continue
            if self.kb.add_endpoint(href, depth + 1, "link"):
                new_eps.append(canonical_url(href))
        techs = detect_technologies(snap.headers, dom, snap.set_cookie)
        self.kb.technologies.update(techs)
        return ActionOutcome(
            summary={"url": url, "final_url": snap.final_url, "status": snap.status, "title": dom.get("title"),
                     "links": len(dom.get("links", [])), "new_endpoints": len(new_eps), "out_of_scope_links": out_of_scope,
                     "forms": len(dom.get("forms", [])), "technologies": techs, "elapsed_ms": round(snap.elapsed_ms, 1),
                     "redirects": len(snap.redirect_chain)},
            new_endpoints=new_eps, page=record, snapshot=snap, new_state=new_state, state_hash=shash,
            blocked_redirect=snap.blocked_redirect,
        )

    async def _do_inspect_page(self, a: Action) -> ActionOutcome:
        return await self._navigate(a.target or self.kb.target_url, 0)

    async def _do_follow_link(self, a: Action) -> ActionOutcome:
        return await self._navigate(a.target or "", int(a.params.get("depth", 1)))

    # ------------------------------------------------------------ passive analyses
    def _page(self, a: Action) -> PageRecord:
        page = self.kb.pages.get(a.target or "")
        if page is None:
            raise NavigationFailed("Page has not been observed yet")
        return page

    async def _do_inspect_headers(self, a: Action) -> ActionOutcome:
        p = self._page(a)
        p.analyses_done.add("inspect_headers")
        f = checks.check_security_headers(p.final_url, p.headers)
        return ActionOutcome(findings=f, summary={"headers": sorted(p.headers)[:30], "issues": len(f)})

    async def _do_inspect_cookies(self, a: Action) -> ActionOutcome:
        p = self._page(a)
        p.analyses_done.add("inspect_cookies")
        f = checks.check_cookies(p.final_url, p.set_cookie)
        names = [c.split("=", 1)[0] for c in p.set_cookie]
        return ActionOutcome(findings=f, summary={"cookies": names, "issues": len(f)})

    async def _do_inspect_dom(self, a: Action) -> ActionOutcome:
        p = self._page(a)
        p.analyses_done.add("inspect_dom")
        f = checks.check_page_source(p.final_url, p.html, p.dom.get("comments", []), p.dom.get("text_excerpt", ""))
        return ActionOutcome(findings=f, summary={"comments": len(p.dom.get("comments", [])),
                                                  "scripts": len(p.dom.get("scripts", [])), "issues": len(f)})

    async def _do_inspect_forms(self, a: Action) -> ActionOutcome:
        p = self._page(a)
        p.analyses_done.add("inspect_forms")
        findings: list[FindingCandidate] = []
        new_forms: list[FormInfo] = []
        for form in p.dom.get("forms", []):
            key = checks.form_key(p.final_url, form)
            findings.extend(checks.check_form(p.final_url, form))
            if key in self.kb.forms:
                continue
            action_url = (form.get("action") or p.final_url).split("#", 1)[0]
            fields = testable_fields(form) if self.engine.scope.check(action_url).allowed else []
            info = FormInfo(key, p.final_url, action_url, (form.get("method") or "GET").upper(), form.get("inputs", []),
                            fields, inspected=True)
            self.kb.forms[key] = info
            new_forms.append(info)
        return ActionOutcome(findings=findings, new_forms=new_forms,
                             summary={"forms": len(p.dom.get("forms", [])), "new_forms": len(new_forms),
                                      "testable_fields": sum(len(f.fields) for f in new_forms), "issues": len(findings)})

    async def _do_passive_check(self, a: Action) -> ActionOutcome:
        p = self._page(a)
        p.analyses_done.add("passive_check")
        f = checks.check_info_disclosure(p.final_url, p.headers, p.html) + checks.check_transport(p.final_url, p.dom, self.lab_host)
        summary: dict = {"issues": len(f)}
        origin = checks.origin_of(p.final_url)
        if p.final_url.startswith("https://") and origin not in self.kb.tls_checked:
            self.kb.tls_checked.add(origin)
            info = await self.engine.tls_probe(p.final_url)
            f += checks.check_tls(p.final_url, info, self.lab_host)
            summary["tls"] = {"verified": info.verified, "protocol": info.protocol, "cipher": info.cipher}
            summary["issues"] = len(f)
        return ActionOutcome(findings=f, summary=summary)

    async def _do_inspect_robots(self, a: Action) -> ActionOutcome:
        self.kb.robots_checked = True
        resp = await self.engine.http_request("GET", a.target or "")
        new_eps = []
        if resp.status == 200 and "text/html" not in resp.headers.get("content-type", ""):
            for line in resp.body.splitlines()[:200]:
                m = re.match(r"\s*(?:dis)?allow\s*:\s*(\S+)", line, re.I)
                if not m or "*" in m.group(1):
                    continue
                url = urljoin(a.target or "", m.group(1))
                if self.engine.scope.check(url).allowed and self.kb.add_endpoint(url, 1, "robots"):
                    new_eps.append(canonical_url(url))
        return ActionOutcome(new_endpoints=new_eps, summary={"status": resp.status, "paths_found": len(new_eps)})

    # ------------------------------------------------------------ benign probes
    async def _submit(self, form: FormInfo, data: dict[str, str]):
        if form.method == "POST":
            return await self.engine.http_request("POST", form.action, form=data)
        return await self.engine.http_request("GET", form.action, params=data)

    def _form_field(self, a: Action) -> tuple[FormInfo, str]:
        form = self.kb.forms[a.target or ""]
        return form, a.params["field"]

    async def _do_analyze_input(self, a: Action) -> ActionOutcome:
        form, fname = self._form_field(a)
        form.reflection_tested.add(fname)
        marker, html_marker, value = reflection_payload(self.rng)
        resp = await self._submit(form, build_form_data({"inputs": form.inputs}, fname, value))
        found = checks.analyze_reflection(resp.final_url, fname, marker, html_marker, resp.body, form.key)
        independent: set[str] = set()
        repeats = 0
        if found and self.enable_verification:
            marker2, html2, value2 = reflection_payload(self.rng)
            resp2 = await self._submit(form, build_form_data({"inputs": form.inputs}, fname, value2))
            again = checks.analyze_reflection(resp2.final_url, fname, marker2, html2, resp2.body, form.key)
            repeats = 1
            if again and again[0].check_id == found[0].check_id:
                found[0].reproducibility = 1.0
                found[0].evidence.append({"kind": "response", "summary": "Reproduced with a second independent marker",
                                          "data": {"url": resp2.final_url, "marker": html2}})
            else:
                found[0].reproducibility = 0.0
        self.kb.last_status = resp.status
        return ActionOutcome(findings=found, independent_keys=independent,
                             summary={"form": form.action, "field": fname, "status": resp.status,
                                      "reflected": bool(found), "verification_requests": repeats})

    async def _do_validation_check(self, a: Action) -> ActionOutcome:
        form, fname = self._form_field(a)
        form.sql_tested.add(fname)
        base = await self._submit(form, build_form_data({"inputs": form.inputs}, fname, BENIGN_BASELINE))
        probe = await self._submit(form, build_form_data({"inputs": form.inputs}, fname, SQL_PROBE))
        dev = None
        if self.enable_deviation:
            res = compute_deviation(
                ResponseProfile.build(base.status, base.headers, base.body, base.set_cookie, base.final_url),
                ResponseProfile.build(probe.status, probe.headers, probe.body, probe.set_cookie, probe.final_url))
            dev = res.to_dict()
            dev["baseline"] = {"status": base.status, "length": len(base.body)}
            dev["observed"] = {"status": probe.status, "length": len(probe.body)}
            self.kb.last_deviation = res.score
        found = checks.analyze_sql_error(probe.final_url, fname, base.body, probe.body, dev, form.key)
        if found and self.enable_verification:
            again = await self._submit(form, build_form_data({"inputs": form.inputs}, fname, SQL_PROBE))
            if checks.analyze_sql_error(again.final_url, fname, base.body, again.body, None, form.key):
                found[0].reproducibility = 1.0
                found[0].evidence.append({"kind": "response", "summary": "Database error reproduced on repeat request",
                                          "data": {"url": again.final_url, "status": again.status}})
            else:
                found[0].reproducibility = 0.0
        self.kb.last_status = probe.status
        return ActionOutcome(findings=found, deviation=dev,
                             summary={"form": form.action, "field": fname, "baseline_status": base.status,
                                      "probe_status": probe.status, "deviation": dev["score"] if dev else None,
                                      "sql_error": bool(found)})

    async def _do_access_check(self, a: Action) -> ActionOutcome:
        url = a.target or ""
        self.kb.access_checked.add(url)
        resp = await self.engine.http_request("GET", url)
        found = checks.analyze_access(url, resp.status, resp.body, self.kb.authenticated, resp.final_url)
        return ActionOutcome(findings=found, summary={"url": url, "status": resp.status, "final_url": resp.final_url,
                                                      "accessible_unauthenticated": bool(found)})

    async def _do_revisit_page(self, a: Action) -> ActionOutcome:
        page = self._page(a)
        page.revisits += 1
        resp = await self.engine.http_request("GET", page.final_url)
        comments = [c.strip() for c in COMMENT_RE.findall(resp.body)][:50]
        redetected = (checks.check_security_headers(resp.final_url, resp.headers)
                      + checks.check_cookies(resp.final_url, resp.set_cookie)
                      + checks.check_info_disclosure(resp.final_url, resp.headers, resp.body)
                      + checks.check_page_source(resp.final_url, resp.body, comments, ""))
        keys_now = {f.key for f in redetected}
        rechecked_checks = {"missing_csp", "missing_xfo", "missing_xcto", "missing_referrer_policy", "missing_permissions_policy",
                            "missing_hsts", "server_version_disclosure", "error_disclosure", "secret_in_source",
                            "sensitive_comment", "internal_ip_disclosure", "directory_listing"}
        prior = {k for k, url in self.kb.finding_urls.items()
                 if canonical_url(url) in (a.target, canonical_url(page.final_url)) and self.kb.finding_checks.get(k) in rechecked_checks}
        independent = keys_now & set(self.kb.finding_keys)
        # Cookies are only set once per session in many apps; absence on revisit is not a failed verification.
        failed = {k for k in prior - keys_now}
        for f in redetected:
            f.reproducibility = 1.0
        return ActionOutcome(findings=[f for f in redetected if f.key in self.kb.finding_keys], independent_keys=independent,
                             failed_verification=failed,
                             summary={"url": page.final_url, "status": resp.status, "reconfirmed": len(independent),
                                      "not_reproduced": len(failed)})

    # ------------------------------------------------------------ authorized test accounts
    async def _do_role_login(self, a: Action) -> ActionOutcome:
        role = a.target or ""
        self.kb.role_login_attempted.add(role)  # exactly one attempt per account: never a guessing loop
        acct = next((x for x in self.kb.test_accounts if x["role"] == role), None)
        password = self._passwords.get(role)
        if acct is None or not password:
            return ActionOutcome(status="failed", error="Test-account credentials are not available (re-create the assessment)",
                                 summary={"role": role, "logged_in": False})
        await self.engine.open_role_session(role)
        resp = await self.engine.http_request(
            "POST", acct["login_url"], role=role,
            form={acct.get("username_field") or "username": acct["username"], acct.get("password_field") or "password": password})
        cookies = await self.engine.role_cookie_names(role)
        failed_hint = re.search(r"(invalid (username|password|credentials)|login failed|incorrect password)", resp.body[:20000], re.I)
        ok = resp.status < 400 and bool(cookies) and not failed_hint
        if not ok:
            return ActionOutcome(status="failed", error=f"Login for test account '{role}' did not succeed (HTTP {resp.status})",
                                 summary={"role": role, "logged_in": False, "status": resp.status})
        self.kb.role_sessions[role] = acct["privilege"]
        links = {canonical_url(resp.final_url)}
        new_eps = []
        for href in re.findall(r"""href=['"]([^'"#]+)""", resp.body[:200000]):
            url = urljoin(resp.final_url, href)
            if not self.engine.scope.check(url).allowed or LOGOUT_PATH.search(urlsplit(url).path):
                continue  # never queue logout/destructive-looking links
            cu = canonical_url(url)
            links.add(cu)
            if self.kb.add_endpoint(cu, 1, f"role:{role}"):
                new_eps.append(cu)
        self.kb.role_links[role] = links
        return ActionOutcome(new_endpoints=new_eps,
                             summary={"role": role, "privilege": acct["privilege"], "logged_in": True, "landing": resp.final_url,
                                      "links_for_role": len(links), "new_endpoints": len(new_eps)})

    async def _fetch_as(self, url: str, role: str | None) -> dict:
        r = await self.engine.http_request("GET", url, role=role)
        return {"status": r.status, "final_url": r.final_url, "body": r.body,
                "granted": checks.access_granted(url, r.status, r.final_url, r.body), "raw": r}

    async def _do_role_access_check(self, a: Action) -> ActionOutcome:
        url = a.target or ""
        self.kb.role_checked.add(url)
        high_role = next(r for r, p in self.kb.role_sessions.items() if p == "high")
        low_role = next(r for r, p in self.kb.role_sessions.items() if p == "low")
        high = await self._fetch_as(url, high_role)
        low = await self._fetch_as(url, low_role)
        anon = await self._fetch_as(url, None)
        dev = None
        if high["granted"] and low["granted"]:
            h, l = high["raw"], low["raw"]
            dev = compute_deviation(ResponseProfile.build(h.status, h.headers, h.body, h.set_cookie),
                                    ResponseProfile.build(l.status, l.headers, l.body, l.set_cookie)).to_dict()
        found = checks.analyze_role_access(url, high_role=high_role, low_role=low_role, high=high, low=low, anon=anon,
                                           deviation=dev)
        if found and self.enable_verification:
            again = await self._fetch_as(url, low_role)
            found[0].reproducibility = 1.0 if again["granted"] else 0.0
            found[0].evidence.append({"kind": "verification", "summary": "Repeated request as the low-privileged role",
                                      "data": {"status": again["status"], "granted": again["granted"]}})
        verdict = ("violation" if found else "enforced" if high["granted"] and not low["granted"]
                   else "not privileged for high role" if not high["granted"] else "no violation")
        return ActionOutcome(findings=found, deviation=dev,
                             summary={"url": url, high_role: _describe(url, high), low_role: _describe(url, low),
                                      "anonymous": _describe(url, anon), "verdict": verdict})

    async def _do_stop(self, a: Action) -> ActionOutcome:
        return ActionOutcome(summary={"stopped": True})
