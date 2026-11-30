"""MDP state representation and agent knowledge base.

The knowledge base K accumulates everything observed. The MDP state s_t is a
compact projection of K at time t (current page structure + exploration
progress). ``state_hash`` identifies the *page-structural* state used for
visited-state tracking and loop prevention: two visits to the same path with the
same forms, link set and auth status are the same state.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit


def canonical_url(url: str) -> str:
    p = urlsplit(url)
    query = "&".join(sorted(p.query.split("&"))) if p.query else ""
    return urlunsplit((p.scheme, p.netloc.lower(), p.path or "/", query, ""))


def compute_state_hash(url: str, form_keys: list[str], link_paths: list[str], authenticated: bool) -> str:
    p = urlsplit(url)
    raw = "|".join([
        p.path or "/",
        ",".join(sorted(set(form_keys))),
        hashlib.sha1(",".join(sorted(set(link_paths))).encode()).hexdigest()[:12],
        "auth" if authenticated else "anon",
    ])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


@dataclass
class EndpointInfo:
    url: str
    depth: int
    source: str
    visited: bool = False
    status: int | None = None
    fetch_failed: bool = False


@dataclass
class FormInfo:
    key: str
    page_url: str
    action: str
    method: str
    inputs: list[dict[str, Any]]
    fields: list[str]
    inspected: bool = False
    reflection_tested: set[str] = field(default_factory=set)
    sql_tested: set[str] = field(default_factory=set)


@dataclass
class PageRecord:
    url: str
    final_url: str
    status: int | None
    headers: dict[str, str]
    set_cookie: list[str]
    html: str
    dom: dict[str, Any]
    depth: int
    state_hash: str
    authenticated: bool
    analyses_done: set[str] = field(default_factory=set)
    revisits: int = 0


PASSIVE_ANALYSES = ("inspect_headers", "inspect_cookies", "inspect_dom", "inspect_forms", "passive_check")


@dataclass
class KnowledgeBase:
    target_url: str
    max_depth: int
    endpoints: dict[str, EndpointInfo] = field(default_factory=dict)
    forms: dict[str, FormInfo] = field(default_factory=dict)
    pages: dict[str, PageRecord] = field(default_factory=dict)
    visited_states: Counter = field(default_factory=Counter)
    executed: Counter = field(default_factory=Counter)
    history: list[dict[str, Any]] = field(default_factory=list)
    technologies: set[str] = field(default_factory=set)
    finding_keys: dict[str, str] = field(default_factory=dict)  # key -> verification status
    finding_urls: dict[str, str] = field(default_factory=dict)  # key -> affected url
    finding_checks: dict[str, str] = field(default_factory=dict)  # key -> check id
    access_checked: set[str] = field(default_factory=set)
    robots_checked: bool = False
    test_accounts: list[dict[str, Any]] = field(default_factory=list)  # no passwords
    role_sessions: dict[str, str] = field(default_factory=dict)  # role -> privilege (logged in)
    role_login_attempted: set[str] = field(default_factory=set)
    role_links: dict[str, set[str]] = field(default_factory=dict)  # role -> URLs linked for that role
    role_checked: set[str] = field(default_factory=set)
    tls_checked: set[str] = field(default_factory=set)  # origins whose TLS configuration was probed
    current_url: str | None = None
    authenticated: bool = False
    last_status: int | None = None
    last_deviation: float | None = None

    def add_endpoint(self, url: str, depth: int, source: str) -> bool:
        cu = canonical_url(url)
        if cu in self.endpoints:
            return False
        self.endpoints[cu] = EndpointInfo(cu, depth, source)
        return True

    def counts(self) -> dict[str, int]:
        return {
            "endpoints": len(self.endpoints),
            "forms": len(self.forms),
            "inputs": sum(len(f.fields) for f in self.forms.values()),
            "technologies": len(self.technologies),
            "findings": len(self.finding_keys),
        }

    # ---------------------------------------------------------------- coverage
    def page_coverage(self) -> float:
        reachable = [e for e in self.endpoints.values() if e.depth <= self.max_depth]
        if not reachable:
            return 0.0
        return sum(1 for e in reachable if e.visited or e.fetch_failed) / len(reachable)

    def form_coverage(self) -> float:
        total = sum(len(f.fields) for f in self.forms.values())
        if total == 0:
            return 1.0 if self.pages else 0.0
        done = sum(len(f.reflection_tested & set(f.fields)) + len(f.sql_tested & set(f.fields)) for f in self.forms.values())
        return done / (2 * total)

    def analysis_coverage(self) -> float:
        if not self.pages:
            return 0.0
        return sum(len(p.analyses_done) for p in self.pages.values()) / (len(PASSIVE_ANALYSES) * len(self.pages))

    def coverage(self) -> float:
        return round((self.page_coverage() + self.form_coverage() + self.analysis_coverage()) / 3, 4)

    # ---------------------------------------------------------------- state
    def state(self) -> "MDPState":
        page = self.pages.get(canonical_url(self.current_url)) if self.current_url else None
        return MDPState(
            url=self.current_url or self.target_url,
            state_hash=page.state_hash if page else "initial",
            depth=page.depth if page else 0,
            forms=[k for k, f in self.forms.items() if canonical_url(f.page_url) == canonical_url(self.current_url or "")],
            inputs=sum(len(f.fields) for f in self.forms.values()),
            authenticated=self.authenticated,
            visited_routes=sum(1 for e in self.endpoints.values() if e.visited),
            discovered_routes=len(self.endpoints),
            executed_actions=sum(self.executed.values()),
            last_status=self.last_status,
            last_deviation=self.last_deviation,
            known_findings=len(self.finding_keys),
            coverage=self.coverage(),
        )


@dataclass
class MDPState:
    url: str
    state_hash: str
    depth: int
    forms: list[str]
    inputs: int
    authenticated: bool
    visited_routes: int
    discovered_routes: int
    executed_actions: int
    last_status: int | None
    last_deviation: float | None
    known_findings: int
    coverage: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url, "state_hash": self.state_hash, "depth": self.depth, "forms_on_page": len(self.forms),
            "inputs_known": self.inputs, "authenticated": self.authenticated, "visited_routes": self.visited_routes,
            "discovered_routes": self.discovered_routes, "executed_actions": self.executed_actions,
            "last_status": self.last_status, "last_deviation": self.last_deviation,
            "known_findings": self.known_findings, "coverage": self.coverage,
        }
