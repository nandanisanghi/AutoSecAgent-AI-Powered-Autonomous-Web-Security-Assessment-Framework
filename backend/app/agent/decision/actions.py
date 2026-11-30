"""MDP action space A(s): candidate generation for the current knowledge state."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from app.agent.decision.state import PASSIVE_ANALYSES, KnowledgeBase, canonical_url
from app.scanner.checks import ADMIN_PATH

ACTION_TYPES = {
    "inspect_page": ("Navigate to an in-scope URL and observe it", "low"),
    "follow_link": ("Follow an in-scope link discovered on a page", "low"),
    "inspect_headers": ("Analyse HTTP response headers of a visited page", "low"),
    "inspect_cookies": ("Analyse cookie security attributes of a visited page", "low"),
    "inspect_dom": ("Analyse DOM/page source for sensitive information", "low"),
    "inspect_forms": ("Enumerate and statically analyse forms on a page", "low"),
    "passive_check": ("Transport, mixed-content and disclosure checks", "low"),
    "inspect_robots": ("Read robots.txt for in-scope route hints", "low"),
    "analyze_input": ("Benign reflection probe on one form input", "low"),
    "validation_check": ("Benign malformed-input (single quote) validation check on one input", "medium"),
    "access_check": ("Unauthenticated request to an admin-like discovered route", "low"),
    "revisit_page": ("Re-fetch a page to independently verify findings", "low"),
    "role_login": ("Sign in once with an authorized test account (isolated session)", "low"),
    "role_access_check": ("Compare access to a privileged resource across test-account roles", "low"),
    "stop": ("Stop exploration", "low"),
}

# Which action types each assessment profile may use (enforced again by the policy engine).
PROFILE_ACTIONS = {
    "passive": {"inspect_page", "follow_link", "inspect_headers", "inspect_cookies", "inspect_dom", "inspect_forms",
                "passive_check", "inspect_robots", "revisit_page", "stop"},  # no logins or probes in passive mode
    "standard": set(ACTION_TYPES),
    "thorough": set(ACTION_TYPES),
}


@dataclass
class Action:
    type: str
    target: str | None = None
    params: dict[str, Any] = field(default_factory=dict)

    @property
    def risk(self) -> str:
        return ACTION_TYPES[self.type][1]

    @property
    def id(self) -> str:
        bits = [self.type]
        if self.target:
            bits.append(self.target)
        if self.params.get("field"):
            bits.append(f"field={self.params['field']}")
        return "::".join(bits)

    @property
    def description(self) -> str:
        return ACTION_TYPES[self.type][0]

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "type": self.type, "target": self.target, "params": self.params,
                "risk": self.risk, "description": self.description}


LOGOUT_PATH = re.compile(r"(log-?out|sign-?out|logoff|delete|remove)", re.I)


def privileged_candidates(kb: KnowledgeBase) -> list[str]:
    """URLs linked for a higher-privileged role but not for any lower-privileged role."""
    privs = set(kb.role_sessions.values())
    if not {"high", "low"} <= privs:
        return []
    high = set().union(*(kb.role_links.get(r, set()) for r, p in kb.role_sessions.items() if p == "high"))
    low = set().union(*(kb.role_links.get(r, set()) for r, p in kb.role_sessions.items() if p == "low"))
    return sorted(u for u in high - low if u not in kb.role_checked and not LOGOUT_PATH.search(urlsplit(u).path))


def generate_candidates(kb: KnowledgeBase, profile: str, *, enable_verification: bool = True,
                        max_revisits_per_page: int = 1) -> list[Action]:
    allowed = PROFILE_ACTIONS.get(profile, PROFILE_ACTIONS["standard"])
    out: list[Action] = []

    if not kb.pages:
        return [Action("inspect_page", canonical_url(kb.target_url))]

    # Passive analyses for every visited page not yet analysed.
    for url, page in kb.pages.items():
        for analysis in PASSIVE_ANALYSES:
            if analysis not in page.analyses_done:
                out.append(Action(analysis, url))

    if not kb.robots_checked:
        out.append(Action("inspect_robots", urljoin(kb.target_url, "/robots.txt")))

    # Exploration: unvisited endpoints within depth.
    for url, ep in kb.endpoints.items():
        if ep.depth > kb.max_depth:
            continue
        if ADMIN_PATH.search(urlsplit(url).path + "/") and url not in kb.access_checked:
            out.append(Action("access_check", url))
        if not (ep.visited or ep.fetch_failed):
            out.append(Action("follow_link", url, {"depth": ep.depth, "source": ep.source}))

    # Benign input probes.
    for key, form in kb.forms.items():
        if not form.inspected:
            continue
        for fname in form.fields:
            if fname not in form.reflection_tested:
                out.append(Action("analyze_input", key, {"field": fname}))
            if fname not in form.sql_tested:
                out.append(Action("validation_check", key, {"field": fname}))

    # Authorized test accounts: one login attempt per role, then role-differential access checks.
    for acct in kb.test_accounts:
        if acct["role"] not in kb.role_login_attempted:
            out.append(Action("role_login", acct["role"], {"login_url": acct["login_url"]}))
    for url in privileged_candidates(kb):
        out.append(Action("role_access_check", url))

    # Verification revisits: pages with findings not yet verified.
    if enable_verification and any(s != "verified" for s in kb.finding_keys.values()):
        for url, page in kb.pages.items():
            if page.revisits < max_revisits_per_page and len(page.analyses_done) >= 3:
                out.append(Action("revisit_page", url))

    out.append(Action("stop"))
    return [a for a in out if a.type == "stop" or (a.type in allowed and kb.executed[a.id] == 0)]
