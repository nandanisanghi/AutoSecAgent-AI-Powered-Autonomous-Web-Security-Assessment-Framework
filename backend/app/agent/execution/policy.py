"""Deterministic policy engine -- the only component that can authorize an action.

The LLM (or any selector) only *proposes*. Before execution every proposal is
checked here: known action type, allowed by the assessment profile, risk not
high, target in scope, depth/budget limits respected, and not a duplicate.
Payloads are never taken from the proposal; executors generate them from the
whitelist in ``app.scanner.probes``.
"""
from __future__ import annotations

from dataclasses import dataclass

from app.agent.decision.actions import ACTION_TYPES, PROFILE_ACTIONS, Action
from app.agent.decision.state import KnowledgeBase
from app.core.scope import ScopePolicy


@dataclass
class PolicyVerdict:
    approved: bool
    reason: str


class PolicyEngine:
    def __init__(self, scope: ScopePolicy, profile: str, max_depth: int) -> None:
        self.scope = scope
        self.profile = profile
        self.max_depth = max_depth

    def validate(self, action: Action, kb: KnowledgeBase, actions_remaining: int) -> PolicyVerdict:
        if action.type not in ACTION_TYPES:
            return PolicyVerdict(False, f"Unknown action type '{action.type}'")
        if action.type == "stop":
            return PolicyVerdict(True, "Stop is always permitted")
        if action.type not in PROFILE_ACTIONS.get(self.profile, set()):
            return PolicyVerdict(False, f"Action '{action.type}' is not permitted by the '{self.profile}' profile")
        if action.risk == "high":
            return PolicyVerdict(False, "High-risk actions are never executed")
        if actions_remaining <= 0:
            return PolicyVerdict(False, "Action budget exhausted")
        if kb.executed[action.id] > 0:
            return PolicyVerdict(False, "Duplicate action (already executed); loop prevention")

        if action.type in ("analyze_input", "validation_check"):
            form = kb.forms.get(action.target or "")
            if form is None:
                return PolicyVerdict(False, "Unknown form")
            if action.params.get("field") not in form.fields:
                return PolicyVerdict(False, "Field is not a testable input of this form")
            url = form.action
        elif action.type == "role_login":
            if not any(a["role"] == action.target for a in kb.test_accounts):
                return PolicyVerdict(False, "Unknown test account role")
            if action.target in kb.role_login_attempted:
                return PolicyVerdict(False, "Only one login attempt per test account is allowed")
            url = action.params.get("login_url")
        else:
            url = action.target
        if not url:
            return PolicyVerdict(False, "Action has no target")
        decision = self.scope.check(url)
        if not decision.allowed:
            return PolicyVerdict(False, f"Target out of scope: {decision.reason}")
        if action.type == "follow_link":
            depth = int(action.params.get("depth", 0))
            if depth > self.max_depth:
                return PolicyVerdict(False, f"Depth {depth} exceeds maximum {self.max_depth}")
        return PolicyVerdict(True, "Approved by deterministic policy")
