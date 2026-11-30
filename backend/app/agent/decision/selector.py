"""Action-selection strategies.

* ``RuleBasedSelector`` -- baseline: fixed priority order, breadth-first crawl,
  no adaptation and no verification revisits.
* ``MDPSelector`` -- weighted-utility, epsilon-greedy policy over A(s). Utility
  combines a per-action-type value estimate Q(type) (updated online from observed
  rewards with a constant step size -- a bandit-style running estimate, *not* a
  trained reinforcement-learning policy), a novelty bonus, and cost/risk penalties.
* ``LLMSelector`` (in ``app.agent.reasoning.llm``) asks the LLM to choose among the
  MDP's top-k shortlist and falls back to ``MDPSelector`` on any failure.
"""
from __future__ import annotations

import math
import random
from dataclasses import dataclass, field
from typing import Any

from app.agent.decision.actions import Action
from app.agent.decision.state import KnowledgeBase, MDPState, canonical_url
from app.agent.evaluation.reward import RISK_PENALTY, RewardWeights

PRIOR_Q = {
    "inspect_page": 0.60,
    "follow_link": 0.50,
    "inspect_headers": 0.50,
    "inspect_cookies": 0.40,
    "inspect_forms": 0.45,
    "inspect_dom": 0.35,
    "passive_check": 0.30,
    "inspect_robots": 0.40,
    "analyze_input": 0.45,
    "validation_check": 0.40,
    "access_check": 0.45,
    "revisit_page": 0.30,
    "role_login": 0.55,
    "role_access_check": 0.55,
    "stop": 0.0,
}
COST_ESTIMATE = {  # expected normalized latency (navigation/probes are network-bound)
    "inspect_page": 0.3, "follow_link": 0.3, "analyze_input": 0.3, "validation_check": 0.4, "access_check": 0.2,
    "revisit_page": 0.3, "inspect_robots": 0.1, "role_login": 0.2, "role_access_check": 0.4,
}
RULE_ORDER = ["inspect_page", "inspect_headers", "inspect_cookies", "inspect_dom", "inspect_forms", "passive_check",
              "analyze_input", "validation_check", "inspect_robots", "follow_link", "access_check", "role_login", "role_access_check", "stop"]


@dataclass
class Decision:
    action: Action
    source: str
    reasoning_summary: str
    objective: str
    confidence: float
    expected_observation: str
    candidates: list[dict[str, Any]] = field(default_factory=list)
    target_element: str | None = None
    llm_usage: dict[str, Any] | None = None
    llm_error: str | None = None


EXPECTED = {
    "inspect_page": "Page structure, headers, cookies and links",
    "follow_link": "A new page state with further links/forms",
    "inspect_headers": "Presence/absence of security headers",
    "inspect_cookies": "Cookie attribute weaknesses",
    "inspect_dom": "Comments, secrets or disclosure in source",
    "inspect_forms": "Form inventory and static configuration issues",
    "passive_check": "Transport / mixed-content / error disclosure indicators",
    "inspect_robots": "Additional in-scope route hints",
    "analyze_input": "Whether the input is reflected and encoded",
    "validation_check": "Whether malformed input triggers database errors",
    "access_check": "Whether an admin-like route is reachable without auth",
    "revisit_page": "Independent re-observation of earlier findings",
    "role_login": "An authenticated session and the links visible to that role",
    "role_access_check": "Whether a lower-privileged role is denied a privileged resource",
    "stop": "End of exploration",
}


def _objective(a: Action) -> str:
    return f"{a.description}" + (f" ({a.params['field']})" if a.params.get("field") else "")


class RuleBasedSelector:
    name = "rule_based"

    def select(self, state: MDPState, kb: KnowledgeBase, candidates: list[Action]) -> Decision:
        ranked = sorted(candidates, key=lambda a: (RULE_ORDER.index(a.type), a.params.get("depth", 0)))
        # The baseline never verifies; it stops when only stop/revisits remain.
        ranked = [a for a in ranked if a.type != "revisit_page"] or [Action("stop")]
        a = ranked[0]
        return Decision(a, "rule_based",
                        f"Rule-based baseline: next item in the fixed priority order ({a.type}).",
                        _objective(a), 1.0, EXPECTED[a.type],
                        [{"id": c.id, "type": c.type, "rank": i} for i, c in enumerate(ranked[:8])], a.target)

    def update(self, action_type: str, reward: float) -> None:  # no learning
        return None


class MDPSelector:
    name = "mdp"

    def __init__(self, weights: RewardWeights, *, epsilon: float = 0.1, seed: int = 7, alpha: float = 0.3,
                 adaptive: bool = True, novelty: bool = True, ucb_c: float = 0.15) -> None:
        self.weights = weights
        self.epsilon = max(0.0, min(1.0, epsilon))
        self.rng = random.Random(seed)
        self.alpha = alpha
        self.adaptive = adaptive
        self.use_novelty = novelty
        self.q: dict[str, float] = dict(PRIOR_Q)
        self.n: dict[str, int] = {k: 0 for k in PRIOR_Q}
        self.ucb_c = ucb_c if adaptive else 0.0

    @staticmethod
    def expected_gain(a: Action, kb: KnowledgeBase) -> float:
        """State feature phi(s, a) in [0, 1]: does the observed page give this action anything to work on?"""
        page = kb.pages.get(a.target or "") if a.target else None
        if page is None:
            return 1.0
        if a.type == "inspect_forms":
            return 1.0 if page.dom.get("forms") else 0.05
        if a.type == "inspect_cookies":
            return 1.0 if page.set_cookie else 0.05
        if a.type == "inspect_headers":
            sig = tuple(sorted(h for h in page.headers if h.startswith(("content-security", "x-frame", "x-content",
                                                                         "referrer", "permissions", "strict-transport"))))
            seen = {tuple(sorted(h for h in p.headers if h.startswith(("content-security", "x-frame", "x-content", "referrer",
                                                                        "permissions", "strict-transport"))))
                    for u, p in kb.pages.items() if "inspect_headers" in p.analyses_done}
            return 0.1 if sig in seen else 1.0
        if a.type == "inspect_dom":
            return 1.0 if (page.dom.get("comments") or page.dom.get("inline_scripts")) else 0.2
        if a.type == "passive_check":
            return 0.6
        if a.type == "revisit_page":
            pending = [k for k, u in kb.finding_urls.items() if canonical_url(u) == canonical_url(page.final_url)
                       and kb.finding_keys.get(k) != "verified"]
            return 1.0 if pending else 0.0
        return 1.0

    def utility(self, a: Action, kb: KnowledgeBase) -> tuple[float, dict[str, float]]:
        q = self.q.get(a.type, 0.0)
        gain = self.expected_gain(a, kb)
        total_n = sum(self.n.values())
        bonus = self.ucb_c * math.sqrt(math.log(total_n + 1) / (self.n.get(a.type, 0) + 1))
        novelty = 0.0
        if self.use_novelty:
            if a.type in ("follow_link", "inspect_page"):
                novelty = 1.0 / (1 + int(a.params.get("depth", 0)))
            elif a.type in ("analyze_input", "validation_check", "role_login", "role_access_check"):
                novelty = 0.5
            elif a.type == "revisit_page":
                novelty = 0.0
            else:
                novelty = 0.3
        cost = COST_ESTIMATE.get(a.type, 0.05)
        risk = RISK_PENALTY[a.risk]
        if a.type == "stop":
            return 0.0, {"q": 0.0, "novelty": 0.0, "cost": 0.0, "risk": 0.0}
        u = (q + bonus) * gain + self.weights.novelty * novelty - self.weights.cost * cost - self.weights.risk * risk
        return u, {"q": round(q, 4), "gain": round(gain, 3), "ucb": round(bonus, 4), "novelty": round(novelty, 4),
                   "cost": cost, "risk": risk}

    def rank(self, kb: KnowledgeBase, candidates: list[Action]) -> list[tuple[Action, float, dict[str, float]]]:
        scored = [(a, *self.utility(a, kb)) for a in candidates]
        scored.sort(key=lambda t: (-t[1], t[0].id))
        return scored

    def select(self, state: MDPState, kb: KnowledgeBase, candidates: list[Action]) -> Decision:
        ranked = self.rank(kb, candidates)
        top = [{"id": a.id, "type": a.type, "target": a.target, "utility": round(u, 4), **parts}
               for a, u, parts in ranked[:8]]
        non_stop = [t for t in ranked if t[0].type != "stop"]
        best, best_u, parts = ranked[0]
        explored = False
        if non_stop and self.rng.random() < self.epsilon:
            best, best_u, parts = self.rng.choice(non_stop)
            explored = True
        if best.type == "stop" or best_u <= 0:
            stop = Action("stop")
            return Decision(stop, "mdp", "MDP: no candidate has positive estimated utility; stopping.",
                            "End exploration", 0.9, EXPECTED["stop"], top)
        why = ("epsilon-greedy exploration (random candidate)" if explored
               else f"highest estimated utility {best_u:.3f} (Q={parts['q']:.2f}, feature gain={parts['gain']:.2f}, "
                    f"UCB bonus={parts['ucb']:.2f}, novelty={parts['novelty']:.2f})")
        conf = max(0.05, min(0.99, 0.5 + best_u / 2))
        return Decision(best, "mdp", f"MDP policy: {why}.", _objective(best), round(conf, 3), EXPECTED[best.type], top,
                        best.target)

    def update(self, action_type: str, reward: float) -> None:
        self.n[action_type] = self.n.get(action_type, 0) + 1
        if not self.adaptive:
            return
        q = self.q.get(action_type, 0.0)
        self.q[action_type] = q + self.alpha * (reward - q)
