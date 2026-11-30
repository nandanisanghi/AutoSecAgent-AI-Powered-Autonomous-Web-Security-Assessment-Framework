"""MDP reward function R(s, a).

    R(s,a) = ( w1*Novelty + w2*CoverageGain + w3*InformationGain + w4*VerifiedFinding
               - w5*ExecutionCost - w6*RiskPenalty ) / (w1 + w2 + w3 + w4)

Every component is normalized to [0, 1]:

Novelty          1 if the action reached a never-seen state hash, else 1/(1+visits)
                 for revisits, 0 for analyses that do not change state but were new.
CoverageGain     increase in the overall coverage metric (0..1) caused by the action.
InformationGain  explainable approximation: share of newly discovered elements
                 (see deviation.information_gain).
VerifiedFinding  sum over new/upgraded findings of a status weight
                 (suspected 0.3, likely 0.6, verified 1.0), capped at 1.
ExecutionCost    action latency / action timeout, capped at 1.
RiskPenalty      low 0, medium 0.5, high 1 (high-risk actions are blocked by policy anyway).

Dividing by the sum of positive weights keeps R in [-(w5+w6)/(w1..w4), 1].
"""
from __future__ import annotations

from dataclasses import asdict, dataclass

RISK_PENALTY = {"low": 0.0, "medium": 0.5, "high": 1.0}
FINDING_STATUS_WEIGHT = {"suspected": 0.3, "likely": 0.6, "verified": 1.0}


@dataclass
class RewardWeights:
    novelty: float = 0.25
    coverage: float = 0.25
    information: float = 0.20
    finding: float = 0.30
    cost: float = 0.10
    risk: float = 0.20

    @classmethod
    def from_dict(cls, data: dict | None) -> "RewardWeights":
        w = cls()
        for k, v in (data or {}).items():
            if hasattr(w, k):
                setattr(w, k, max(0.0, float(v)))
        return w

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RewardComponents:
    novelty: float = 0.0
    coverage_gain: float = 0.0
    information_gain: float = 0.0
    verified_finding: float = 0.0
    execution_cost: float = 0.0
    risk_penalty: float = 0.0

    def clamp(self) -> "RewardComponents":
        for k, v in asdict(self).items():
            setattr(self, k, min(1.0, max(0.0, float(v))))
        return self


def compute_reward(c: RewardComponents, w: RewardWeights) -> tuple[float, dict]:
    c.clamp()
    pos = w.novelty + w.coverage + w.information + w.finding
    pos = pos if pos > 0 else 1.0
    value = (
        w.novelty * c.novelty
        + w.coverage * c.coverage_gain
        + w.information * c.information_gain
        + w.finding * c.verified_finding
        - w.cost * c.execution_cost
        - w.risk * c.risk_penalty
    ) / pos
    return round(value, 4), {k: round(v, 4) for k, v in asdict(c).items()}
