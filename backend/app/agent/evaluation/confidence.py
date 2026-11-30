"""Module H: Confidence scoring.

    Confidence = alpha * D + beta * E + gamma * R      (alpha + beta + gamma = 1)

D  detection consistency  - how consistently the indicator appears where checked
E  evidence quality       - directness of the evidence (raw header/body proof = 1.0,
                            heuristic/absence-of-token inference lower)
R  reproducibility        - 1.0 when re-observed in an independent request,
                            0.5 when observed once, 0 when a re-check failed

Verification status:
    verified   confidence >= 0.80 and R == 1.0 (independently reproduced)
    likely     confidence >= 0.55
    suspected  otherwise
"""
from __future__ import annotations

from dataclasses import dataclass

DEFAULT_CONFIDENCE_WEIGHTS = {"alpha": 0.4, "beta": 0.35, "gamma": 0.25}


def normalize_weights(weights: dict[str, float] | None) -> dict[str, float]:
    w = dict(DEFAULT_CONFIDENCE_WEIGHTS)
    if weights:
        for k in w:
            if k in weights:
                w[k] = max(0.0, float(weights[k]))
    total = sum(w.values())
    if total <= 0:
        return dict(DEFAULT_CONFIDENCE_WEIGHTS)
    return {k: v / total for k, v in w.items()}


@dataclass
class ConfidenceResult:
    value: float
    components: dict[str, float]
    status: str


def verification_status(value: float, reproducibility: float) -> str:
    if value >= 0.80 and reproducibility >= 1.0:
        return "verified"
    if value >= 0.55:
        return "likely"
    return "suspected"


def score_confidence(detection: float, evidence: float, reproducibility: float,
                     weights: dict[str, float] | None = None, *, cap_status: str | None = None) -> ConfidenceResult:
    w = normalize_weights(weights)
    d, e, r = (min(1.0, max(0.0, x)) for x in (detection, evidence, reproducibility))
    value = w["alpha"] * d + w["beta"] * e + w["gamma"] * r
    status = verification_status(value, r)
    order = ["suspected", "likely", "verified"]
    if cap_status and order.index(status) > order.index(cap_status):
        status = cap_status  # some checks are indicators only and may never be "verified"
    return ConfidenceResult(
        value=round(value, 4),
        components={"D": round(d, 4), "E": round(e, 4), "R": round(r, 4), **{k: round(v, 4) for k, v in w.items()}},
        status=status,
    )
