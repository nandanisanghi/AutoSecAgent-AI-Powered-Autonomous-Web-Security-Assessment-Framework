"""Reproducible benchmark / ablation runner (shared by the API and experiments/evaluation.py).

Every configuration runs against the same target with the same budget and seed
list. Metrics come only from what each run actually recorded; detection quality
is computed against the lab's ground-truth file.
"""
from __future__ import annotations

import csv
import json
import re
import statistics
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import select

from app.core.config import PROJECT_DIR
from app.core.logging import get_logger
from app.database.session import session_scope
from app.models import Assessment, SecurityFinding
from app.schemas.assessment import AssessmentCreate
from app.services.assessments import create_assessment
from app.services.manager import manager

log = get_logger(__name__)

RESULTS_DIR = PROJECT_DIR / "experiments" / "results"
GROUND_TRUTH = PROJECT_DIR / "lab" / "vulnerable_demo_app" / "ground_truth.json"

CONFIGS: dict[str, dict[str, Any]] = {
    "rule_based_baseline": {"strategy": "rule_based"},
    "mdp_adaptive": {"strategy": "mdp_adaptive"},
    "llm_assisted": {"strategy": "llm_assisted", "llm_mode": "auto"},
    "ablation_no_novelty": {"strategy": "mdp_adaptive", "ablation": {"disable_novelty": True}},
    "ablation_no_adaptive": {"strategy": "mdp_adaptive", "ablation": {"disable_adaptive": True}},
    "ablation_no_verification": {"strategy": "mdp_adaptive", "ablation": {"disable_verification": True}},
    "ablation_no_deviation": {"strategy": "mdp_adaptive", "ablation": {"disable_deviation": True}},
}

METRIC_KEYS = ["endpoints_discovered", "pages_visited", "page_coverage", "form_coverage", "coverage", "unique_states",
               "findings_total", "verified_findings", "true_positives", "false_positives", "false_positive_rate",
               "recall", "duration_seconds", "avg_action_latency_ms", "llm_tokens", "llm_cost_usd",
               "exploration_efficiency", "actions", "requests_made"]


def load_ground_truth(path: Path = GROUND_TRUTH) -> dict[str, Any]:
    if not path.is_file():
        return {"expected": [], "tolerated": []}
    return json.loads(path.read_text(encoding="utf-8"))


def score_against_ground_truth(findings: list[dict[str, Any]], gt: dict[str, Any], *,
                               with_test_accounts: bool = False, scheme: str = "http") -> dict[str, Any]:
    def applies(e: dict[str, Any]) -> bool:
        return e.get("scheme", scheme) == scheme and (with_test_accounts or not e.get("requires_test_accounts"))

    expected = [e for e in gt.get("expected", []) if applies(e)]
    tolerated = [e for e in gt.get("tolerated", []) if e.get("scheme", scheme) == scheme]

    def matches(entry: dict[str, Any], f: dict[str, Any]) -> bool:
        if entry["check_id"] != f["check_id"]:
            return False
        pat = entry.get("path_regex")
        if pat and not re.search(pat, urlsplit(f["affected_url"]).path):
            return False
        sub = entry.get("title_contains")
        return not sub or sub.lower() in f["title"].lower()

    matched_expected: set[int] = set()
    tp = fp = 0
    fp_items = []
    for f in findings:
        hit = [i for i, e in enumerate(expected) if matches(e, f)]
        if hit:
            tp += 1
            matched_expected.update(hit)
        elif any(matches(t, f) for t in tolerated):
            continue
        else:
            fp += 1
            fp_items.append({"check_id": f["check_id"], "url": f["affected_url"], "title": f["title"]})
    total = tp + fp
    return {"true_positives": tp, "false_positives": fp, "false_positive_rate": round(fp / total, 4) if total else 0.0,
            "expected_total": len(expected), "expected_detected": len(matched_expected),
            "recall": round(len(matched_expected) / len(expected), 4) if expected else None,
            "missed": [e for i, e in enumerate(expected) if i not in matched_expected], "false_positive_items": fp_items}


def run_single(target: str, config_name: str, *, seed: int, max_actions: int, max_depth: int, timeout_seconds: int,
               profile: str = "standard", request_delay_ms: int = 0) -> dict[str, Any]:
    cfg = CONFIGS[config_name]
    body = AssessmentCreate(name=f"bench:{config_name}:seed{seed}", target_url=target, environment="local_lab",
                            authorization_confirmed=True, authorization_statement="Benchmark against local lab",
                            max_actions=max_actions, max_depth=max_depth, timeout_seconds=timeout_seconds,
                            request_delay_ms=request_delay_ms, seed=seed, profile=profile,
                            strategy=cfg["strategy"], llm_mode=cfg.get("llm_mode", "auto"), ablation=cfg.get("ablation", {}))
    with session_scope() as db:
        a = create_assessment(db, body)
        aid = a.id
    manager.start(aid)
    manager.wait(aid, timeout=timeout_seconds + 120)
    with session_scope() as db:
        a = db.get(Assessment, aid)
        stats = dict(a.stats or {})
        status = a.status
        findings = [{"check_id": f.check_id, "affected_url": f.affected_url, "title": f.title,
                     "verification_status": f.verification_status, "severity": f.severity}
                    for f in db.execute(select(SecurityFinding).where(SecurityFinding.assessment_id == aid)).scalars()]
    gt = score_against_ground_truth(findings, load_ground_truth(), scheme=urlsplit(target).scheme)
    stats.update({k: gt[k] for k in ("true_positives", "false_positives", "false_positive_rate", "recall",
                                     "expected_detected", "expected_total")})
    stats["verified_findings"] = sum(1 for f in findings if f["verification_status"] == "verified")
    return {"config": config_name, "seed": seed, "assessment_id": aid, "status": status, "metrics": stats,
            "missed": gt["missed"], "false_positive_items": gt["false_positive_items"]}


def aggregate(runs: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for name in dict.fromkeys(r["config"] for r in runs):
        rs = [r for r in runs if r["config"] == name and r["status"] in ("completed", "stopped")]
        agg: dict[str, Any] = {"runs": len(rs)}
        for k in METRIC_KEYS:
            vals = [float(r["metrics"][k]) for r in rs if isinstance(r["metrics"].get(k), (int, float))]
            if vals:
                agg[k] = {"mean": round(statistics.fmean(vals), 4), "std": round(statistics.pstdev(vals), 4) if len(vals) > 1 else 0.0}
        llm_modes = {r["metrics"].get("llm_mode") for r in rs}
        agg["llm_mode"] = sorted(m for m in llm_modes if m)
        out[name] = agg
    return out


def run_benchmark(target: str, *, configs: list[str] | None = None, seeds: list[int] | None = None, max_actions: int = 60,
                  max_depth: int = 3, timeout_seconds: int = 300, profile: str = "standard", label: str = "",
                  progress: dict[str, Any] | None = None) -> Path:
    configs = configs or ["rule_based_baseline", "mdp_adaptive", "llm_assisted"]
    unknown = [c for c in configs if c not in CONFIGS]
    if unknown:
        raise ValueError(f"Unknown configs: {unknown}")
    seeds = seeds or [1, 2, 3]
    runs: list[dict[str, Any]] = []
    total = len(configs) * len(seeds)
    started = time.time()
    for name in configs:
        for seed in seeds:
            if progress is not None:
                progress.update({"current": f"{name} seed {seed}", "done": len(runs), "total": total})
            log.info("Benchmark run %s seed=%s", name, seed)
            runs.append(run_single(target, name, seed=seed, max_actions=max_actions, max_depth=max_depth,
                                   timeout_seconds=timeout_seconds, profile=profile))
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    stem = f"benchmark_{ts}" + (f"_{re.sub(r'[^A-Za-z0-9_-]', '', label)[:40]}" if label else "")
    doc = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "label": label,
        "target": target,
        "budget": {"max_actions": max_actions, "max_depth": max_depth, "timeout_seconds": timeout_seconds, "profile": profile},
        "seeds": seeds,
        "configs": {c: CONFIGS[c] for c in configs},
        "wall_clock_seconds": round(time.time() - started, 1),
        "ground_truth_file": str(GROUND_TRUTH.relative_to(PROJECT_DIR)) if GROUND_TRUTH.is_file() else None,
        "summary": aggregate(runs),
        "runs": runs,
        "notes": "All values are measured from actual runs. llm_assisted without OPENAI_API_KEY runs as labelled MDP fallback.",
    }
    json_path = RESULTS_DIR / f"{stem}.json"
    json_path.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
    with (RESULTS_DIR / f"{stem}.csv").open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["config", "seed", "status", "assessment_id", "llm_mode", *METRIC_KEYS])
        for r in runs:
            w.writerow([r["config"], r["seed"], r["status"], r["assessment_id"], r["metrics"].get("llm_mode"),
                        *[r["metrics"].get(k) for k in METRIC_KEYS]])
    if progress is not None:
        progress.update({"current": None, "done": total, "total": total, "result": json_path.name})
    return json_path


class BenchmarkJob:
    """Single background benchmark job for the API."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.thread: threading.Thread | None = None
        self.state: dict[str, Any] = {"running": False}

    def start(self, **kwargs: Any) -> dict[str, Any]:
        with self.lock:
            if self.thread and self.thread.is_alive():
                raise RuntimeError("A benchmark is already running")
            self.state = {"running": True, "started_at": datetime.now(timezone.utc).isoformat(), "error": None,
                          "params": {k: v for k, v in kwargs.items()}}

            def _run() -> None:
                try:
                    path = run_benchmark(progress=self.state, **kwargs)
                    self.state["result"] = path.name
                except Exception as exc:
                    log.exception("Benchmark failed")
                    self.state["error"] = str(exc)[:300]
                finally:
                    self.state["running"] = False

            self.thread = threading.Thread(target=_run, name="benchmark", daemon=True)
            self.thread.start()
            return dict(self.state)


benchmark_job = BenchmarkJob()
