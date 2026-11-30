"""Experiment results API (benchmark runs and ablations)."""
from __future__ import annotations

import json
import re

from fastapi import APIRouter
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field

from app.core.errors import ConflictError, NotFoundError, ValidationFailed
from app.core.scope import build_scope_policy
from app.services.benchmark import CONFIGS, RESULTS_DIR, benchmark_job

router = APIRouter(prefix="/api/experiments", tags=["experiments"])
NAME_RE = re.compile(r"^benchmark_[A-Za-z0-9_-]+\.(json|csv)$")


class BenchmarkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_url: str = Field(max_length=2048)
    configs: list[str] = Field(default_factory=lambda: ["rule_based_baseline", "mdp_adaptive", "llm_assisted"], max_length=10)
    seeds: list[int] = Field(default_factory=lambda: [1, 2, 3], min_length=1, max_length=10)
    max_actions: int = Field(default=60, ge=5, le=300)
    max_depth: int = Field(default=3, ge=0, le=6)
    timeout_seconds: int = Field(default=300, ge=30, le=1800)
    authorization_confirmed: bool
    label: str = Field(default="", max_length=40)


@router.get("")
def list_results():
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    items = []
    for p in sorted(RESULTS_DIR.glob("benchmark_*.json"), reverse=True):
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        items.append({"name": p.name, "generated_at": doc.get("generated_at"), "label": doc.get("label"),
                      "target": doc.get("target"), "configs": list((doc.get("configs") or {}).keys()),
                      "seeds": doc.get("seeds"), "budget": doc.get("budget"),
                      "has_csv": (RESULTS_DIR / p.name.replace(".json", ".csv")).is_file()})
    return {"items": items, "available_configs": list(CONFIGS), "job": benchmark_job.state}


@router.get("/job")
def job_status():
    return benchmark_job.state


@router.post("/run", status_code=202)
def run(body: BenchmarkRequest):
    if not body.authorization_confirmed:
        raise ValidationFailed("Authorization must be confirmed")
    build_scope_policy(body.target_url, "local_lab")  # benchmarks are local-lab only
    unknown = [c for c in body.configs if c not in CONFIGS]
    if unknown:
        raise ValidationFailed(f"Unknown configs: {unknown}")
    try:
        return benchmark_job.start(target=body.target_url, configs=body.configs, seeds=body.seeds,
                                   max_actions=body.max_actions, max_depth=body.max_depth,
                                   timeout_seconds=body.timeout_seconds, label=body.label)
    except RuntimeError as exc:
        raise ConflictError(str(exc)) from exc


@router.get("/{name}")
def get_result(name: str):
    if not NAME_RE.match(name):
        raise NotFoundError("Result not found")
    path = RESULTS_DIR / name
    if not path.is_file():
        raise NotFoundError("Result not found")
    if name.endswith(".csv"):
        return FileResponse(path, media_type="text/csv", filename=name)
    return json.loads(path.read_text(encoding="utf-8"))
