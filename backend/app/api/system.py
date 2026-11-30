"""Health and settings endpoints. Secrets are never returned in full."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.agent.evaluation.confidence import DEFAULT_CONFIDENCE_WEIGHTS
from app.agent.evaluation.reward import RewardWeights
from app.core.config import get_settings
from app.database.session import get_db
from app.models import AppSetting, utcnow
from app.schemas.assessment import SettingsUpdate
from app.services.manager import manager

router = APIRouter(prefix="/api", tags=["system"])


def _browser_installed() -> bool:
    try:
        from playwright._impl._driver import compute_driver_executable  # noqa: F401
        import os
        from pathlib import Path

        base = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        candidates = [Path(base)] if base and base != "0" else []
        candidates += [Path.home() / "AppData/Local/ms-playwright", Path.home() / ".cache/ms-playwright",
                       Path.home() / "Library/Caches/ms-playwright", Path("/ms-playwright")]
        return any(p.is_dir() and any(c.name.startswith("chromium") for c in p.iterdir()) for p in candidates)
    except Exception:
        return False


@router.get("/health")
def health(db: Session = Depends(get_db)):
    s = get_settings()
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    return {"status": "ok" if db_ok else "degraded", "database": "ok" if db_ok else "error",
            "browser_installed": _browser_installed(), "llm_configured": s.llm_configured,
            "active_assessments": len(manager.active_ids()), "version": "1.0.0"}


def _defaults(db: Session) -> dict:
    s = get_settings()
    base = {"default_max_depth": s.default_max_depth, "default_max_actions": s.default_max_actions,
            "default_timeout_seconds": s.default_timeout_seconds, "default_strategy": "llm_assisted" if s.llm_configured else "mdp_adaptive",
            "default_profile": "standard", "default_epsilon": 0.1, "default_request_delay_ms": s.request_delay_ms}
    row = db.get(AppSetting, "assessment_defaults")
    if row and isinstance(row.value, dict):
        base.update({k: v for k, v in row.value.items() if k in base})
    return base


@router.get("/settings")
def get_app_settings(db: Session = Depends(get_db)):
    s = get_settings()
    return {
        "llm": {"provider": "openai", "model": s.openai_model, "base_url_configured": bool(s.openai_base_url),
                "api_key_configured": s.llm_configured, "api_key_masked": s.masked_api_key,
                "timeout_seconds": s.llm_timeout_seconds, "max_retries": s.llm_max_retries,
                "input_cost_per_million": s.llm_input_cost_per_million, "output_cost_per_million": s.llm_output_cost_per_million,
                "mode": "llm" if s.llm_configured else "rule_based_fallback",
                "note": "API keys are read from the OPENAI_API_KEY environment variable only and are never stored or returned."},
        "assessment_defaults": _defaults(db),
        "browser": {"engine": "chromium (playwright)", "headless": s.browser_headless,
                    "navigation_timeout_ms": s.browser_navigation_timeout_ms, "ignore_https_errors": s.browser_ignore_https_errors,
                    "installed": _browser_installed()},
        "exploration": {"reward_weights": RewardWeights().to_dict(), "confidence_weights": DEFAULT_CONFIDENCE_WEIGHTS,
                        "max_requests_per_assessment": s.max_requests_per_assessment,
                        "max_concurrent_assessments": s.max_concurrent_assessments},
        "security_policy": {"lab_hosts": s.lab_hosts, "authorized_remote_hosts": s.authorized_remote_hosts,
                            "blocked_ports": sorted(s.blocked_ports),
                            "always_blocked": ["cloud metadata (169.254.169.254, fd00:ec2::254, 100.100.100.200)",
                                               "link-local", "multicast/reserved", "non-canonical IP encodings",
                                               "URLs with credentials", "non-http(s) schemes"],
                            "rules": ["Authorization confirmation required per assessment",
                                      "Every navigation, sub-request and redirect is re-validated against scope",
                                      "Private/loopback addresses only for configured lab hosts",
                                      "LLM proposals pass a deterministic policy engine; payloads are fixed by the system",
                                      "No destructive payloads, brute force, DoS or command execution"]},
    }


@router.put("/settings")
def update_settings(body: SettingsUpdate, db: Session = Depends(get_db)):
    row = db.get(AppSetting, "assessment_defaults")
    current = dict(row.value) if row and isinstance(row.value, dict) else {}
    current.update({k: v for k, v in body.model_dump().items() if v is not None})
    if row is None:
        db.add(AppSetting(key="assessment_defaults", value=current))
    else:
        row.value = current
        row.updated_at = utcnow()
    db.commit()
    return get_app_settings(db)
