"""Model -> JSON serializers shared by the API and reports."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from app.models import Assessment


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def duration_seconds(a: Assessment) -> float | None:
    if a.started_at and a.completed_at:
        s, e = a.started_at, a.completed_at
        if s.tzinfo is None:
            s = s.replace(tzinfo=timezone.utc)
        if e.tzinfo is None:
            e = e.replace(tzinfo=timezone.utc)
        return round((e - s).total_seconds(), 2)
    return None


def serialize_assessment(a: Assessment, *, findings_count: int | None = None, detail: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": a.id,
        "name": a.name,
        "target_url": a.target_url,
        "environment": a.environment,
        "status": a.status,
        "strategy": a.strategy,
        "profile": a.profile,
        "llm_mode_requested": a.llm_mode_requested,
        "llm_mode_effective": a.llm_mode_effective,
        "authorization_confirmed": a.authorization_confirmed,
        "created_at": iso(a.created_at),
        "started_at": iso(a.started_at),
        "completed_at": iso(a.completed_at),
        "duration_seconds": duration_seconds(a),
        "progress": a.progress,
        "coverage": a.coverage,
        "actions_executed": a.actions_executed,
        "pages_visited": a.pages_visited,
        "error_message": a.error_message,
        "stop_reason": a.stop_reason,
        "findings_count": findings_count,
    }
    if detail:
        out["authorization_statement"] = a.authorization_statement
        out["authorized_at"] = iso(a.authorized_at)
        out["stats"] = a.stats or {}
        if a.scope:
            out["scope"] = {"allowed_hosts": a.scope.allowed_hosts, "allowed_path_prefixes": a.scope.allowed_path_prefixes,
                            "excluded_paths": a.scope.excluded_paths, "allowed_ports": a.scope.allowed_ports,
                            "resolved_ips": a.scope.resolved_ips}
        if a.configuration:
            c = a.configuration
            out["configuration"] = {"max_depth": c.max_depth, "max_actions": c.max_actions, "timeout_seconds": c.timeout_seconds,
                                    "request_delay_ms": c.request_delay_ms, "max_requests": c.max_requests,
                                    "epsilon": c.epsilon, "seed": c.seed, "reward_weights": c.reward_weights,
                                    "confidence_weights": c.confidence_weights, "ablation": c.ablation,
                                    "accept_self_signed_tls": bool(c.accept_self_signed_tls),
                                    # usernames and roles only; passwords are never stored
                                    "test_accounts": [{k: t.get(k) for k in ("role", "privilege", "login_url", "username")}
                                                      for t in (c.test_accounts or [])]}
    return out
