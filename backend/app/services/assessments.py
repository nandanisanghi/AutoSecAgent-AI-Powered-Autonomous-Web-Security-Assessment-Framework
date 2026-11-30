"""Assessment creation (scope validation happens here, before anything is stored)."""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.agent.evaluation.confidence import normalize_weights
from app.agent.evaluation.reward import RewardWeights
from app.core.errors import ScopeViolation
from app.core.scope import build_scope_policy
from app.services.credentials import vault
from app.models import Assessment, AssessmentConfiguration, AssessmentScope, utcnow
from app.schemas.assessment import AssessmentCreate


def create_assessment(db: Session, body: AssessmentCreate) -> Assessment:
    policy = build_scope_policy(body.target_url, body.environment, extra_hosts=body.allowed_hosts,
                                allowed_path_prefixes=body.allowed_path_prefixes, excluded_paths=body.excluded_paths)
    for acct in body.test_accounts:
        if not policy.check(acct.login_url).allowed:
            raise ScopeViolation(f"Login URL for test account '{acct.role}' is outside the assessment scope",
                                 details={"role": acct.role})
    resolved = sorted({ip for h in policy.allowed_hosts for ip in policy.resolve(h)})
    a = Assessment(
        name=body.name,
        target_url=policy.target.url,
        environment=body.environment,
        status="created",
        strategy=body.strategy,
        profile=body.profile,
        llm_mode_requested=body.llm_mode,
        authorization_confirmed=True,
        authorization_statement=body.authorization_statement or "User confirmed authorization to test this target.",
        authorized_at=utcnow(),
    )
    a.scope = AssessmentScope(allowed_hosts=sorted(policy.allowed_hosts), allowed_path_prefixes=policy.allowed_path_prefixes,
                              excluded_paths=policy.excluded_paths, allowed_ports=sorted(policy.allowed_ports),
                              resolved_ips=resolved)
    a.configuration = AssessmentConfiguration(
        max_depth=body.max_depth, max_actions=body.max_actions, timeout_seconds=body.timeout_seconds,
        request_delay_ms=body.request_delay_ms, max_requests=body.max_requests, epsilon=body.epsilon, seed=body.seed,
        reward_weights=RewardWeights.from_dict(body.reward_weights).to_dict(),
        confidence_weights=normalize_weights(body.confidence_weights or None),
        ablation={k: bool(v) for k, v in body.ablation.items()},
        test_accounts=[acc.model_dump(exclude={"password"}) for acc in body.test_accounts],
        accept_self_signed_tls=body.accept_self_signed_tls,
    )
    db.add(a)
    db.commit()
    db.refresh(a)
    vault.put(a.id, {acc.role: acc.password.get_secret_value() for acc in body.test_accounts})
    return a
