"""Assessment runner: the closed loop

    PERCEPTION -> REASONING -> (POLICY) -> ACTION -> OBSERVATION -> EVALUATION -> next

Each assessment runs in its own thread with its own asyncio event loop
(Proactor on Windows, which Playwright requires). This isolates browser work
from the API loop; control signals (pause/resume/stop/cancel) cross threads
through ``threading.Event`` and ``loop.call_soon_threadsafe``.
"""
from __future__ import annotations

import asyncio
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Any, Callable

from sqlalchemy import func, select

from app.agent.decision.actions import Action, generate_candidates
from app.agent.decision.selector import Decision, MDPSelector, RuleBasedSelector
from app.agent.decision.state import KnowledgeBase, canonical_url
from app.agent.evaluation.deviation import information_gain
from app.agent.evaluation.reward import FINDING_STATUS_WEIGHT, RISK_PENALTY, RewardComponents, RewardWeights, compute_reward
from app.agent.execution.executor import ActionExecutor, ActionOutcome
from app.agent.execution.policy import PolicyEngine
from app.agent.reasoning.llm import LLMSelector
from app.browser.engine import BrowserCrashed, BrowserEngine, BrowserError, BrowserLaunchError, RequestBudgetExceeded
from app.core.config import get_settings
from app.core.errors import ScopeViolation
from app.core.logging import get_logger
from app.core.scope import build_scope_policy
from app.database.session import session_scope
from app.models import (AgentAction, AgentDecision, Assessment, BrowserSession, DiscoveredEndpoint, DiscoveredForm,
                        LLMUsage, PageObservation, SecurityFinding, utcnow)
from app.scanner.recon import dom_summary
from app.services.credentials import vault
from app.services.findings import mark_not_reproduced, serialize_finding, upsert_finding
from app.websocket.bus import bus

log = get_logger(__name__)


class Control:
    def __init__(self) -> None:
        self.resume_event = threading.Event()
        self.resume_event.set()
        self.stop_requested = threading.Event()
        self.cancel_requested = threading.Event()


class AssessmentRunner(threading.Thread):
    def __init__(self, assessment_id: str, on_finish: Callable[[str], None] | None = None, *,
                 llm_client: Any | None = None) -> None:
        super().__init__(name=f"assessment-{assessment_id[:8]}", daemon=True)
        self.assessment_id = assessment_id
        self.control = Control()
        self.on_finish = on_finish
        self.llm_client = llm_client
        self.loop: asyncio.AbstractEventLoop | None = None
        self._main_task: asyncio.Task | None = None
        self.settings = get_settings()

    # ------------------------------------------------------------ thread control
    def run(self) -> None:
        loop = asyncio.ProactorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()  # type: ignore[attr-defined]
        self.loop = loop
        asyncio.set_event_loop(loop)
        try:
            self._main_task = loop.create_task(self._main())
            loop.run_until_complete(self._main_task)
        except BaseException:
            log.exception("Runner thread crashed", extra={"assessment_id": self.assessment_id})
            self._finalize_safely("failed", "Internal runner error (see server logs)")
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception:
                pass
            loop.close()
            vault.wipe(self.assessment_id)
            if self.on_finish:
                self.on_finish(self.assessment_id)

    def pause(self) -> None:
        self.control.resume_event.clear()

    def resume(self) -> None:
        self.control.resume_event.set()

    def stop(self) -> None:
        self.control.stop_requested.set()
        self.control.resume_event.set()

    def cancel(self) -> None:
        self.control.cancel_requested.set()
        self.control.resume_event.set()
        if self.loop and self._main_task and not self.loop.is_closed():
            try:
                self.loop.call_soon_threadsafe(self._main_task.cancel)
            except RuntimeError:
                pass

    # ------------------------------------------------------------ helpers
    def _emit(self, type_: str, payload: dict[str, Any]) -> None:
        try:
            bus.publish(self.assessment_id, type_, payload)
        except Exception:
            log.exception("Failed to publish event %s", type_)

    def _set_status(self, status: str, **fields: Any) -> None:
        with session_scope() as db:
            a = db.get(Assessment, self.assessment_id)
            if a is None:
                return
            a.status = status
            for k, v in fields.items():
                setattr(a, k, v)

    def _finalize_safely(self, status: str, error: str | None) -> None:
        try:
            with session_scope() as db:
                a = db.get(Assessment, self.assessment_id)
                if a and a.status in ("queued", "running", "paused"):
                    a.status = status
                    a.error_message = error
                    a.completed_at = utcnow()
            self._emit(f"assessment.{status}", {"error": error})
        except Exception:
            log.exception("Could not finalize assessment after crash")

    async def _wait_if_paused(self) -> float:
        if self.control.resume_event.is_set():
            return 0.0
        started = time.monotonic()
        self._set_status("paused")
        self._emit("assessment.paused", {})
        while not self.control.resume_event.is_set():
            await asyncio.sleep(0.2)
        paused_for = time.monotonic() - started
        if not (self.control.stop_requested.is_set() or self.control.cancel_requested.is_set()):
            self._set_status("running")
            self._emit("assessment.resumed", {"paused_seconds": round(paused_for, 1)})
        return paused_for

    # ------------------------------------------------------------ main loop
    async def _main(self) -> None:
        with session_scope() as db:
            a = db.get(Assessment, self.assessment_id)
            if a is None:
                return
            cfg = a.configuration
            scope_row = a.scope
            target, environment, strategy, profile, llm_mode = a.target_url, a.environment, a.strategy, a.profile, a.llm_mode_requested
            max_depth, max_actions, timeout_s = cfg.max_depth, cfg.max_actions, cfg.timeout_seconds
            delay_ms, max_requests, epsilon, seed = cfg.request_delay_ms, cfg.max_requests, cfg.epsilon, cfg.seed
            reward_w = RewardWeights.from_dict(cfg.reward_weights)
            conf_w = cfg.confidence_weights or None
            ablation = dict(cfg.ablation or {})
            test_accounts = [dict(t) for t in (cfg.test_accounts or [])]
            accept_self_signed = bool(cfg.accept_self_signed_tls) and a.environment == "local_lab"
            extra_hosts = list(scope_row.allowed_hosts) if scope_row else []
            prefixes = list(scope_row.allowed_path_prefixes) if scope_row else ["/"]
            excluded = list(scope_row.excluded_paths) if scope_row else []

        # Re-validate scope at start time (DNS may have changed since creation).
        try:
            scope = build_scope_policy(target, environment, extra_hosts=extra_hosts, allowed_path_prefixes=prefixes,
                                       excluded_paths=excluded)
        except ScopeViolation as exc:
            self._set_status("failed", error_message=f"Scope validation failed: {exc.message}", completed_at=utcnow())
            self._emit("assessment.failed", {"error": exc.message, "stage": "scope"})
            return

        if ablation.get("disable_novelty"):
            reward_w.novelty = 0.0
        enable_verification = not ablation.get("disable_verification", False)
        enable_deviation = not ablation.get("disable_deviation", False)

        mdp = MDPSelector(reward_w, epsilon=epsilon, seed=seed, adaptive=not ablation.get("disable_adaptive", False),
                          novelty=not ablation.get("disable_novelty", False))
        selector: Any
        llm_effective = "disabled"
        if strategy == "rule_based":
            selector = RuleBasedSelector()
        elif strategy == "llm_assisted" and llm_mode != "disabled" and not ablation.get("disable_llm"):
            selector = LLMSelector(self.settings, mdp, client=self.llm_client)
            llm_effective = "llm" if selector.active else "fallback"
        else:
            selector = mdp

        kb = KnowledgeBase(target_url=scope.target.url, max_depth=max_depth)
        passwords = vault.get(self.assessment_id)
        if test_accounts and set(passwords) >= {t["role"] for t in test_accounts}:
            kb.test_accounts = test_accounts
        elif test_accounts:
            self._emit("log", {"level": "warning", "message": "Test-account credentials are no longer in memory "
                               "(server restarted?). Role-based access checks are skipped; re-create the assessment to run them."})
        policy = PolicyEngine(scope, profile, max_depth)
        lab_host = scope.target.host in scope.lab_hosts
        shots = self.settings.screenshots_dir / self.assessment_id
        engine = BrowserEngine(scope, headless=self.settings.browser_headless,
                               navigation_timeout_ms=self.settings.browser_navigation_timeout_ms,
                               ignore_https_errors=self.settings.browser_ignore_https_errors or accept_self_signed,
                               request_delay_ms=delay_ms, max_requests=max_requests, screenshot_dir=shots)
        executor = ActionExecutor(engine, kb, lab_host=lab_host, seed=seed, enable_verification=enable_verification,
                                  enable_deviation=enable_deviation, passwords=passwords if kb.test_accounts else None)
        del passwords

        start_wall = time.monotonic()
        paused_total = 0.0
        self._set_status("running", started_at=utcnow(), llm_mode_effective=llm_effective, error_message=None)
        self._emit("assessment.started", {"target": scope.target.url, "strategy": strategy, "profile": profile,
                                          "llm_mode": llm_effective, "scope": scope.to_dict(),
                                          "budget": {"max_actions": max_actions, "max_depth": max_depth,
                                                     "timeout_seconds": timeout_s, "max_requests": max_requests}})
        if llm_effective == "fallback":
            self._emit("log", {"level": "warning", "message": f"LLM unavailable ({selector.disabled_reason}); using clearly labelled MDP fallback decisions."})

        with session_scope() as db:
            bs = BrowserSession(assessment_id=self.assessment_id, status="starting")
            db.add(bs)
            db.flush()
            browser_session_id = bs.id

        final_status, stop_reason, error = "completed", None, None
        step = 0
        crash_restarts = 0
        last_action_error: str | None = None
        action_latencies: list[float] = []
        try:
            await engine.start()
            self._update_browser_session(browser_session_id, engine, status="running")
            self._emit("log", {"level": "info", "message": f"Chromium {engine.browser_version} started in an isolated context"})

            while True:
                if self.control.cancel_requested.is_set():
                    final_status, stop_reason = "cancelled", "Cancelled by user"
                    break
                paused_total += await self._wait_if_paused()
                if self.control.cancel_requested.is_set():
                    final_status, stop_reason = "cancelled", "Cancelled by user"
                    break
                if self.control.stop_requested.is_set():
                    final_status, stop_reason = "stopped", "Stopped by user"
                    break
                elapsed = time.monotonic() - start_wall - paused_total
                if elapsed >= timeout_s:
                    stop_reason = f"Assessment timeout reached ({timeout_s}s)"
                    break
                if step >= max_actions:
                    stop_reason = f"Action budget exhausted ({max_actions})"
                    break

                # PERCEPTION: current MDP state and candidate actions
                state = kb.state()
                candidates = generate_candidates(kb, profile, enable_verification=enable_verification and strategy != "rule_based")
                remaining = max_actions - step
                approved = [c for c in candidates if policy.validate(c, kb, remaining).approved]
                if not approved or all(c.type == "stop" for c in approved):
                    if not kb.pages:
                        # Nothing was ever observed: this is a failure, never a "completed" assessment.
                        final_status = "failed"
                        error = f"Target could not be loaded: {last_action_error or 'no page was reachable'}"
                        stop_reason = "Target unreachable"
                    else:
                        stop_reason = "Exploration complete: no further in-scope actions"
                    break

                # REASONING
                if isinstance(selector, LLMSelector):
                    page = kb.pages.get(kb.current_url or "")
                    decision = await selector.select(
                        state, kb, approved,
                        budget={"actions_remaining": remaining, "seconds_remaining": round(timeout_s - elapsed),
                                "requests_remaining": max_requests - engine.requests_made},
                        page_observation=self._observation_for_llm(page),
                        findings_summary=self._findings_summary(kb))
                else:
                    decision = selector.select(state, kb, approved)
                step += 1

                # POLICY (final deterministic gate)
                verdict = policy.validate(decision.action, kb, remaining)
                if not verdict.approved:
                    self._record_rejected(step, state.state_hash, decision, verdict.reason)
                    fallback = mdp.select(state, kb, approved)
                    decision = Decision(fallback.action, "fallback",
                                        f"Proposal rejected by policy ({verdict.reason}); MDP fallback selected.",
                                        fallback.objective, fallback.confidence, fallback.expected_observation,
                                        fallback.candidates, fallback.target_element)
                    verdict = policy.validate(decision.action, kb, remaining)
                decision_id = self._record_decision(step, state.state_hash, decision, verdict.reason)
                self._emit("agent.reasoning", {"step": step, "source": decision.source, "summary": decision.reasoning_summary,
                                               "state": state.to_dict()})
                self._emit("agent.action_selected", {"step": step, "action": decision.action.to_dict(),
                                                     "objective": decision.objective, "confidence": decision.confidence,
                                                     "expected_observation": decision.expected_observation,
                                                     "source": decision.source})
                if decision.action.type == "stop":
                    stop_reason = "Agent chose to stop: no positive-utility actions remain"
                    break

                # ACTION
                before_counts = kb.counts()
                before_cov = kb.coverage()
                kb.executed[decision.action.id] += 1
                t0 = time.perf_counter()
                try:
                    outcome = await asyncio.wait_for(executor.execute(decision.action),
                                                     timeout=max(30.0, self.settings.browser_navigation_timeout_ms / 1000 * 3))
                except asyncio.TimeoutError:
                    outcome = ActionOutcome(status="failed", error="Action timed out")
                except RequestBudgetExceeded as exc:
                    outcome = ActionOutcome(status="failed", error=str(exc))
                    stop_reason = str(exc)
                except BrowserCrashed as exc:
                    crash_restarts += 1
                    outcome = ActionOutcome(status="failed", error=str(exc))
                    if crash_restarts > 2:
                        raise
                    self._emit("log", {"level": "warning", "message": "Browser crashed; restarting isolated context"})
                    await engine.restart()
                    if kb.role_sessions:
                        kb.role_sessions.clear()  # authenticated contexts were lost; no re-login (one attempt per account)
                        self._emit("log", {"level": "warning", "message": "Test-account sessions lost in browser restart; role checks stopped"})
                latency_ms = (time.perf_counter() - t0) * 1000
                action_latencies.append(latency_ms)
                last_action_error = outcome.error or last_action_error

                # OBSERVATION + EVALUATION
                reward, components, persisted = self._evaluate_and_persist(
                    step, decision, decision_id, outcome, kb, before_counts, before_cov, latency_ms, reward_w, conf_w,
                    state.state_hash)
                selector.update(decision.action.type, reward)
                kb.history.append({"step": step, "action": decision.action.type, "target": decision.action.target,
                                   "status": outcome.status, "reward": reward, "new_findings": persisted})
                coverage = kb.coverage()
                progress = min(1.0, max(step / max_actions, (time.monotonic() - start_wall - paused_total) / timeout_s))
                with session_scope() as db:
                    a = db.get(Assessment, self.assessment_id)
                    a.actions_executed = step
                    a.pages_visited = len(kb.pages)
                    a.coverage = coverage
                    a.progress = round(progress, 4)
                self._update_browser_session(browser_session_id, engine)
                self._emit("assessment.progress", {
                    "step": step, "progress": round(progress, 4), "coverage": coverage,
                    "coverage_breakdown": {"pages": round(kb.page_coverage(), 4), "forms": round(kb.form_coverage(), 4),
                                           "analyses": round(kb.analysis_coverage(), 4)},
                    "pages_visited": len(kb.pages), "endpoints": len(kb.endpoints), "forms": len(kb.forms),
                    "findings": len(kb.finding_keys), "requests": engine.requests_made, "blocked": engine.requests_blocked,
                    "current_url": kb.current_url})
                if stop_reason:
                    break
        except asyncio.CancelledError:
            final_status, stop_reason = "cancelled", "Cancelled by user"
        except BrowserLaunchError as exc:
            final_status, error = "failed", str(exc)
        except BrowserError as exc:
            final_status, error = "failed", f"Browser failure: {exc}"
        except Exception as exc:
            log.exception("Assessment loop failed", extra={"assessment_id": self.assessment_id})
            final_status, error = "failed", f"Unexpected error: {exc.__class__.__name__}"
        finally:
            try:
                await asyncio.shield(engine.close())
            except BaseException:
                log.warning("Browser cleanup raised; continuing")
            self._update_browser_session(browser_session_id, engine,
                                         status="closed" if final_status != "failed" else "error", error=error, ended=True)

        vault.wipe(self.assessment_id)  # credentials are not kept after the run
        duration = time.monotonic() - start_wall - paused_total
        stats = self._compute_stats(kb, engine, step, duration, action_latencies, strategy, llm_effective)
        self._set_status(final_status, completed_at=utcnow(), stop_reason=stop_reason, error_message=error, stats=stats,
                         coverage=kb.coverage())
        with session_scope() as db:
            a = db.get(Assessment, self.assessment_id)
            if final_status == "completed":
                a.progress = 1.0
        event_type = {"completed": "assessment.completed", "stopped": "assessment.stopped",
                      "cancelled": "assessment.cancelled", "failed": "assessment.failed"}[final_status]
        self._emit(event_type, {"stop_reason": stop_reason, "error": error, "stats": stats})

    # ------------------------------------------------------------ persistence
    def _observation_for_llm(self, page) -> dict[str, Any]:
        if page is None:
            return {}
        return {"url": page.final_url, "status": page.status, "title": page.dom.get("title"),
                "forms": [{"method": f.get("method"), "inputs": [i.get("name") for i in f.get("inputs", [])][:10]}
                          for f in page.dom.get("forms", [])][:5],
                "links_sample": [l["href"] for l in page.dom.get("links", [])][:15],
                "text_excerpt": (page.dom.get("text_excerpt") or "")[:800]}

    def _findings_summary(self, kb: KnowledgeBase) -> dict[str, Any]:
        out: dict[str, int] = {}
        for k, chk in kb.finding_checks.items():
            out[chk] = out.get(chk, 0) + 1
        return {"total": len(kb.finding_keys), "by_check": out}

    def _record_rejected(self, step: int, state_hash: str, d: Decision, reason: str) -> None:
        with session_scope() as db:
            db.add(AgentDecision(assessment_id=self.assessment_id, step=step, state_hash=state_hash, source=d.source,
                                 reasoning_summary=d.reasoning_summary[:2000], selected_action=d.action.type,
                                 action_id=d.action.id[:128], target_element=(d.target_element or "")[:2048],
                                 objective=d.objective, risk_level=d.action.risk, confidence=d.confidence,
                                 expected_observation=d.expected_observation, candidates=d.candidates,
                                 policy_verdict="rejected", policy_reason=reason))
        self._emit("log", {"level": "warning", "message": f"Policy rejected proposed action {d.action.id}: {reason}"})

    def _record_decision(self, step: int, state_hash: str, d: Decision, reason: str) -> int:
        with session_scope() as db:
            row = AgentDecision(assessment_id=self.assessment_id, step=step, state_hash=state_hash, source=d.source,
                                reasoning_summary=d.reasoning_summary[:2000], selected_action=d.action.type,
                                action_id=d.action.id[:128], target_element=(d.target_element or "")[:2048],
                                objective=d.objective[:1000], risk_level=d.action.risk, confidence=d.confidence,
                                expected_observation=d.expected_observation[:1000], candidates=d.candidates,
                                policy_verdict="approved", policy_reason=reason)
            db.add(row)
            if d.llm_usage:
                u = d.llm_usage
                db.add(LLMUsage(assessment_id=self.assessment_id, decision_step=step, model=u["model"],
                                prompt_tokens=u["prompt_tokens"], completion_tokens=u["completion_tokens"],
                                total_tokens=u["total_tokens"], cost_usd=u["cost_usd"], latency_ms=u["latency_ms"],
                                attempts=u["attempts"], success=u["success"], error=u["error"]))
            db.flush()
            return row.id

    def _evaluate_and_persist(self, step, decision: Decision, decision_id: int, outcome: ActionOutcome, kb: KnowledgeBase,
                              before_counts, before_cov, latency_ms, reward_w, conf_w, state_before) -> tuple[float, dict, int]:
        new_findings_score = 0.0
        new_count = 0
        events: list[tuple[str, dict]] = []
        with session_scope() as db:
            if outcome.page is not None and outcome.snapshot is not None:
                p, s = outcome.page, outcome.snapshot
                db.add(PageObservation(
                    assessment_id=self.assessment_id, url=p.url, final_url=s.final_url, state_hash=p.state_hash,
                    status_code=s.status, title=(s.dom.get("title") or "")[:500], headers=s.headers,
                    cookies=s.cookies, dom_summary=dom_summary(s.dom), technologies=sorted(kb.technologies),
                    forms_count=len(s.dom.get("forms", [])), links_count=len(s.dom.get("links", [])),
                    content_length=len(s.html), response_time_ms=round(s.elapsed_ms, 1), depth=p.depth,
                    authenticated=p.authenticated, screenshot_path=s.screenshot_path))
                events.append(("browser.navigation", {"step": step, "url": p.url, "final_url": s.final_url, "status": s.status,
                                                      "redirects": s.redirect_chain, "elapsed_ms": round(s.elapsed_ms, 1),
                                                      "screenshot": s.screenshot_path}))
                events.append(("page.discovered", {"url": p.url, "title": s.dom.get("title"), "depth": p.depth,
                                                   "forms": len(s.dom.get("forms", [])), "links": len(s.dom.get("links", [])),
                                                   "new_state": outcome.new_state, "state_hash": p.state_hash}))
            if outcome.blocked_redirect:
                events.append(("browser.blocked_request", {"url": outcome.blocked_redirect, "reason": "out-of-scope redirect"}))
            for url in outcome.new_endpoints:
                ep = kb.endpoints.get(url)
                if ep is None:
                    continue
                exists = db.execute(select(DiscoveredEndpoint.id).where(DiscoveredEndpoint.assessment_id == self.assessment_id,
                                                                        DiscoveredEndpoint.url == url[:2048])).first()
                if not exists:
                    db.add(DiscoveredEndpoint(assessment_id=self.assessment_id, url=url[:2048], source=ep.source, depth=ep.depth))
            # Mark visited endpoints
            if outcome.page is not None:
                for row in db.execute(select(DiscoveredEndpoint).where(DiscoveredEndpoint.assessment_id == self.assessment_id,
                                                                       DiscoveredEndpoint.url == outcome.page.url)).scalars():
                    row.visited, row.status_code = True, outcome.page.status
                if not db.execute(select(DiscoveredEndpoint.id).where(DiscoveredEndpoint.assessment_id == self.assessment_id,
                                                                      DiscoveredEndpoint.url == outcome.page.url)).first():
                    db.add(DiscoveredEndpoint(assessment_id=self.assessment_id, url=outcome.page.url, source="navigation",
                                              depth=outcome.page.depth, visited=True, status_code=outcome.page.status))
            for f in outcome.new_forms:
                db.add(DiscoveredForm(assessment_id=self.assessment_id, form_key=f.key, page_url=f.page_url[:2048],
                                      action_url=f.action[:2048], method=f.method,
                                      inputs=[{k: i.get(k) for k in ("name", "type", "autocomplete", "hidden", "required")} for i in f.inputs],
                                      has_password=any(i.get("type") == "password" for i in f.inputs),
                                      has_csrf_token=any(i.get("hidden") and "token" in (i.get("name") or "").lower() for i in f.inputs),
                                      inspected=True, tested=False))
            if decision.action.type in ("analyze_input", "validation_check") and decision.action.target:
                row = db.execute(select(DiscoveredForm).where(DiscoveredForm.assessment_id == self.assessment_id,
                                                              DiscoveredForm.form_key == decision.action.target)).scalar_one_or_none()
                if row:
                    row.tested = True

            for cand in outcome.findings:
                independent = cand.key in outcome.independent_keys
                finding, ev_type = upsert_finding(db, self.assessment_id, cand, independent=independent, weights=conf_w)
                prev = kb.finding_keys.get(cand.key)
                kb.finding_keys[cand.key] = finding.verification_status
                kb.finding_urls.setdefault(cand.key, finding.affected_url)
                kb.finding_checks[cand.key] = cand.check_id
                if ev_type == "finding.discovered":
                    new_count += 1
                    new_findings_score += FINDING_STATUS_WEIGHT[finding.verification_status]
                elif ev_type == "finding.updated" and prev != finding.verification_status:
                    new_findings_score += 0.5 * FINDING_STATUS_WEIGHT[finding.verification_status]
                if ev_type:
                    events.append((ev_type, serialize_finding(finding)))
            for key in outcome.failed_verification:
                f = mark_not_reproduced(db, self.assessment_id, key, conf_w)
                if f:
                    kb.finding_keys[key] = f.verification_status
                    events.append(("finding.updated", serialize_finding(f)))

            # Reward
            after_counts = kb.counts()
            novelty = 0.0
            if outcome.page is not None:
                novelty = 1.0 if outcome.new_state else 1.0 / (1 + kb.visited_states[outcome.state_hash or ""])
            comps = RewardComponents(
                novelty=novelty,
                coverage_gain=max(0.0, kb.coverage() - before_cov) * 5,  # scale: a 0.2 coverage jump saturates
                information_gain=information_gain(before_counts, after_counts),
                verified_finding=min(1.0, new_findings_score),
                execution_cost=min(1.0, latency_ms / max(1.0, self.settings.browser_navigation_timeout_ms)),
                risk_penalty=RISK_PENALTY[decision.action.risk],
            )
            if outcome.status != "completed":
                comps.novelty = 0.0
            reward, comp_dict = compute_reward(comps, reward_w)
            db.add(AgentAction(assessment_id=self.assessment_id, decision_id=decision_id, step=step,
                               action_type=decision.action.type, target=(decision.action.target or "")[:2048],
                               status=outcome.status, duration_ms=round(latency_ms, 1), reward=reward,
                               reward_components=comp_dict, deviation_score=(outcome.deviation or {}).get("score"),
                               result_summary=outcome.summary, state_hash_before=state_before,
                               state_hash_after=outcome.state_hash, error=outcome.error))
        for t, p in events:
            self._emit(t, p)
        self._emit("agent.action_completed", {"step": step, "action": decision.action.to_dict(), "status": outcome.status,
                                              "duration_ms": round(latency_ms, 1), "reward": reward,
                                              "reward_components": comp_dict, "summary": outcome.summary,
                                              "error": outcome.error, "new_findings": new_count})
        return reward, comp_dict, new_count

    def _update_browser_session(self, sid: int, engine: BrowserEngine, *, status: str | None = None,
                                error: str | None = None, ended: bool = False) -> None:
        try:
            with session_scope() as db:
                bs = db.get(BrowserSession, sid)
                if bs is None:
                    return
                if status:
                    bs.status = status
                if error:
                    bs.error = error
                if ended:
                    bs.ended_at = utcnow()
                bs.browser_version = engine.browser_version
                bs.user_agent = engine.user_agent
                bs.pages_loaded = engine.pages_loaded
                bs.requests_made = engine.requests_made
                bs.requests_blocked = engine.requests_blocked
                bs.console_errors = engine.console_errors[-50:]
                bs.network_errors = engine.network_errors[-50:]
                bs.blocked_requests = engine.blocked_requests[-50:]
        except Exception:
            log.exception("Failed to update browser session")

    def _compute_stats(self, kb: KnowledgeBase, engine: BrowserEngine, steps: int, duration: float,
                       latencies: list[float], strategy: str, llm_mode: str) -> dict[str, Any]:
        with session_scope() as db:
            by_status = dict(db.execute(select(SecurityFinding.verification_status, func.count())
                                        .where(SecurityFinding.assessment_id == self.assessment_id)
                                        .group_by(SecurityFinding.verification_status)).all())
            by_sev = dict(db.execute(select(SecurityFinding.severity, func.count())
                                     .where(SecurityFinding.assessment_id == self.assessment_id)
                                     .group_by(SecurityFinding.severity)).all())
            by_source = dict(db.execute(select(AgentDecision.source, func.count())
                                        .where(AgentDecision.assessment_id == self.assessment_id)
                                        .group_by(AgentDecision.source)).all())
            llm = db.execute(select(func.coalesce(func.sum(LLMUsage.total_tokens), 0), func.coalesce(func.sum(LLMUsage.cost_usd), 0.0),
                                    func.count()).where(LLMUsage.assessment_id == self.assessment_id)).one()
            rewards = [r for (r,) in db.execute(select(AgentAction.reward).where(AgentAction.assessment_id == self.assessment_id)).all()]
        total_fields = sum(len(f.fields) for f in kb.forms.values())
        tested_fields = sum(len((f.reflection_tested | f.sql_tested) & set(f.fields)) for f in kb.forms.values())
        unique_states = len(kb.visited_states)
        return {
            "strategy": strategy,
            "llm_mode": llm_mode,
            "duration_seconds": round(duration, 2),
            "actions": steps,
            "endpoints_discovered": len(kb.endpoints),
            "pages_visited": len(kb.pages),
            "forms_discovered": len(kb.forms),
            "fields_total": total_fields,
            "fields_tested": tested_fields,
            "unique_states": unique_states,
            "page_coverage": round(kb.page_coverage(), 4),
            "form_coverage": round(kb.form_coverage(), 4),
            "analysis_coverage": round(kb.analysis_coverage(), 4),
            "coverage": kb.coverage(),
            "findings_total": sum(by_status.values()),
            "findings_by_status": by_status,
            "findings_by_severity": by_sev,
            "decisions_by_source": by_source,
            "avg_action_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else 0.0,
            "total_reward": round(sum(rewards), 4),
            "requests_made": engine.requests_made,
            "requests_blocked": engine.requests_blocked,
            "llm_calls": llm[2],
            "llm_tokens": int(llm[0]),
            "llm_cost_usd": round(float(llm[1]), 6),
            "technologies": sorted(kb.technologies),
            "exploration_efficiency": round(unique_states / steps, 4) if steps else 0.0,
            "findings_per_action": round(sum(by_status.values()) / steps, 4) if steps else 0.0,
        }
