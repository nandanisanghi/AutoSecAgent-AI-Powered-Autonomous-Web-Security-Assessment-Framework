"""Module D: LLM reasoning engine (OpenAI SDK) with validation and fallback.

The LLM chooses among the MDP's top-k shortlist only. Its output is validated
(JSON schema + "id must be a shortlisted candidate"); any failure -- no key,
auth error, rate limit after retries, timeout, malformed JSON -- falls back to
the MDP choice and the decision is labelled ``fallback``.
"""
from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from pydantic import BaseModel, Field, ValidationError, field_validator

from app.agent.decision.actions import Action
from app.agent.decision.selector import Decision, MDPSelector
from app.agent.decision.state import KnowledgeBase, MDPState
from app.agent.reasoning.prompts import DECISION_SCHEMA, SYSTEM_PROMPT, build_user_prompt
from app.core.config import Settings
from app.core.logging import get_logger

log = get_logger(__name__)


class LLMDecisionModel(BaseModel):
    reasoning_summary: str = Field(max_length=600)
    selected_action_id: str
    selected_action: str
    target_element: str = ""
    objective: str = Field(default="", max_length=400)
    risk_level: str
    confidence: float
    expected_observation: str = Field(default="", max_length=400)

    @field_validator("confidence")
    @classmethod
    def _conf(cls, v: float) -> float:
        return max(0.0, min(1.0, float(v)))

    @field_validator("risk_level")
    @classmethod
    def _risk(cls, v: str) -> str:
        v = v.lower()
        if v not in ("low", "medium", "high"):
            raise ValueError("invalid risk level")
        return v


class LLMUnavailable(Exception):
    pass


class LLMClient:
    """Thin wrapper over the OpenAI SDK; replaceable in tests."""

    def __init__(self, settings: Settings) -> None:
        from openai import AsyncOpenAI

        kwargs: dict[str, Any] = {"api_key": settings.openai_api_key, "timeout": settings.llm_timeout_seconds, "max_retries": 0}
        if settings.openai_base_url:
            kwargs["base_url"] = settings.openai_base_url
        self._client = AsyncOpenAI(**kwargs)
        self.model = settings.openai_model
        self._json_schema_supported = True

    async def complete(self, system: str, user: str) -> tuple[str, dict[str, int]]:
        from openai import BadRequestError

        fmt: dict[str, Any] = ({"type": "json_schema", "json_schema": DECISION_SCHEMA} if self._json_schema_supported
                               else {"type": "json_object"})
        try:
            resp = await self._client.chat.completions.create(
                model=self.model,
                messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
                response_format=fmt,
                temperature=0.2,
                max_tokens=400,
            )
        except BadRequestError as exc:
            if self._json_schema_supported and "response_format" in str(exc):
                self._json_schema_supported = False
                return await self.complete(system, user)
            raise
        content = resp.choices[0].message.content or ""
        usage = {"prompt_tokens": getattr(resp.usage, "prompt_tokens", 0) or 0,
                 "completion_tokens": getattr(resp.usage, "completion_tokens", 0) or 0}
        return content, usage


class LLMSelector:
    name = "llm"

    def __init__(self, settings: Settings, fallback: MDPSelector, *, client: Any | None = None, shortlist: int = 8) -> None:
        self.settings = settings
        self.fallback = fallback
        self.shortlist = shortlist
        self.disabled_reason: str | None = None
        self.client = client
        if self.client is None:
            if not settings.llm_configured:
                self.disabled_reason = "OPENAI_API_KEY not configured"
            else:
                try:
                    self.client = LLMClient(settings)
                except Exception as exc:  # SDK import/config failure
                    self.disabled_reason = f"LLM client init failed: {exc.__class__.__name__}"

    @property
    def active(self) -> bool:
        return self.disabled_reason is None and self.client is not None

    def update(self, action_type: str, reward: float) -> None:
        self.fallback.update(action_type, reward)

    def _cost(self, usage: dict[str, int]) -> float:
        return (usage.get("prompt_tokens", 0) * self.settings.llm_input_cost_per_million
                + usage.get("completion_tokens", 0) * self.settings.llm_output_cost_per_million) / 1_000_000

    async def select(self, state: MDPState, kb: KnowledgeBase, candidates: list[Action], *, budget: dict[str, Any],
                     page_observation: dict[str, Any], findings_summary: dict[str, Any]) -> Decision:
        ranked = self.fallback.rank(kb, candidates)
        shortlist = ranked[: self.shortlist]
        if not any(a.type == "stop" for a, _, _ in shortlist):
            shortlist.append((Action("stop"), 0.0, {}))
        mdp_decision = self.fallback.select(state, kb, candidates)
        if not self.active:
            mdp_decision.source = "fallback"
            mdp_decision.llm_error = self.disabled_reason
            mdp_decision.reasoning_summary = f"[Rule/MDP fallback: {self.disabled_reason}] " + mdp_decision.reasoning_summary
            return mdp_decision

        by_id = {a.id: a for a, _, _ in shortlist}
        cand_payload = [{"id": a.id, "type": a.type, "target": a.target, "field": a.params.get("field"),
                         "risk": a.risk, "mdp_utility": round(u, 3), "description": a.description}
                        for a, u, _ in shortlist]
        user = build_user_prompt(state=state.to_dict(), budget=budget, history=kb.history,
                                 candidates=cand_payload, page_observation=page_observation, findings_summary=findings_summary)
        attempts = 0
        total_usage = {"prompt_tokens": 0, "completion_tokens": 0}
        started = time.perf_counter()
        last_error: str | None = None
        from openai import APIConnectionError, APITimeoutError, AuthenticationError, InternalServerError, PermissionDeniedError, RateLimitError

        prompt = user
        while attempts <= self.settings.llm_max_retries:
            attempts += 1
            try:
                content, usage = await asyncio.wait_for(self.client.complete(SYSTEM_PROMPT, prompt),
                                                        timeout=self.settings.llm_timeout_seconds + 5)
                for k in total_usage:
                    total_usage[k] += usage.get(k, 0)
                parsed = LLMDecisionModel.model_validate(json.loads(content))
                action = by_id.get(parsed.selected_action_id)
                if action is None:
                    raise ValueError(f"selected_action_id '{parsed.selected_action_id[:80]}' is not a shortlisted candidate")
                usage_rec = self._usage_record(total_usage, started, attempts, True, None)
                return Decision(action, "llm", parsed.reasoning_summary[:600], parsed.objective or action.description,
                                parsed.confidence, parsed.expected_observation, [
                                    {k: c[k] for k in ("id", "type", "target", "mdp_utility")} for c in cand_payload],
                                action.target, llm_usage=usage_rec)
            except (AuthenticationError, PermissionDeniedError) as exc:
                last_error = f"authentication failed ({exc.__class__.__name__}); LLM disabled for this assessment"
                self.disabled_reason = last_error
                break
            except (RateLimitError, APITimeoutError, APIConnectionError, InternalServerError, asyncio.TimeoutError) as exc:
                last_error = f"{exc.__class__.__name__}"
                await asyncio.sleep(min(8.0, 0.5 * (2 ** attempts)))
            except (json.JSONDecodeError, ValidationError, ValueError) as exc:
                last_error = f"invalid LLM output: {str(exc)[:160]}"
                prompt = user + "\n\nYour previous reply was invalid (" + last_error[:120] + "). Reply with valid JSON only, selecting an id from CANDIDATE_ACTIONS."
            except Exception as exc:  # unknown SDK error: do not crash the assessment
                last_error = f"{exc.__class__.__name__}: {str(exc)[:160]}"
                break
        log.warning("LLM decision failed, using MDP fallback: %s", last_error)
        mdp_decision.source = "fallback"
        mdp_decision.llm_error = last_error
        mdp_decision.reasoning_summary = f"[LLM unavailable: {last_error}] " + mdp_decision.reasoning_summary
        mdp_decision.llm_usage = self._usage_record(total_usage, started, attempts, False, last_error)
        return mdp_decision

    def _usage_record(self, usage: dict[str, int], started: float, attempts: int, ok: bool, err: str | None) -> dict[str, Any]:
        model = getattr(self.client, "model", self.settings.openai_model)
        return {
            "model": model,
            "prompt_tokens": usage["prompt_tokens"],
            "completion_tokens": usage["completion_tokens"],
            "total_tokens": usage["prompt_tokens"] + usage["completion_tokens"],
            "cost_usd": round(self._cost(usage), 6),
            "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            "attempts": attempts,
            "success": ok,
            "error": err,
        }
