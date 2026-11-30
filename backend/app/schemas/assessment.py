"""Pydantic request/response schemas."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

Environment = Literal["local_lab", "staging", "authorized_remote"]
Strategy = Literal["rule_based", "mdp_adaptive", "llm_assisted"]
LLMMode = Literal["auto", "enabled", "disabled"]
Profile = Literal["passive", "standard", "thorough"]

ABLATION_KEYS = {"disable_llm", "disable_novelty", "disable_adaptive", "disable_verification", "disable_deviation"}


class TestAccount(BaseModel):
    """An authorized, controlled test account used only for role-based access comparison."""
    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=1, max_length=40, pattern=r"^[A-Za-z0-9_-]+$")
    privilege: Literal["low", "high"]
    login_url: str = Field(min_length=8, max_length=2048)
    username: str = Field(min_length=1, max_length=200)
    password: SecretStr = Field(min_length=1, max_length=200)
    username_field: str = Field(default="username", min_length=1, max_length=100)
    password_field: str = Field(default="password", min_length=1, max_length=100)


class AssessmentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    target_url: str = Field(min_length=8, max_length=2048)
    environment: Environment = "local_lab"
    authorization_confirmed: bool
    authorization_statement: str = Field(default="", max_length=1000)
    allowed_hosts: list[str] = Field(default_factory=list, max_length=20)
    allowed_path_prefixes: list[str] = Field(default_factory=lambda: ["/"], max_length=20)
    excluded_paths: list[str] = Field(default_factory=list, max_length=50)
    max_depth: int = Field(default=3, ge=0, le=10)
    max_actions: int = Field(default=60, ge=1, le=500)
    timeout_seconds: int = Field(default=300, ge=10, le=3600)
    request_delay_ms: int = Field(default=100, ge=0, le=5000)
    max_requests: int = Field(default=400, ge=10, le=5000)
    strategy: Strategy = "mdp_adaptive"
    llm_mode: LLMMode = "auto"
    profile: Profile = "standard"
    epsilon: float = Field(default=0.1, ge=0.0, le=1.0)
    seed: int = Field(default=7, ge=0, le=2**31 - 1)
    reward_weights: dict[str, float] = Field(default_factory=dict)
    confidence_weights: dict[str, float] = Field(default_factory=dict)
    ablation: dict[str, bool] = Field(default_factory=dict)
    test_accounts: list[TestAccount] = Field(default_factory=list, max_length=4)
    accept_self_signed_tls: bool = False
    start_immediately: bool = False

    @model_validator(mode="after")
    def _accounts(self) -> "AssessmentCreate":
        if self.accept_self_signed_tls and self.environment != "local_lab":
            raise ValueError("accept_self_signed_tls is only allowed for the local_lab environment")
        if self.test_accounts:
            privs = {a.privilege for a in self.test_accounts}
            if privs != {"low", "high"}:
                raise ValueError("test_accounts needs at least one 'high' and one 'low' privilege account")
            roles = [a.role for a in self.test_accounts]
            if len(set(roles)) != len(roles):
                raise ValueError("test account roles must be unique")
            if self.profile == "passive":
                raise ValueError("role-based access checks are not available in the passive profile")
        return self

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("name must not be blank")
        return v

    @field_validator("authorization_confirmed")
    @classmethod
    def _must_confirm(cls, v: bool) -> bool:
        if v is not True:
            raise ValueError("You must explicitly confirm you are authorized to test this target")
        return v

    @field_validator("allowed_path_prefixes", "excluded_paths")
    @classmethod
    def _paths(cls, v: list[str]) -> list[str]:
        out = []
        for p in v:
            p = (p or "").strip()
            if not p:
                continue
            if len(p) > 300 or any(c in p for c in "\r\n\t\x00"):
                raise ValueError("invalid path")
            out.append(p if p.startswith("/") else "/" + p)
        return out

    @field_validator("reward_weights", "confidence_weights")
    @classmethod
    def _weights(cls, v: dict[str, float]) -> dict[str, float]:
        for k, w in v.items():
            if not (0.0 <= float(w) <= 10.0):
                raise ValueError(f"weight {k} must be within [0, 10]")
        return v

    @field_validator("ablation")
    @classmethod
    def _ablation(cls, v: dict[str, bool]) -> dict[str, bool]:
        unknown = set(v) - ABLATION_KEYS
        if unknown:
            raise ValueError(f"unknown ablation keys: {sorted(unknown)}")
        return v


class ScopeValidateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_url: str = Field(min_length=1, max_length=2048)
    environment: Environment = "local_lab"
    allowed_hosts: list[str] = Field(default_factory=list, max_length=20)


class SettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    default_max_depth: int | None = Field(default=None, ge=0, le=10)
    default_max_actions: int | None = Field(default=None, ge=1, le=500)
    default_timeout_seconds: int | None = Field(default=None, ge=10, le=3600)
    default_strategy: Strategy | None = None
    default_profile: Profile | None = None
    default_epsilon: float | None = Field(default=None, ge=0.0, le=1.0)
    default_request_delay_ms: int | None = Field(default=None, ge=0, le=5000)
