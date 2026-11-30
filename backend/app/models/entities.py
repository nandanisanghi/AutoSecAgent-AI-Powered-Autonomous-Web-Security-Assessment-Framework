"""SQLAlchemy ORM models (13 domain tables + app settings)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class Assessment(Base):
    __tablename__ = "assessments"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(200))
    target_url: Mapped[str] = mapped_column(String(2048))
    environment: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(20), default="created", index=True)
    strategy: Mapped[str] = mapped_column(String(32), default="mdp_adaptive")
    profile: Mapped[str] = mapped_column(String(32), default="standard")
    llm_mode_requested: Mapped[str] = mapped_column(String(16), default="auto")
    llm_mode_effective: Mapped[str | None] = mapped_column(String(16), nullable=True)
    authorization_confirmed: Mapped[bool] = mapped_column(Boolean, default=False)
    authorization_statement: Mapped[str] = mapped_column(Text, default="")
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    stop_reason: Mapped[str | None] = mapped_column(String(200), nullable=True)
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    coverage: Mapped[float] = mapped_column(Float, default=0.0)
    actions_executed: Mapped[int] = mapped_column(Integer, default=0)
    pages_visited: Mapped[int] = mapped_column(Integer, default=0)
    stats: Mapped[dict] = mapped_column(JSON, default=dict)

    scope: Mapped["AssessmentScope"] = relationship(back_populates="assessment", uselist=False, cascade="all, delete-orphan")
    configuration: Mapped["AssessmentConfiguration"] = relationship(back_populates="assessment", uselist=False, cascade="all, delete-orphan")
    events: Mapped[list["AssessmentEvent"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    findings: Mapped[list["SecurityFinding"]] = relationship(back_populates="assessment", cascade="all, delete-orphan", passive_deletes=True)
    observations: Mapped[list["PageObservation"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    endpoints: Mapped[list["DiscoveredEndpoint"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    forms: Mapped[list["DiscoveredForm"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    decisions: Mapped[list["AgentDecision"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    actions: Mapped[list["AgentAction"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    llm_usage: Mapped[list["LLMUsage"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)
    browser_sessions: Mapped[list["BrowserSession"]] = relationship(cascade="all, delete-orphan", passive_deletes=True)


class AssessmentScope(Base):
    __tablename__ = "assessment_scopes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), unique=True)
    allowed_hosts: Mapped[list] = mapped_column(JSON, default=list)
    allowed_path_prefixes: Mapped[list] = mapped_column(JSON, default=list)
    excluded_paths: Mapped[list] = mapped_column(JSON, default=list)
    allowed_ports: Mapped[list] = mapped_column(JSON, default=list)
    resolved_ips: Mapped[list] = mapped_column(JSON, default=list)

    assessment: Mapped[Assessment] = relationship(back_populates="scope")


class AssessmentConfiguration(Base):
    __tablename__ = "assessment_configurations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), unique=True)
    max_depth: Mapped[int] = mapped_column(Integer, default=3)
    max_actions: Mapped[int] = mapped_column(Integer, default=60)
    timeout_seconds: Mapped[int] = mapped_column(Integer, default=300)
    request_delay_ms: Mapped[int] = mapped_column(Integer, default=100)
    max_requests: Mapped[int] = mapped_column(Integer, default=400)
    epsilon: Mapped[float] = mapped_column(Float, default=0.1)
    seed: Mapped[int] = mapped_column(Integer, default=7)
    reward_weights: Mapped[dict] = mapped_column(JSON, default=dict)
    confidence_weights: Mapped[dict] = mapped_column(JSON, default=dict)
    ablation: Mapped[dict] = mapped_column(JSON, default=dict)
    # Test accounts for role-based access checks: role, privilege, login_url, username, field names.
    # Passwords are NEVER stored here; they live only in the in-memory credential vault.
    test_accounts: Mapped[list] = mapped_column(JSON, default=list)
    # Local lab only: accept a self-signed/untrusted certificate (still reported as a finding).
    accept_self_signed_tls: Mapped[bool] = mapped_column(Boolean, default=False)

    assessment: Mapped[Assessment] = relationship(back_populates="configuration")


class AssessmentEvent(Base):
    __tablename__ = "assessment_events"
    __table_args__ = (Index("ix_events_assessment_seq", "assessment_id", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(32), default=new_id, unique=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(64), index=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)


class BrowserSession(Base):
    __tablename__ = "browser_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    browser_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(300), nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="starting")
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    pages_loaded: Mapped[int] = mapped_column(Integer, default=0)
    requests_made: Mapped[int] = mapped_column(Integer, default=0)
    requests_blocked: Mapped[int] = mapped_column(Integer, default=0)
    console_errors: Mapped[list] = mapped_column(JSON, default=list)
    network_errors: Mapped[list] = mapped_column(JSON, default=list)
    blocked_requests: Mapped[list] = mapped_column(JSON, default=list)


class PageObservation(Base):
    __tablename__ = "page_observations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2048))
    final_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    state_hash: Mapped[str] = mapped_column(String(64), index=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    title: Mapped[str | None] = mapped_column(String(500), nullable=True)
    headers: Mapped[dict] = mapped_column(JSON, default=dict)
    cookies: Mapped[list] = mapped_column(JSON, default=list)
    dom_summary: Mapped[dict] = mapped_column(JSON, default=dict)
    technologies: Mapped[list] = mapped_column(JSON, default=list)
    forms_count: Mapped[int] = mapped_column(Integer, default=0)
    links_count: Mapped[int] = mapped_column(Integer, default=0)
    content_length: Mapped[int] = mapped_column(Integer, default=0)
    response_time_ms: Mapped[float] = mapped_column(Float, default=0.0)
    depth: Mapped[int] = mapped_column(Integer, default=0)
    authenticated: Mapped[bool] = mapped_column(Boolean, default=False)
    screenshot_path: Mapped[str | None] = mapped_column(String(500), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DiscoveredEndpoint(Base):
    __tablename__ = "discovered_endpoints"
    __table_args__ = (UniqueConstraint("assessment_id", "url", "method", name="uq_endpoint"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(String(2048))
    method: Mapped[str] = mapped_column(String(10), default="GET")
    source: Mapped[str] = mapped_column(String(32), default="link")
    depth: Mapped[int] = mapped_column(Integer, default=0)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    visited: Mapped[bool] = mapped_column(Boolean, default=False)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DiscoveredForm(Base):
    __tablename__ = "discovered_forms"
    __table_args__ = (UniqueConstraint("assessment_id", "form_key", name="uq_form"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    form_key: Mapped[str] = mapped_column(String(64))
    page_url: Mapped[str] = mapped_column(String(2048))
    action_url: Mapped[str] = mapped_column(String(2048))
    method: Mapped[str] = mapped_column(String(10), default="GET")
    name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    inputs: Mapped[list] = mapped_column(JSON, default=list)
    has_password: Mapped[bool] = mapped_column(Boolean, default=False)
    has_csrf_token: Mapped[bool] = mapped_column(Boolean, default=False)
    inspected: Mapped[bool] = mapped_column(Boolean, default=False)
    tested: Mapped[bool] = mapped_column(Boolean, default=False)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgentDecision(Base):
    __tablename__ = "agent_decisions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    step: Mapped[int] = mapped_column(Integer)
    state_hash: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(20))  # llm | mdp | rule_based | fallback
    reasoning_summary: Mapped[str] = mapped_column(Text, default="")
    selected_action: Mapped[str] = mapped_column(String(64))
    action_id: Mapped[str] = mapped_column(String(128))
    target_element: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    objective: Mapped[str] = mapped_column(Text, default="")
    risk_level: Mapped[str] = mapped_column(String(10), default="low")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    expected_observation: Mapped[str] = mapped_column(Text, default="")
    candidates: Mapped[list] = mapped_column(JSON, default=list)
    policy_verdict: Mapped[str] = mapped_column(String(16), default="approved")
    policy_reason: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AgentAction(Base):
    __tablename__ = "agent_actions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    decision_id: Mapped[int | None] = mapped_column(ForeignKey("agent_decisions.id", ondelete="SET NULL"), nullable=True)
    step: Mapped[int] = mapped_column(Integer)
    action_type: Mapped[str] = mapped_column(String(64))
    target: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    status: Mapped[str] = mapped_column(String(16))  # completed | failed | blocked
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    duration_ms: Mapped[float] = mapped_column(Float, default=0.0)
    reward: Mapped[float] = mapped_column(Float, default=0.0)
    reward_components: Mapped[dict] = mapped_column(JSON, default=dict)
    deviation_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    result_summary: Mapped[dict] = mapped_column(JSON, default=dict)
    state_hash_before: Mapped[str | None] = mapped_column(String(64), nullable=True)
    state_hash_after: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class SecurityFinding(Base):
    __tablename__ = "security_findings"
    __table_args__ = (UniqueConstraint("assessment_id", "finding_key", name="uq_finding_key"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    finding_key: Mapped[str] = mapped_column(String(128))
    check_id: Mapped[str] = mapped_column(String(64), index=True)
    title: Mapped[str] = mapped_column(String(300))
    category: Mapped[str] = mapped_column(String(120), index=True)
    owasp: Mapped[str] = mapped_column(String(80))
    cwe: Mapped[str | None] = mapped_column(String(20), nullable=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    affected_url: Mapped[str] = mapped_column(String(2048))
    description: Mapped[str] = mapped_column(Text)
    detection_method: Mapped[str] = mapped_column(Text)
    confidence: Mapped[float] = mapped_column(Float)
    confidence_components: Mapped[dict] = mapped_column(JSON, default=dict)
    verification_status: Mapped[str] = mapped_column(String(16), index=True)  # suspected | likely | verified
    remediation: Mapped[str] = mapped_column(Text)
    occurrences: Mapped[int] = mapped_column(Integer, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    assessment: Mapped[Assessment] = relationship(back_populates="findings")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="finding", cascade="all, delete-orphan", passive_deletes=True)


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(ForeignKey("security_findings.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))
    summary: Mapped[str] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped[SecurityFinding] = relationship(back_populates="evidence")


class LLMUsage(Base):
    __tablename__ = "llm_usage"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_id: Mapped[str] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    decision_step: Mapped[int | None] = mapped_column(Integer, nullable=True)
    model: Mapped[str] = mapped_column(String(100))
    purpose: Mapped[str] = mapped_column(String(40), default="action_selection")
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0)
    attempts: Mapped[int] = mapped_column(Integer, default=1)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AppSetting(Base):
    __tablename__ = "app_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[dict] = mapped_column(JSON, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
