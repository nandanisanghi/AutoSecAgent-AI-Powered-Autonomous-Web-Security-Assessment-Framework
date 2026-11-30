"""Application configuration loaded from environment variables.

All secrets come from the environment only. Nothing here is hardcoded except
safe defaults for local development.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_DIR = BACKEND_DIR.parent


def _split_csv(value: str | list[str] | None) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [v.strip().lower() for v in value if v and v.strip()]
    return [v.strip().lower() for v in value.split(",") if v.strip()]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(PROJECT_DIR / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AutoSecAgent"
    environment: str = Field(default="development", alias="APP_ENV")
    api_host: str = Field(default="127.0.0.1", alias="API_HOST")
    api_port: int = Field(default=8700, alias="API_PORT")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    database_url: str = Field(default="", alias="DATABASE_URL")
    data_dir: Path = Field(default=BACKEND_DIR / "data", alias="DATA_DIR")

    cors_origins_raw: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173", alias="CORS_ORIGINS"
    )
    rate_limit_per_minute: int = Field(default=240, alias="API_RATE_LIMIT_PER_MINUTE")

    # LLM
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")
    openai_base_url: str = Field(default="", alias="OPENAI_BASE_URL")
    llm_timeout_seconds: float = Field(default=30.0, alias="LLM_TIMEOUT_SECONDS")
    llm_max_retries: int = Field(default=2, alias="LLM_MAX_RETRIES")
    llm_input_cost_per_million: float = Field(default=0.15, alias="LLM_INPUT_COST_PER_MILLION")
    llm_output_cost_per_million: float = Field(default=0.60, alias="LLM_OUTPUT_COST_PER_MILLION")

    # Scope / safety
    lab_hosts_raw: str = Field(default="localhost,127.0.0.1,::1", alias="LAB_HOSTS")
    authorized_remote_hosts_raw: str = Field(default="", alias="AUTHORIZED_REMOTE_HOSTS")
    blocked_ports_raw: str = Field(default="", alias="BLOCKED_TARGET_PORTS")

    # Browser
    browser_headless: bool = Field(default=True, alias="BROWSER_HEADLESS")
    browser_navigation_timeout_ms: int = Field(default=15000, alias="BROWSER_NAVIGATION_TIMEOUT_MS")
    browser_ignore_https_errors: bool = Field(default=False, alias="BROWSER_IGNORE_HTTPS_ERRORS")
    request_delay_ms: int = Field(default=100, alias="REQUEST_DELAY_MS")

    # Assessment defaults
    max_concurrent_assessments: int = Field(default=2, alias="MAX_CONCURRENT_ASSESSMENTS")
    default_max_depth: int = Field(default=3, alias="DEFAULT_MAX_DEPTH")
    default_max_actions: int = Field(default=60, alias="DEFAULT_MAX_ACTIONS")
    default_timeout_seconds: int = Field(default=300, alias="DEFAULT_TIMEOUT_SECONDS")
    max_requests_per_assessment: int = Field(default=400, alias="MAX_REQUESTS_PER_ASSESSMENT")

    serve_frontend: bool = Field(default=True, alias="SERVE_FRONTEND")
    frontend_dist: Path = Field(default=PROJECT_DIR / "frontend" / "dist", alias="FRONTEND_DIST")

    @field_validator("log_level")
    @classmethod
    def _upper(cls, v: str) -> str:
        return v.upper()

    @property
    def cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins_raw.split(",") if o.strip()]

    @property
    def lab_hosts(self) -> list[str]:
        return _split_csv(self.lab_hosts_raw)

    @property
    def authorized_remote_hosts(self) -> list[str]:
        return _split_csv(self.authorized_remote_hosts_raw)

    @property
    def blocked_ports(self) -> set[int]:
        ports = {self.api_port}
        for p in _split_csv(self.blocked_ports_raw):
            if p.isdigit():
                ports.add(int(p))
        return ports

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            return self.database_url
        return f"sqlite:///{(self.data_dir / 'autosecagent.db').as_posix()}"

    @property
    def llm_configured(self) -> bool:
        return bool(self.openai_api_key.strip())

    @property
    def screenshots_dir(self) -> Path:
        return self.data_dir / "screenshots"

    @property
    def masked_api_key(self) -> str | None:
        key = self.openai_api_key.strip()
        if not key:
            return None
        if len(key) <= 8:
            return "****"
        return f"{key[:3]}…{key[-4:]}"


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.screenshots_dir.mkdir(parents=True, exist_ok=True)
    return settings
