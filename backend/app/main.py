"""AutoSecAgent FastAPI application."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api import assessments, dashboard, experiments, findings, reports, system
from app.core.config import get_settings
from app.core.errors import install_error_handlers
from app.core.logging import configure_logging, get_logger
from app.core.middleware import CSRFGuardMiddleware, RateLimitMiddleware, SecurityHeadersMiddleware
from app.database.session import init_database
from app.services.manager import manager
from app.websocket import routes as ws_routes
from app.websocket.bus import bus

log = get_logger("autosecagent")


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    init_database()
    manager.recover_interrupted()
    bus.bind_loop(asyncio.get_running_loop())
    log.info("AutoSecAgent started (LLM %s, lab hosts=%s)", "configured" if settings.llm_configured else "fallback mode",
             settings.lab_hosts)
    yield
    log.info("Shutting down: cancelling active assessments")
    await asyncio.to_thread(manager.shutdown)


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="AutoSecAgent API", version="1.0.0", lifespan=lifespan,
                  description="LLM-driven autonomous web security assessment framework (authorized targets only).")
    install_error_handlers(app)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(CSRFGuardMiddleware)
    app.add_middleware(RateLimitMiddleware, per_minute=settings.rate_limit_per_minute)
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                       allow_methods=["GET", "POST", "PUT", "DELETE"], allow_headers=["Content-Type", "X-Requested-With"])
    for r in (system.router, assessments.router, findings.router, dashboard.router, reports.router, experiments.router,
              ws_routes.router):
        app.include_router(r)

    dist = settings.frontend_dist
    if settings.serve_frontend and dist.is_dir() and (dist / "index.html").is_file():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa(full_path: str):
            if full_path.startswith(("api/", "ws/")) or full_path == "api":
                from app.core.errors import NotFoundError
                raise NotFoundError("Route not found")
            candidate = (dist / full_path).resolve()
            if full_path and candidate.is_file() and dist.resolve() in candidate.parents:
                return FileResponse(candidate)
            return FileResponse(dist / "index.html")
    return app


app = create_app()
