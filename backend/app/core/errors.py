"""Application error types and consistent API error responses."""
from __future__ import annotations

import uuid

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.core.logging import get_logger

log = get_logger(__name__)


class AppError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(self, message: str, *, details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}


class NotFoundError(AppError):
    status_code = 404
    code = "not_found"


class ConflictError(AppError):
    status_code = 409
    code = "conflict"


class ScopeViolation(AppError):
    status_code = 422
    code = "scope_violation"


class ValidationFailed(AppError):
    status_code = 422
    code = "validation_failed"


def _body(code: str, message: str, details: dict | None = None, request_id: str | None = None) -> dict:
    return {"error": {"code": code, "message": message, "details": details or {}, "request_id": request_id}}


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError):
        return JSONResponse(status_code=exc.status_code, content=_body(exc.code, exc.message, exc.details))

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed", 429: "rate_limited"}.get(exc.status_code, "http_error")
        return JSONResponse(status_code=exc.status_code, content=_body(code, str(exc.detail)))

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        errors = [
            {"loc": [str(p) for p in e.get("loc", [])], "msg": e.get("msg", ""), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        return JSONResponse(status_code=422, content=_body("invalid_request", "Request validation failed", {"errors": errors}))

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        request_id = uuid.uuid4().hex[:12]
        # Full detail goes to the log only; the client gets an opaque id.
        log.exception("Unhandled error on %s %s (request_id=%s)", request.method, request.url.path, request_id)
        return JSONResponse(status_code=500, content=_body("internal_error", "Internal server error", request_id=request_id))
