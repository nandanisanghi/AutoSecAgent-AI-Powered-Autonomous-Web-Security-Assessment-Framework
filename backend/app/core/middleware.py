"""HTTP middleware: rate limiting, CSRF guard, security headers for AutoSecAgent itself."""
from __future__ import annotations

import threading
import time
from collections import defaultdict

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

STATE_CHANGING = {"POST", "PUT", "PATCH", "DELETE"}
CSRF_HEADER = "x-requested-with"


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Fixed-window per-client limit on /api requests."""

    def __init__(self, app, per_minute: int = 240) -> None:
        super().__init__(app)
        self.per_minute = per_minute
        self._hits: dict[str, list[float]] = defaultdict(lambda: [0.0, 0])
        self._lock = threading.Lock()

    async def dispatch(self, request: Request, call_next):
        if not request.url.path.startswith("/api") or self.per_minute <= 0:
            return await call_next(request)
        client = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with self._lock:
            window = self._hits[client]
            if now - window[0] >= 60:
                window[0], window[1] = now, 0
            window[1] += 1
            count = window[1]
            reset = int(60 - (now - window[0]))
        if count > self.per_minute:
            return JSONResponse(status_code=429, headers={"Retry-After": str(max(1, reset))},
                                content={"error": {"code": "rate_limited", "message": "Too many requests", "details": {}}})
        return await call_next(request)


class CSRFGuardMiddleware(BaseHTTPMiddleware):
    """State-changing API calls must carry ``X-Requested-With`` (forces a CORS preflight,
    so a cross-site page cannot trigger them with a simple form/fetch)."""

    async def dispatch(self, request: Request, call_next):
        if request.method in STATE_CHANGING and request.url.path.startswith("/api"):
            if not request.headers.get(CSRF_HEADER):
                return JSONResponse(status_code=403, content={"error": {"code": "csrf_header_missing",
                                    "message": "Missing X-Requested-With header", "details": {}}})
            ctype = request.headers.get("content-type", "")
            if ctype and "application/json" not in ctype:
                return JSONResponse(status_code=415, content={"error": {"code": "unsupported_media_type",
                                    "message": "Use application/json", "details": {}}})
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response = await call_next(request)
        h = response.headers
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        path = request.url.path
        if not path.startswith(("/docs", "/redoc", "/openapi.json", "/api/reports")):
            h.setdefault("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                         "connect-src 'self' ws: wss:; frame-ancestors 'none'; object-src 'none'; base-uri 'self'")
        if path.startswith("/api"):
            h.setdefault("Cache-Control", "no-store")
        return response
