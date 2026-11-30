"""Test fixtures: isolated database, API client, and live local lab servers."""
from __future__ import annotations

import os
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="autosec-test-")
os.environ.update({
    "DATA_DIR": _TMP,
    "DATABASE_URL": f"sqlite:///{Path(_TMP, 'test.db').as_posix()}",
    "OPENAI_API_KEY": "",
    "API_RATE_LIMIT_PER_MINUTE": "0",
    "REQUEST_DELAY_MS": "0",
    "LAB_HOSTS": "localhost,127.0.0.1,::1",
    "AUTHORIZED_REMOTE_HOSTS": "",
    "SERVE_FRONTEND": "false",
    "MAX_CONCURRENT_ASSESSMENTS": "3",
    "BROWSER_NAVIGATION_TIMEOUT_MS": "8000",
})

BACKEND = Path(__file__).resolve().parents[1]
PROJECT = BACKEND.parent
sys.path.insert(0, str(BACKEND))

import pytest  # noqa: E402
import uvicorn  # noqa: E402
from fastapi import FastAPI  # noqa: E402
from fastapi.responses import HTMLResponse, RedirectResponse  # noqa: E402

H = {"X-Requested-With": "pytest"}


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _ServerThread(threading.Thread):
    def __init__(self, app, port: int):
        super().__init__(daemon=True)
        self.server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", loop="asyncio"))

    def run(self):
        self.server.run()

    def stop(self):
        self.server.should_exit = True
        self.join(5)


def _serve(app) -> tuple[str, _ServerThread]:
    port = _free_port()
    t = _ServerThread(app, port)
    t.start()
    deadline = time.time() + 10
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.1)
    return f"http://127.0.0.1:{port}/", t


@pytest.fixture(scope="session")
def lab_url():
    import importlib.util

    spec = importlib.util.spec_from_file_location("autosec_lab_app", PROJECT / "lab" / "vulnerable_demo_app" / "app.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    lab_app = mod.app

    url, t = _serve(lab_app)
    yield url
    t.stop()


@pytest.fixture(scope="session")
def edge_url():
    """Tiny server with edge cases: slow page, redirect loop, external redirect."""
    import asyncio

    edge = FastAPI()

    @edge.get("/", response_class=HTMLResponse)
    def root():
        return "<html><head><title>Edge</title></head><body><a href='/slow'>slow</a><form method='post' action='/x'><input name='a'></form></body></html>"

    @edge.get("/slow", response_class=HTMLResponse)
    async def slow():
        await asyncio.sleep(12)
        return "<html><body>late</body></html>"

    @edge.get("/loop")
    def loop():
        return RedirectResponse("/loop2")

    @edge.get("/loop2")
    def loop2():
        return RedirectResponse("/loop")

    @edge.get("/out")
    def out():
        return RedirectResponse("http://169.254.169.254/latest/meta-data/")

    url, t = _serve(edge)
    yield url
    t.stop()


@pytest.fixture(scope="session")
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture()
def db(client):  # client fixture runs the app lifespan, which migrates the schema
    from app.database.session import SessionLocal

    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()
