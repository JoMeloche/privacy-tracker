import re

import httpx
import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def make_client(tmp_path, monkeypatch):
    """Build a TestClient with a fresh SQLite database and the given PTS_* settings."""
    clients = []

    def _make(**env):
        import asyncio

        from pts import db
        from pts.config import get_settings

        defaults = {
            "PTS_MODE": "server",
            "PTS_SECRET_KEY": "test-secret-key-0123456789",
            "PTS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/test.db",
            "PTS_DATA_DIR": str(tmp_path / "data"),
            "PTS_BOOTSTRAP_ADMIN_EMAIL": "admin@example.com",
            "PTS_BOOTSTRAP_ADMIN_PASSWORD": "correct horse battery",
        }
        for key, value in {**defaults, **env}.items():
            monkeypatch.setenv(key, value)
        get_settings.cache_clear()
        asyncio.run(db.reset_engine())

        from pts.app import create_app

        client = TestClient(create_app())
        client.__enter__()
        clients.append(client)
        return client

    yield _make
    for c in clients:
        c.__exit__(None, None, None)


@pytest.fixture
def run_jobs_inline(monkeypatch):
    """Run enqueued jobs immediately instead of sending them to Redis."""
    import pts.jobs.queue as q
    from pts.jobs.registry import JOB_FUNCTIONS

    async def fake_enqueue(name, *args):
        func = next(f for f in JOB_FUNCTIONS if f.__name__ == name)
        await func({}, *args)

    monkeypatch.setattr(q, "enqueue", fake_enqueue)
    monkeypatch.setattr("pts.web.routes.enqueue", fake_enqueue)


def csrf_from(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client, email="admin@example.com", password="correct horse battery"):
    page = client.get("/login")
    return client.post(
        "/login",
        data={"email": email, "password": password, "csrf": csrf_from(page.text), "next": "/"},
        follow_redirects=False,
    )


@pytest.fixture
def make_http():
    """Build an httpx client backed by a handler function (no network) for scanner tests."""

    def factory(handler):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), follow_redirects=True)

    return factory
