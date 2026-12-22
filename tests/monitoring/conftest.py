import json
import uuid

import httpx
import pytest
import pytest_asyncio

from pts import db
from pts.models import User


@pytest_asyncio.fixture
async def session(tmp_path, monkeypatch):
    from pts.config import get_settings

    monkeypatch.setenv("PTS_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/test.db")
    monkeypatch.setenv("PTS_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("PTS_BASE_URL", "https://pts.example.org")
    get_settings.cache_clear()
    await db.reset_engine()
    await db.create_all()
    async with db.sessionmaker()() as s:
        yield s
    await db.reset_engine()
    get_settings.cache_clear()


@pytest_asyncio.fixture
async def user(session):
    u = User(id=uuid.uuid4(), email="jo@example.org")
    session.add(u)
    await session.commit()
    return u


class Hooks:
    """Records what notification channels would have posted (no network)."""

    def __init__(self, status=200):
        self.requests: list[httpx.Request] = []
        self.status = status

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return httpx.Response(self.status, text="ok" if self.status < 300 else "nope")

    def __call__(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))

    def json(self, i=-1):
        return json.loads(self.requests[i].content)


@pytest.fixture
def hooks():
    return Hooks()
