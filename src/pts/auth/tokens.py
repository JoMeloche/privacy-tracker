"""Personal API tokens: ``Authorization: Bearer pts_...`` on JSON API routes."""

import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.account.models import ApiToken
from pts.models import User

PREFIX = "pts_"
# Tokens work on JSON API routes only (/api/... and /<feature>/api/...), never on HTML pages.
API_PATH = re.compile(r"^/(?:[a-z_]+/)?api/")
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# don't write last_used_at on every request
TOUCH_EVERY = timedelta(minutes=5)


class TokenRejected(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(detail)
        self.status, self.detail = status, detail


def generate() -> str:
    return PREFIX + secrets.token_urlsafe(32)


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


async def create(
    session: AsyncSession,
    user_id: uuid.UUID,
    name: str,
    read_only: bool = False,
    days: int | None = None,
) -> tuple[ApiToken, str]:
    token = generate()
    row = ApiToken(
        user_id=user_id,
        name=name.strip()[:100] or "API token",
        token_hash=digest(token),
        hint=token[: len(PREFIX) + 6],
        read_only=read_only,
        expires_at=datetime.now(UTC) + timedelta(days=days) if days else None,
    )
    session.add(row)
    await session.flush()
    return row, token


def _aware(dt: datetime | None) -> datetime | None:
    # SQLite gives naive datetimes back
    return dt.replace(tzinfo=UTC) if dt is not None and dt.tzinfo is None else dt


async def authenticate(session: AsyncSession, token: str, method: str) -> User:
    if not token.startswith(PREFIX):
        raise TokenRejected(401, "Invalid API token")
    row = await session.scalar(select(ApiToken).where(ApiToken.token_hash == digest(token)))
    now = datetime.now(UTC)
    if row is None or row.revoked_at is not None:
        raise TokenRejected(401, "Invalid API token")
    expires = _aware(row.expires_at)
    if expires is not None and expires <= now:
        raise TokenRejected(401, "This API token has expired")
    user = await session.get(User, row.user_id)
    if user is None or not user.is_active:
        raise TokenRejected(401, "Invalid API token")
    if row.read_only and method.upper() not in SAFE_METHODS:
        raise TokenRejected(403, "This API token is read-only")
    last = _aware(row.last_used_at)
    if last is None or now - last > TOUCH_EVERY:
        row.last_used_at = now
        await session.commit()
    return user
