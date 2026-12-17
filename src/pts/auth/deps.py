"""Authentication dependencies.

``current_user`` is the one dependency every protected route uses. In ``local``
mode (single-machine install) there is no login: everyone is the local admin.
"""

import uuid
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.auth.tokens import user_from_token
from pts.config import get_settings
from pts.db import get_session
from pts.models import Role, User

LOCAL_USER_EMAIL = "local@localhost"


class LoginRequired(Exception):
    """Raised when no user is signed in; turned into a redirect or a 401 by the app."""


def bearer_token(request: Request) -> str | None:
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        return None
    return value.strip()


async def _local_user(session: AsyncSession) -> User:
    user = await session.scalar(select(User).where(User.email == LOCAL_USER_EMAIL))
    if user is None:
        user = User(email=LOCAL_USER_EMAIL, display_name="Local user", role=Role.admin)
        session.add(user)
        await session.commit()
    return user


async def optional_user(
    request: Request, session: AsyncSession = Depends(get_session)
) -> User | None:
    if get_settings().mode == "local":
        return await _local_user(session)
    bearer = bearer_token(request)
    if bearer is not None:
        # API clients (the mobile app) send a token instead of the session cookie.
        return await user_from_token(session, bearer)
    raw = request.session.get("uid")
    if not raw:
        return None
    try:
        uid = uuid.UUID(raw)
    except ValueError:
        request.session.clear()
        return None
    user = await session.get(User, uid)
    if user is None or not user.is_active:
        request.session.clear()
        return None
    return user


async def current_user(user: User | None = Depends(optional_user)) -> User:
    if user is None:
        raise LoginRequired()
    return user


async def require_admin(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(status_code=403, detail="Admin role required")
    return user


def start_session(request: Request, user: User) -> None:
    """Sign a user in. Clears the old session first to prevent session fixation."""
    request.session.clear()
    request.session["uid"] = str(user.id)
    user.last_login_at = datetime.now(UTC)
