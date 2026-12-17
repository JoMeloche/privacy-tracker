"""Bearer tokens for the mobile app and other API clients.

Tokens look like ``pts_<random>``. Only their SHA-256 hash is stored, so a
database leak does not leak usable tokens. A token stops working when it
expires, when it is revoked (signed out) or when its user is disabled.
"""

import base64
import hashlib
import secrets
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.config import get_settings
from pts.models import ApiToken, MobileAuthCode, User

TOKEN_PREFIX = "pts_"
CODE_TTL = timedelta(minutes=2)


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _aware(dt: datetime) -> datetime:
    # SQLite gives back naive datetimes; everything is stored in UTC.
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


async def issue_token(session: AsyncSession, user: User, name: str = "") -> tuple[str, ApiToken]:
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    row = ApiToken(
        user_id=user.id,
        token_hash=_hash(raw),
        name=name.strip()[:200],
        expires_at=datetime.now(UTC) + timedelta(days=get_settings().api_token_days),
    )
    session.add(row)
    await session.flush()
    return raw, row


async def token_row(session: AsyncSession, raw: str) -> ApiToken | None:
    if not raw.startswith(TOKEN_PREFIX):
        return None
    row = await session.scalar(select(ApiToken).where(ApiToken.token_hash == _hash(raw)))
    if row is None or _aware(row.expires_at) <= datetime.now(UTC):
        return None
    return row


async def user_from_token(session: AsyncSession, raw: str) -> User | None:
    row = await token_row(session, raw)
    if row is None:
        return None
    user = await session.get(User, row.user_id)
    if user is None or not user.is_active:
        return None
    now = datetime.now(UTC)
    if row.last_used_at is None or now - _aware(row.last_used_at) > timedelta(minutes=5):
        row.last_used_at = now
        await session.commit()
    return user


async def revoke_token(session: AsyncSession, raw: str) -> None:
    await session.execute(delete(ApiToken).where(ApiToken.token_hash == _hash(raw)))
    await session.commit()


# ------------------------------------------------- browser sign-in hand-off (PKCE)
def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


async def issue_code(session: AsyncSession, user: User, code_challenge: str) -> str:
    raw = secrets.token_urlsafe(32)
    session.add(
        MobileAuthCode(
            code_hash=_hash(raw),
            user_id=user.id,
            code_challenge=code_challenge,
            expires_at=datetime.now(UTC) + CODE_TTL,
        )
    )
    await session.commit()
    return raw


async def redeem_code(session: AsyncSession, raw: str, verifier: str) -> User | None:
    """Use up a one-time code. Returns its user if the PKCE verifier matches."""
    row = await session.scalar(select(MobileAuthCode).where(MobileAuthCode.code_hash == _hash(raw)))
    if row is None:
        return None
    await session.delete(row)  # one use only, even when the verifier is wrong
    await session.commit()
    if _aware(row.expires_at) <= datetime.now(UTC):
        return None
    if not secrets.compare_digest(row.code_challenge, pkce_challenge(verifier)):
        return None
    user = await session.get(User, row.user_id)
    return user if user is not None and user.is_active else None
