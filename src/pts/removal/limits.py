"""How many removal emails a user sends per day: their own choice, or the server default."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from pts.models import User

from .config import RemovalSettings
from .models import RemovalMailbox, RemovalPreference

MAX_EMAILS_PER_DAY = 2000  # the most any common mail provider accepts in a day


class LimitError(ValueError):
    pass


@dataclass
class EmailLimit:
    per_day: int  # what applies now; 0 is no limit
    chosen: int | None  # what the user saved; None follows the server default
    default: int
    may_exceed_default: bool


def _above(value: int, cap: int) -> bool:
    """Is ``value`` a looser limit than ``cap``? 0 means no limit."""
    return cap > 0 and (value <= 0 or value > cap)


async def email_limit(
    session: AsyncSession, settings: RemovalSettings, user_id: uuid.UUID
) -> EmailLimit:
    """People sending from their own mailbox pick any limit. On the server's shared address
    only admins may go above the server default; others can only lower it."""
    default = max(settings.max_emails_per_day, 0)
    pref = await session.get(RemovalPreference, user_id)
    chosen = pref.max_emails_per_day if pref else None
    free = await session.get(RemovalMailbox, user_id) is not None
    if not free:
        user = await session.get(User, user_id)
        free = user is not None and user.is_admin
    per_day = default if chosen is None else chosen
    if not free and _above(per_day, default):
        per_day = default
    return EmailLimit(per_day, chosen, default, free)


async def save_email_limit(
    session: AsyncSession, settings: RemovalSettings, user_id: uuid.UUID, value: int | None
) -> EmailLimit:
    """Store a user's limit (None goes back to the server default). The caller commits."""
    if value is not None:
        if not 0 <= value <= MAX_EMAILS_PER_DAY:
            raise LimitError(f"Choose a number from 0 to {MAX_EMAILS_PER_DAY}")
        current = await email_limit(session, settings, user_id)
        if not current.may_exceed_default and _above(value, current.default):
            raise LimitError(
                f"The server's address allows up to {current.default} emails a day per person. "
                "Add your own email account to choose a higher limit"
            )
    pref = await session.get(RemovalPreference, user_id)
    if pref is None:
        pref = RemovalPreference(user_id=user_id)
        session.add(pref)
    pref.max_emails_per_day = value
    await session.flush()
    return await email_limit(session, settings, user_id)
