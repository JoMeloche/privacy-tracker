"""arq job functions. Registered in pts/jobs/registry.py (JOB_FUNCTIONS, CRON_JOBS)."""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import distinct, select

from pts import db

from .catalog import get_catalog
from .config import get_settings
from .mailbox import effective_settings
from .models import RemovalMailbox, RemovalRequest, RequestStatus
from .replies import fetch_recent
from .service import RemovalService

log = logging.getLogger(__name__)


def _service(session) -> RemovalService:
    return RemovalService(session, get_settings(), get_catalog())


async def run_removal_campaign(ctx, campaign_id: str) -> None:
    async with db.sessionmaker()() as session:
        await _service(session).run_campaign(uuid.UUID(campaign_id))


async def poll_removal_replies(ctx, fetch=fetch_recent) -> int:
    """Read each user's own inbox, then the server inbox for everyone else."""
    settings = get_settings()
    total = 0
    async with db.sessionmaker()() as session:
        svc = _service(session)
        boxes = (await session.execute(select(RemovalMailbox))).scalars().all()
        own_inbox: set[uuid.UUID] = set()
        for box in boxes:
            if not box.imap_host:
                continue
            own_inbox.add(box.user_id)
            try:
                mails = await fetch(effective_settings(settings, box))
            except Exception as e:  # one broken mailbox must not stop the others
                log.warning("removal: inbox of user %s failed: %s", box.user_id, e)
                box.last_error = f"Inbox check failed: {e}"[:500]
                await session.commit()
                continue
            total += await svc.ingest(mails, owner_id=box.user_id)
        # users with their own SMTP but no IMAP get replies at their address, which the
        # server inbox can't see, so only users without a mailbox use the server inbox
        with_box = {b.user_id for b in boxes}
        if settings.imap_host and settings.server_mailbox_fallback:
            mails = await fetch(settings)
            total += await svc.ingest(mails, exclude_owners=with_box | own_inbox)
    log.info("removal: %d broker replies matched", total)
    return total


async def send_removal_followups(ctx) -> int:
    async with db.sessionmaker()() as session:
        svc = _service(session)
        n = await svc.send_due_followups()
        if await svc.requeue_rechecks():
            q = select(distinct(RemovalRequest.campaign_id)).where(
                RemovalRequest.status == RequestStatus.pending
            )
            for (cid,) in (await session.execute(q)).all():
                await svc.run_campaign(cid)
        return n


async def continue_removal_campaigns(ctx) -> int:
    """Hourly: send requests that waited for the daily email limit."""
    async with db.sessionmaker()() as session:
        return await _service(session).continue_waiting()


JOB_FUNCTIONS = [
    run_removal_campaign,
    poll_removal_replies,
    send_removal_followups,
    continue_removal_campaigns,
]


def cron_jobs() -> list:
    from arq import cron

    return [
        cron(poll_removal_replies, minute={0, 15, 30, 45}, run_at_startup=False),
        cron(send_removal_followups, hour={14}, minute={0}),
        cron(continue_removal_campaigns, minute={5}, run_at_startup=False),
    ]
