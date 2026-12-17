"""arq job functions. Registered in pts/jobs/registry.py (JOB_FUNCTIONS, CRON_JOBS)."""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import distinct, select

from pts import db

from .catalog import get_catalog
from .config import get_settings
from .mailer import make_mailer
from .models import RemovalRequest, RequestStatus
from .replies import fetch_recent
from .service import RemovalService

log = logging.getLogger(__name__)


def _service(session) -> RemovalService:
    settings = get_settings()
    return RemovalService(session, settings, get_catalog(), make_mailer(settings))


async def run_removal_campaign(ctx, campaign_id: str) -> None:
    async with db.sessionmaker()() as session:
        await _service(session).run_campaign(uuid.UUID(campaign_id))


async def poll_removal_replies(ctx) -> int:
    settings = get_settings()
    if not settings.imap_host:
        return 0
    mails = await fetch_recent(settings)
    async with db.sessionmaker()() as session:
        n = await _service(session).ingest(mails)
    log.info("removal: %d of %d messages matched a request", n, len(mails))
    return n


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


JOB_FUNCTIONS = [run_removal_campaign, poll_removal_replies, send_removal_followups]


def cron_jobs() -> list:
    from arq import cron

    return [
        cron(poll_removal_replies, minute={0, 15, 30, 45}, run_at_startup=False),
        cron(send_removal_followups, hour={14}, minute={0}),
    ]
