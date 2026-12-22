"""arq job functions. Registered in pts/jobs/registry.py (JOB_FUNCTIONS, CRON_JOBS)."""

from __future__ import annotations

import logging

from pts import db

from . import notify, service

log = logging.getLogger(__name__)


async def run_due_monitors(ctx) -> int:
    """Every 15 minutes: start scheduled scans whose time has come."""
    from pts.jobs import enqueue

    async with db.sessionmaker()() as session:
        n = await service.run_due(session, enqueue)
    if n:
        log.info("monitoring: started %d scheduled scans", n)
    return n


async def prune_alerts(ctx) -> None:
    async with db.sessionmaker()() as session:
        await notify.prune(session)


JOB_FUNCTIONS = [run_due_monitors, prune_alerts]


def cron_jobs() -> list:
    from arq import cron

    return [
        cron(run_due_monitors, minute={2, 17, 32, 47}, run_at_startup=False),
        cron(prune_alerts, hour={4}, minute={40}),
    ]
