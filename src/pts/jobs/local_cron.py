"""Run the periodic jobs (CRON_JOBS) inside the web process for single-machine installs.

Server mode has the arq worker for this. Local mode has no worker, so without this loop
scheduled scans, broker follow-ups and reply checks would never run.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from datetime import datetime

from arq.cron import CronJob

log = logging.getLogger(__name__)


async def run_forever(
    jobs: list[CronJob],
    now: Callable[[], datetime] = datetime.now,
    sleep: Callable[[float], object] = asyncio.sleep,
    max_wait: float = 60.0,
) -> None:
    """Run each job at its next cron time, one at a time, until cancelled."""
    start = now()
    for job in jobs:
        job.calculate_next(start)
    while True:
        wait = min((j.next_run - now()).total_seconds() for j in jobs) if jobs else max_wait
        await sleep(min(max(wait, 1.0), max_wait))
        for job in jobs:
            if job.next_run > now():
                continue
            try:
                await job.coroutine({})
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001  (a failing job must not stop the others)
                log.exception("scheduled job %s failed", job.name)
            job.calculate_next(now())


def start() -> asyncio.Task:
    from copy import copy

    from pts.jobs.registry import CRON_JOBS

    # copies: calculate_next writes next_run on the object
    return asyncio.create_task(run_forever([copy(j) for j in CRON_JOBS]), name="pts-local-cron")
