"""Background job registry for the arq worker.

Feature packages add their job functions here. Arq calls each with ``ctx`` first:

    async def run_removal_campaign(ctx, campaign_id: str) -> None: ...

Periodic jobs go in ``CRON_JOBS`` as ``arq.cron(...)`` objects.
"""

from collections.abc import Callable

from arq.cron import CronJob

from pts.jobs.tasks import run_scan

JOB_FUNCTIONS: list[Callable] = [run_scan]
CRON_JOBS: list[CronJob] = []
