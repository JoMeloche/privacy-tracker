"""Background job registry for the arq worker.

Feature packages add their job functions here. Arq calls each with ``ctx`` first:

    async def run_removal_campaign(ctx, campaign_id: str) -> None: ...

Periodic jobs go in ``CRON_JOBS`` as ``arq.cron(...)`` objects.
"""

from collections.abc import Callable

from arq.cron import CronJob

from pts.jobs.tasks import run_scan
from pts.monitoring import jobs as monitoring_jobs
from pts.removal import jobs as removal_jobs

JOB_FUNCTIONS: list[Callable] = [
    run_scan,
    *removal_jobs.JOB_FUNCTIONS,
    *monitoring_jobs.JOB_FUNCTIONS,
]
CRON_JOBS: list[CronJob] = [*removal_jobs.cron_jobs(), *monitoring_jobs.cron_jobs()]
