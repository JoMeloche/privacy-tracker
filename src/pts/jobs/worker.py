"""arq worker entry point: ``arq pts.jobs.worker.WorkerSettings``."""

import pts.models  # noqa: F401  (register all models)
from pts.jobs.queue import redis_settings
from pts.jobs.registry import CRON_JOBS, JOB_FUNCTIONS


async def startup(ctx: dict) -> None:
    from pts.config import get_settings
    from pts.search.embedded import embedded_searxng, searxng_python

    s = get_settings()
    if s.searxng_embedded and not s.searxng_url and searxng_python():
        embedded_searxng().warm_up()


class WorkerSettings:
    on_startup = startup
    functions = JOB_FUNCTIONS
    cron_jobs = CRON_JOBS
    redis_settings = redis_settings()
    job_timeout = 1800
    max_jobs = 10
