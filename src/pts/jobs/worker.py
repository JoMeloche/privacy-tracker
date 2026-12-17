"""arq worker entry point: ``arq pts.jobs.worker.WorkerSettings``."""

import pts.models  # noqa: F401  (register all models)
from pts.jobs.queue import redis_settings
from pts.jobs.registry import CRON_JOBS, JOB_FUNCTIONS


class WorkerSettings:
    functions = JOB_FUNCTIONS
    cron_jobs = CRON_JOBS
    redis_settings = redis_settings()
    job_timeout = 1800
    max_jobs = 10
