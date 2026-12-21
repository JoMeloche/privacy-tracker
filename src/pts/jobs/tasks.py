import logging
import traceback
import uuid
from datetime import UTC, datetime

from pts import app_settings
from pts.db import sessionmaker
from pts.models import JobStatus, ScanJob

log = logging.getLogger(__name__)


async def run_scan(ctx: dict, job_id: str) -> str:
    """Run one ScanJob row through its scanner and store the result."""
    import pts.scanners  # noqa: F401  (load all scanners)
    from pts.scanners.base import get_scanner

    async with sessionmaker()() as session:
        job = await session.get(ScanJob, uuid.UUID(job_id))
        if job is None:
            return "missing"
        job.status = JobStatus.running
        job.started_at = datetime.now(UTC)
        await session.commit()
        try:
            # Settings-page values (API keys, timeouts) apply at run time and are never
            # written back to the job row, so keys don't end up stored with each scan.
            options = {**await app_settings.runtime_options(session), **(job.options or {})}
            result = await get_scanner(job.scanner).run(job.target, options)
            job.result = result.model_dump(mode="json")
            job.status = JobStatus.succeeded
        except Exception as exc:  # noqa: BLE001  (record any scanner failure on the job)
            job.status = JobStatus.failed
            job.error = f"{type(exc).__name__}: {exc}"
            traceback.print_exc()
        job.finished_at = datetime.now(UTC)
        await session.commit()
        try:  # change and breach alerts; never fails the scan
            from pts.monitoring.service import on_scan_finished

            await on_scan_finished(session, job)
        except Exception:  # noqa: BLE001
            log.exception("alerts for scan %s failed", job.id)
        return job.status.value
