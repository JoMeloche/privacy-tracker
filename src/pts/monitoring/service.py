"""Scheduled scans: start the ones that are due, and react when any scan finishes."""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import audit
from pts.models import JobStatus, ScanJob, User

from . import diff, notify
from .config import get_settings
from .models import Monitor

log = logging.getLogger(__name__)

INTERVALS: dict[int, str] = {
    1: "Every day",
    7: "Every week",
    14: "Every 2 weeks",
    30: "Every month",
}

Enqueue = Callable[..., Awaitable[None]]


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def aware(d: dt.datetime | None) -> dt.datetime | None:
    # SQLite returns naive datetimes; they are UTC.
    return d.replace(tzinfo=dt.UTC) if d is not None and d.tzinfo is None else d


class MonitorError(ValueError):
    pass


def _scanners() -> dict[str, Any]:
    import pts.scanners  # noqa: F401  (load all scanners)
    from pts.scanners.base import SCANNERS

    return SCANNERS


def schedulable_scanners() -> list[Any]:
    """Scanners a schedule can repeat: not file uploads, not the pipeline test scanner."""
    found = [s for s in _scanners().values() if s.target_kind != "file" and s.name != "echo"]
    return sorted(found, key=lambda s: s.name != "everything")


async def create_monitor(
    session: AsyncSession,
    user: User,
    *,
    scanner: str,
    target: str,
    purpose: str,
    interval_days: int,
    name: str = "",
    options: dict[str, Any] | None = None,
    start_now: bool = False,
    now: dt.datetime | None = None,
) -> Monitor:
    s = get_settings()
    now = now or utcnow()
    scanners = {x.name: x for x in schedulable_scanners()}
    if scanner not in scanners:
        raise MonitorError("Choose a scan type that can repeat (file checks can't)")
    target, purpose = target.strip(), purpose.strip()
    if not target:
        raise MonitorError("Enter what to scan")
    if len(target) > 1000:
        raise MonitorError("What to scan is too long (1000 characters at most)")
    if scanners[scanner].target_kind != "mixed" and len(target.splitlines()) > 1:
        raise MonitorError(
            f"{scanners[scanner].title} checks one value. Use Scan everything for several."
        )
    if not purpose:
        raise MonitorError("Say why you are watching this (for the audit log)")
    if interval_days < s.min_interval_days or interval_days > 365:
        raise MonitorError(f"Repeat every {s.min_interval_days} to 365 days")
    count = await session.scalar(
        select(func.count()).select_from(Monitor).where(Monitor.user_id == user.id)
    )
    if count >= s.max_per_user:
        raise MonitorError(f"You already have {s.max_per_user} scheduled scans; remove one first")
    first_line = target.splitlines()[0][:60]
    m = Monitor(
        user_id=user.id,
        name=(name.strip() or f"{scanners[scanner].title}: {first_line}")[:200],
        scanner=scanner,
        target=target,
        purpose=purpose,
        options=options or {},
        interval_days=interval_days,
        next_run_at=now if start_now else now + dt.timedelta(days=interval_days),
    )
    session.add(m)
    await session.flush()
    await audit.record(
        session,
        "monitor.create",
        user_id=user.id,
        target=target,
        purpose=purpose,
        detail={"monitor_id": str(m.id), "scanner": scanner, "every_days": interval_days},
    )
    return m


async def start_run(
    session: AsyncSession, m: Monitor, enqueue: Enqueue, now: dt.datetime | None = None
) -> ScanJob:
    """Create the ScanJob for one run, queue it and schedule the next one."""
    now = now or utcnow()
    job = ScanJob(
        user_id=m.user_id,
        scanner=m.scanner,
        target=m.target,
        purpose=m.purpose,
        options={**(m.options or {}), "monitor_id": str(m.id)},
    )
    session.add(job)
    await session.flush()
    m.last_job_id, m.last_run_at = job.id, now
    m.next_run_at = now + dt.timedelta(days=m.interval_days)
    await audit.record(
        session,
        "scan.create",
        user_id=m.user_id,
        target=m.target,
        purpose=m.purpose,
        detail={"scanner": m.scanner, "job_id": str(job.id), "monitor_id": str(m.id)},
    )
    await enqueue("run_scan", str(job.id))
    return job


async def run_due(session: AsyncSession, enqueue: Enqueue, now: dt.datetime | None = None) -> int:
    """Start every enabled scheduled scan whose time has come. Returns how many started."""
    now = now or utcnow()
    due = (
        await session.scalars(
            select(Monitor)
            .where(Monitor.enabled.is_(True), Monitor.next_run_at <= now)
            .order_by(Monitor.next_run_at)
            .limit(get_settings().max_starts_per_run)
        )
    ).all()
    started = 0
    for m in due:
        owner = await session.get(User, m.user_id)
        if owner is None or not owner.is_active:
            m.enabled = False  # disabled accounts stop scanning
            await session.commit()
            continue
        if m.last_job_id:
            last = await session.get(ScanJob, m.last_job_id)
            if last is not None and last.status in (JobStatus.queued, JobStatus.running):
                # previous run still going: try again on the next pass
                created = aware(last.created_at) or now
                if now - created < dt.timedelta(hours=6):
                    continue
        try:
            await start_run(session, m, enqueue, now)
            started += 1
        except Exception:  # noqa: BLE001  (one bad schedule must not stop the rest)
            log.exception("monitor %s could not start", m.id)
            await session.rollback()
    return started


async def previous_result(session: AsyncSession, job: ScanJob) -> ScanJob | None:
    """The same user's latest earlier successful scan of the same thing."""
    q = (
        select(ScanJob)
        .where(
            ScanJob.user_id == job.user_id,
            ScanJob.scanner == job.scanner,
            ScanJob.target == job.target,
            ScanJob.status == JobStatus.succeeded,
            ScanJob.id != job.id,
            ScanJob.created_at <= job.created_at,
        )
        .order_by(ScanJob.created_at.desc())
        .limit(1)
    )
    return (await session.scalars(q)).first()


def _label(job: ScanJob) -> str:
    target = (job.options or {}).get("original_filename") or job.target.splitlines()[0]
    return target[:80]


async def on_scan_finished(
    session: AsyncSession, job: ScanJob, *, http: notify.Http | None = None
) -> list[notify.Notice]:
    """Compare a finished scan with the previous one and send the alerts it calls for."""
    monitor_id = (job.options or {}).get("monitor_id")
    monitor = None
    if monitor_id:
        try:
            monitor = await session.get(Monitor, uuid.UUID(str(monitor_id)))
        except ValueError:
            monitor = None
    url = notify.link(f"/scans/{job.id}")
    notices: list[notify.Notice] = []
    label = _label(job)

    if job.status is not JobStatus.succeeded:
        if monitor is None:
            notices.append(
                notify.Notice(
                    job.user_id, "scan.finished", f"Scan failed: {label}", job.error or "", url
                )
            )
        else:
            notices.append(
                notify.Notice(
                    job.user_id,
                    "monitor.changes",
                    f"Scheduled scan failed: {monitor.name}",
                    job.error or "",
                    url,
                )
            )
    else:
        prev = await previous_result(session, job)
        changes = diff.compare(prev.result if prev else None, job.result) if prev else None
        if changes and changes.breaches:
            n = len(changes.breaches)
            notices.append(
                notify.Notice(
                    job.user_id,
                    "breach.new",
                    f"{n} new data breach{'es' if n > 1 else ''} for {label}",
                    diff.describe(changes.breaches)
                    + "\n\nChange the password you used there and anywhere you reused it.",
                    url,
                )
            )
        if monitor is not None:
            if changes is not None:
                monitor.last_added, monitor.last_removed = len(changes.added), len(changes.removed)
                if changes:
                    monitor.last_change_at = aware(job.finished_at) or utcnow()
            if changes and changes.other_added:
                n = len(changes.other_added)
                body = diff.describe(changes.other_added)
                if changes.removed:
                    body += f"\n\n{len(changes.removed)} earlier finding(s) are gone."
                notices.append(
                    notify.Notice(
                        job.user_id,
                        "monitor.changes",
                        f"{monitor.name}: {n} new finding{'s' if n > 1 else ''}",
                        body,
                        url,
                    )
                )
        else:
            findings = [
                f
                for f in (job.result or {}).get("findings", [])
                if f.get("category") not in diff.IGNORED_CATEGORIES
            ]
            high = sum(f.get("severity") == "high" for f in findings)
            body = f"{len(findings)} finding(s), {high} high severity."
            if changes is not None:
                body += f" {len(changes.added)} new since your last scan of this."
            notices.append(
                notify.Notice(job.user_id, "scan.finished", f"Scan finished: {label}", body, url)
            )
    await session.commit()
    await notify.deliver(session, notices, http=http)
    return notices
