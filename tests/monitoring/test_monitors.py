import datetime as dt
import uuid

import pytest
from sqlalchemy import select

from pts.models import JobStatus, ScanJob
from pts.monitoring import notify, service
from pts.monitoring.models import Alert, NotificationChannel

NOW = dt.datetime(2026, 12, 1, 9, tzinfo=dt.UTC)


class Queue:
    def __init__(self):
        self.jobs = []

    async def __call__(self, name, *args):
        self.jobs.append((name, *args))


async def make_monitor(session, user, **kw):
    args = dict(
        scanner="email", target="jo@example.org", purpose="my own footprint", interval_days=7
    )
    m = await service.create_monitor(session, user, now=NOW, **{**args, **kw})
    await session.commit()
    return m


async def test_create_monitor_validates(session, user):
    with pytest.raises(service.MonitorError, match="repeat"):
        await service.create_monitor(
            session, user, scanner="metadata", target="x", purpose="p", interval_days=7
        )
    with pytest.raises(service.MonitorError, match="why"):
        await service.create_monitor(
            session, user, scanner="email", target="a@b.c", purpose=" ", interval_days=7
        )
    with pytest.raises(service.MonitorError, match="one value"):
        await service.create_monitor(
            session, user, scanner="email", target="a@b.c\nd@e.f", purpose="p", interval_days=7
        )
    m = await make_monitor(session, user)
    assert m.name.startswith("Email") and m.next_run_at == NOW + dt.timedelta(days=7)


async def test_due_monitors_start_a_scan_and_reschedule(session, user):
    m = await make_monitor(session, user)
    q = Queue()
    assert await service.run_due(session, q, now=NOW) == 0  # not due yet
    later = NOW + dt.timedelta(days=7, minutes=1)
    assert await service.run_due(session, q, now=later) == 1
    job = await session.get(ScanJob, uuid.UUID(q.jobs[0][1]))
    assert job.options["monitor_id"] == str(m.id) and job.purpose == "my own footprint"
    await session.refresh(m)
    assert m.last_job_id == job.id
    assert m.next_run_at.replace(tzinfo=dt.UTC) == later + dt.timedelta(days=7)
    # a run still in progress holds the next one back
    m.next_run_at = later
    await session.commit()
    assert await service.run_due(session, q, now=later + dt.timedelta(minutes=15)) == 0


async def test_paused_and_disabled_users_do_not_run(session, user):
    m = await make_monitor(session, user)
    m.enabled = False
    await session.commit()
    assert await service.run_due(session, Queue(), now=NOW + dt.timedelta(days=30)) == 0
    m.enabled, user.is_active = True, False
    await session.commit()
    assert await service.run_due(session, Queue(), now=NOW + dt.timedelta(days=30)) == 0
    await session.refresh(m)
    assert m.enabled is False


def finished(user, m, findings, at):
    return ScanJob(
        user_id=user.id,
        scanner="email",
        target="jo@example.org",
        purpose="p",
        options={"monitor_id": str(m.id)} if m else {},
        status=JobStatus.succeeded,
        result={"findings": findings},
        created_at=at,
        finished_at=at,
    )


ACCOUNT = {"category": "account", "title": "GitHub", "value": "github.com/jo", "severity": "low"}
BREACH = {"category": "breach", "title": "Breach", "value": "LinkedIn", "severity": "high"}


async def test_scheduled_scan_alerts_on_new_findings_and_breaches(session, user, hooks):
    session.add(
        NotificationChannel(
            user_id=user.id, kind="slack", name="Slack", events=notify.DEFAULT_EVENTS,
            config_enc=notify.encrypt_config({"url": "https://hooks.slack.com/services/x"}),
        )
    )  # fmt: skip
    m = await make_monitor(session, user, name="My email")
    first = finished(user, m, [], NOW)
    session.add(first)
    await session.commit()
    assert await service.on_scan_finished(session, first, http=hooks) == []  # baseline only
    second = finished(user, m, [ACCOUNT, BREACH], NOW + dt.timedelta(days=7))
    session.add(second)
    await session.commit()
    notices = await service.on_scan_finished(session, second, http=hooks)
    assert sorted(n.event for n in notices) == ["breach.new", "monitor.changes"]
    texts = [hooks.json(i)["text"] for i in range(len(hooks.requests))]
    assert any("1 new data breach for jo@example.org" in t and "LinkedIn" in t for t in texts)
    assert any("My email: 1 new finding" in t and "github.com/jo" in t for t in texts)
    assert all(f"https://pts.example.org/scans/{second.id}" in t for t in texts)
    await session.refresh(m)
    assert (m.last_added, m.last_removed) == (2, 0)
    assert len((await session.scalars(select(Alert))).all()) == 2


async def test_manual_scan_sends_scan_finished(session, user):
    job = finished(user, None, [ACCOUNT], NOW)
    session.add(job)
    await session.commit()
    notices = await service.on_scan_finished(session, job)
    assert [n.event for n in notices] == ["scan.finished"]
    assert "1 finding(s)" in notices[0].body
    alert = (await session.scalars(select(Alert))).one()
    assert alert.delivered == []  # no channel: shown on the Monitoring page only


async def test_failed_scheduled_scan_is_reported(session, user):
    m = await make_monitor(session, user, name="Mine")
    job = finished(user, m, [], NOW)
    job.status, job.result, job.error = JobStatus.failed, None, "RuntimeError: boom"
    session.add(job)
    await session.commit()
    notices = await service.on_scan_finished(session, job)
    assert notices[0].event == "monitor.changes" and "failed: Mine" in notices[0].title
