"""The Monitoring page (scheduled scans, alerts, notification channels) and its JSON API.

Mounted by the core app at /monitoring (see FEATURE_ROUTERS).
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from pts import audit
from pts.auth.csrf import verify_csrf
from pts.auth.deps import current_user
from pts.config import get_settings as core_settings
from pts.db import get_session
from pts.models import ScanJob, User
from pts.web.templating import render

from . import notify
from .models import Alert, Monitor, NotificationChannel
from .service import (
    INTERVALS,
    MonitorError,
    aware,
    create_monitor,
    schedulable_scanners,
    start_run,
)

router = APIRouter(tags=["monitoring"])

Session = Annotated[AsyncSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]


def get_enqueue():
    from pts.jobs import enqueue

    return enqueue


Enqueue = Annotated[Any, Depends(get_enqueue)]


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


async def _own_monitor(session: AsyncSession, user: User, monitor_id: uuid.UUID) -> Monitor:
    m = await session.get(Monitor, monitor_id)
    if m is None or (m.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Scheduled scan not found")
    return m


async def _own_channel(session: AsyncSession, user: User, channel_id: uuid.UUID):
    ch = await session.get(NotificationChannel, channel_id)
    if ch is None or ch.user_id != user.id:
        raise HTTPException(404, "Notification channel not found")
    return ch


def _back(flash: str = "", kind: str = "ok", anchor: str = "") -> RedirectResponse:
    from urllib.parse import quote

    q = f"?{kind}={quote(flash)}" if flash else ""
    return RedirectResponse(f"/monitoring/{q}{anchor}", status_code=303)


# ---------------------------------------------------------------- page
@router.get("/", response_class=HTMLResponse)
async def index(
    request: Request,
    user: CurrentUser,
    session: Session,
    ok: str = "",
    error: str = "",
    scan: uuid.UUID | None = None,
):
    monitors = (
        await session.scalars(
            select(Monitor).where(Monitor.user_id == user.id).order_by(Monitor.created_at)
        )
    ).all()
    channels = (
        await session.scalars(
            select(NotificationChannel)
            .where(NotificationChannel.user_id == user.id)
            .order_by(NotificationChannel.created_at)
        )
    ).all()
    alerts = (
        await session.scalars(
            select(Alert)
            .where(Alert.user_id == user.id)
            .order_by(Alert.created_at.desc(), Alert.id.desc())
            .limit(50)
        )
    ).all()
    prefill: dict[str, str] = {}
    if scan:  # "Watch this" from a scan page
        job = await session.get(ScanJob, scan)
        if job is not None and job.user_id == user.id:
            prefill = {"scanner": job.scanner, "target": job.target, "purpose": job.purpose}
    flash = None
    if error or ok:
        flash = {"kind": "error" if error else "ok", "text": error or ok}
    return render(
        request,
        "monitoring/index.html",
        user=user,
        monitors=monitors,
        channels=[(c, notify.summary(c)) for c in channels],
        alerts=alerts,
        unread=sum(a.read_at is None for a in alerts),
        scanners=schedulable_scanners(),
        intervals=INTERVALS,
        events=notify.EVENTS,
        default_events=notify.DEFAULT_EVENTS,
        kinds=notify.KINDS,
        prefill=prefill,
        flash=flash,
        now=dt.datetime.now(dt.UTC),
    )


# ---------------------------------------------------------------- scheduled scans
@router.post("/monitors", dependencies=[Depends(verify_csrf)])
async def add_monitor(
    user: CurrentUser,
    session: Session,
    enqueue: Enqueue,
    scanner: str = Form(...),
    target: str = Form(""),
    purpose: str = Form(""),
    interval_days: int = Form(7),
    name: str = Form(""),
    start_now: bool = Form(False),
):
    try:
        m = await create_monitor(
            session,
            user,
            scanner=scanner,
            target=target,
            purpose=purpose,
            interval_days=interval_days,
            name=name,
        )
    except MonitorError as e:
        await session.rollback()
        return _back(str(e), "error", "#scheduled")
    if start_now:
        await start_run(session, m, enqueue)
    await session.commit()
    return _back(f"Scheduled “{m.name}”.", anchor="#scheduled")


@router.post("/monitors/{monitor_id}/run", dependencies=[Depends(verify_csrf)])
async def run_monitor(monitor_id: uuid.UUID, user: CurrentUser, session: Session, enqueue: Enqueue):
    m = await _own_monitor(session, user, monitor_id)
    job = await start_run(session, m, enqueue)
    await session.commit()
    return RedirectResponse(f"/scans/{job.id}", status_code=303)


@router.post("/monitors/{monitor_id}/toggle", dependencies=[Depends(verify_csrf)])
async def toggle_monitor(monitor_id: uuid.UUID, user: CurrentUser, session: Session):
    m = await _own_monitor(session, user, monitor_id)
    m.enabled = not m.enabled
    if m.enabled:  # overdue runs start on the next pass, others keep their rhythm
        now = dt.datetime.now(dt.UTC)
        last = aware(m.last_run_at)
        every = dt.timedelta(days=m.interval_days)
        m.next_run_at = max(now, last + every) if last else now + every
    await audit.record(
        session,
        "monitor.resume" if m.enabled else "monitor.pause",
        user_id=user.id,
        target=m.target,
        detail={"monitor_id": str(m.id)},
    )
    return _back("Resumed." if m.enabled else "Paused.", anchor="#scheduled")


@router.post("/monitors/{monitor_id}/delete", dependencies=[Depends(verify_csrf)])
async def delete_monitor(monitor_id: uuid.UUID, user: CurrentUser, session: Session):
    m = await _own_monitor(session, user, monitor_id)
    await session.delete(m)
    await audit.record(
        session,
        "monitor.delete",
        user_id=user.id,
        target=m.target,
        detail={"monitor_id": str(m.id)},
    )
    return _back("Removed. Its past scans stay in your list.", anchor="#scheduled")


@router.post("/monitors/{monitor_id}/every", dependencies=[Depends(verify_csrf)])
async def change_interval(
    monitor_id: uuid.UUID, user: CurrentUser, session: Session, interval_days: int = Form(...)
):
    m = await _own_monitor(session, user, monitor_id)
    if interval_days not in INTERVALS:
        return _back("Choose how often from the list", "error", "#scheduled")
    m.interval_days = interval_days
    base = aware(m.last_run_at or m.created_at)
    m.next_run_at = max(base + dt.timedelta(days=interval_days), dt.datetime.now(dt.UTC))
    await session.commit()
    return _back("Schedule changed.", anchor="#scheduled")


# ---------------------------------------------------------------- channels
@router.post("/channels", dependencies=[Depends(verify_csrf)])
async def add_channel(request: Request, user: CurrentUser, session: Session):
    form = await request.form()
    kind = str(form.get("kind", ""))
    fields = {
        k: str(form.get(k, ""))
        for k in ("email_to", "ntfy_server", "ntfy_topic", "ntfy_token", "webhook_url")
    }
    events = notify.clean_events(str(e) for e in form.getlist("events"))
    try:
        config = await notify.clean_config(kind, fields, allow_private=_may_use_private(user))
    except notify.ChannelError as e:
        return _back(str(e), "error", "#channels")
    if not events:
        return _back("Pick at least one thing to be told about", "error", "#channels")
    ch = NotificationChannel(
        user_id=user.id,
        kind=kind,
        name=str(form.get("name", "")).strip()[:200] or notify.KINDS[kind],
        config_enc=notify.encrypt_config(config),
        events=events,
    )
    session.add(ch)
    await audit.record(
        session, "notify.channel_add", user_id=user.id, ip=_ip(request), detail={"kind": kind}
    )
    return _back(f"Added {ch.name}. Press Send test to check it works.", anchor="#channels")


def _may_use_private(user: User) -> bool:
    return user.is_admin or core_settings().mode == "local"


@router.post("/channels/{channel_id}/test", dependencies=[Depends(verify_csrf)])
async def test_channel(channel_id: uuid.UUID, user: CurrentUser, session: Session):
    ch = await _own_channel(session, user, channel_id)
    n = notify.Notice(
        user.id,
        "test",
        "Test alert from Privacy Trace Scanner",
        "If you can read this, alerts reach you here.",
        notify.link("/monitoring/"),
    )
    try:
        await notify.send(session, ch, n)
    except notify.ChannelError as e:
        ch.last_error = str(e)[:500]
        await session.commit()
        return _back(f"{ch.name}: the test failed: {e}", "error", "#channels")
    ch.last_sent_at, ch.last_error = dt.datetime.now(dt.UTC), None
    await session.commit()
    return _back(f"Test sent to {ch.name}.", anchor="#channels")


@router.post("/channels/{channel_id}/events", dependencies=[Depends(verify_csrf)])
async def channel_events(
    channel_id: uuid.UUID, request: Request, user: CurrentUser, session: Session
):
    ch = await _own_channel(session, user, channel_id)
    form = await request.form()
    ch.events = notify.clean_events(str(e) for e in form.getlist("events"))
    ch.enabled = bool(form.get("enabled"))
    await session.commit()
    return _back(f"Saved {ch.name}.", anchor="#channels")


@router.post("/channels/{channel_id}/delete", dependencies=[Depends(verify_csrf)])
async def delete_channel(channel_id: uuid.UUID, user: CurrentUser, session: Session):
    ch = await _own_channel(session, user, channel_id)
    await session.delete(ch)
    await audit.record(session, "notify.channel_delete", user_id=user.id, detail={"kind": ch.kind})
    return _back(f"Removed {ch.name}.", anchor="#channels")


# ---------------------------------------------------------------- alerts
@router.post("/alerts/read", dependencies=[Depends(verify_csrf)])
async def mark_read(user: CurrentUser, session: Session):
    await session.execute(
        update(Alert)
        .where(Alert.user_id == user.id, Alert.read_at.is_(None))
        .values(read_at=dt.datetime.now(dt.UTC))
    )
    await session.commit()
    return _back()


# ---------------------------------------------------------------- JSON API
class MonitorIn(BaseModel):
    scanner: str
    target: str
    purpose: str
    interval_days: int = 7
    name: str = ""
    options: dict[str, Any] = Field(default_factory=dict)
    start_now: bool = False


def monitor_json(m: Monitor) -> dict[str, Any]:
    def iso(d):
        return d.isoformat() if d else None

    return {
        "id": str(m.id),
        "name": m.name,
        "scanner": m.scanner,
        "target": m.target,
        "purpose": m.purpose,
        "interval_days": m.interval_days,
        "enabled": m.enabled,
        "next_run_at": iso(m.next_run_at),
        "last_run_at": iso(m.last_run_at),
        "last_job_id": str(m.last_job_id) if m.last_job_id else None,
        "last_added": m.last_added,
        "last_removed": m.last_removed,
        "last_change_at": iso(m.last_change_at),
    }


@router.get("/api/monitors")
async def api_monitors(user: CurrentUser, session: Session):
    rows = await session.scalars(
        select(Monitor).where(Monitor.user_id == user.id).order_by(Monitor.created_at)
    )
    return [monitor_json(m) for m in rows.all()]


@router.post("/api/monitors", status_code=201)
async def api_create_monitor(
    body: MonitorIn, user: CurrentUser, session: Session, enqueue: Enqueue
):
    try:
        m = await create_monitor(session, user, **body.model_dump(exclude={"start_now"}))
    except MonitorError as e:
        await session.rollback()
        raise HTTPException(400, str(e)) from e
    if body.start_now:
        await start_run(session, m, enqueue)
    await session.commit()
    return monitor_json(m)


@router.delete("/api/monitors/{monitor_id}", status_code=204)
async def api_delete_monitor(monitor_id: uuid.UUID, user: CurrentUser, session: Session):
    m = await _own_monitor(session, user, monitor_id)
    await session.delete(m)
    await audit.record(
        session,
        "monitor.delete",
        user_id=user.id,
        target=m.target,
        detail={"monitor_id": str(m.id)},
    )


@router.get("/api/alerts")
async def api_alerts(user: CurrentUser, session: Session, unread: bool = False, limit: int = 50):
    q = select(Alert).where(Alert.user_id == user.id)
    if unread:
        q = q.where(Alert.read_at.is_(None))
    rows = await session.scalars(q.order_by(Alert.created_at.desc()).limit(min(limit, 200)))
    return [
        {
            "id": a.id,
            "event": a.event,
            "title": a.title,
            "body": a.body,
            "url": a.url,
            "delivered": a.delivered,
            "read": a.read_at is not None,
            "created_at": a.created_at.isoformat(),
        }
        for a in rows.all()
    ]


@router.get("/api/channels")
async def api_channels(user: CurrentUser, session: Session):
    rows = await session.scalars(
        select(NotificationChannel).where(NotificationChannel.user_id == user.id)
    )
    return [
        {
            "id": str(c.id),
            "kind": c.kind,
            "name": c.name,
            "sends_to": notify.summary(c),
            "events": c.events,
            "enabled": c.enabled,
            "last_error": c.last_error,
        }
        for c in rows.all()
    ]
