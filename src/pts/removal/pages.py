"""HTML pages for data removal, under /removal."""

from __future__ import annotations

import datetime as dt
import re
import uuid

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from pts import audit
from pts.auth.csrf import verify_csrf
from pts.web.templating import render

from . import fdb
from .api import EnqueueDep, Service, User, _campaign, _check_owner
from .catalog import BROKER_GROUPS, Catalog
from .config import get_settings
from .from_scan import build_plan
from .limits import MAX_EMAILS_PER_DAY, LimitError, email_limit, save_email_limit
from .mailbox import MailboxError, MailboxIn, mail_status, run_mailbox_test, save_mailbox
from .models import (
    ManualTask,
    RemovalCampaign,
    RemovalMailbox,
    RemovalRequest,
    TaskKind,
    TaskStatus,
)
from .profile import Address, SubjectProfile

router = APIRouter(include_in_schema=False)


# The to-do list is shown in these groups, in this order: (key, title, what "do all" offers).
TASK_GROUPS: list[tuple[str, str, str]] = [
    ("confirm", "Confirmation links to open", "submitted"),
    ("details", "Details to add to a campaign", ""),
    ("replies", "Replies to read", "dismissed"),
    ("optouts", "Opt-outs to finish by hand", "submitted"),
    ("escalate", "Companies that ignored you", "dismissed"),
    ("breaches", "Services that leaked your data", "dismissed"),
    ("accounts", "Accounts the scan found", "dismissed"),
]
BULK_LABELS = {
    "submitted": "I did all of these, keep tracking",
    "dismissed": "Dismiss all of these",
}


def task_group(t: ManualTask) -> str:
    bid = t.request.broker_id
    if bid.startswith("account-"):
        return "accounts"
    if bid.startswith("breach-"):
        return "breaches"
    return {
        TaskKind.confirm_link: "confirm",
        TaskKind.missing_info: "details",
        TaskKind.review_reply: "replies",
        TaskKind.escalate: "escalate",
    }.get(t.kind, "optouts")


def _open_tasks_query(user_id: uuid.UUID):
    return (
        select(ManualTask)
        .where(ManualTask.owner_id == user_id, ManualTask.status == TaskStatus.open)
        .options(
            selectinload(ManualTask.request).selectinload(RemovalRequest.campaign),
            selectinload(ManualTask.request).selectinload(RemovalRequest.tasks),
        )
        .order_by(ManualTask.created_at)
    )


def _split(text: str) -> list[str]:
    return [p.strip() for p in re.split(r"[\n,;]+", text or "") if p.strip()]


def assign_urls(catalog: Catalog, urls: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    """Group listing URLs by the broker whose site they're on."""
    found: dict[str, list[str]] = {}
    unknown: list[str] = []
    for u in urls:
        broker = next((b for b in catalog.brokers if b.owns_url(u)), None)
        if broker:
            found.setdefault(broker.id, []).append(u)
        else:
            unknown.append(u)
    return found, unknown


async def _status_context(svc, user) -> dict:
    return {"mail": await mail_status(svc.s, get_settings(), user.id)}


@router.get("/")
async def index(request: Request, user: User, svc: Service):
    camps = (
        (
            await svc.s.execute(
                select(RemovalCampaign)
                .where(RemovalCampaign.owner_id == user.id)
                .options(selectinload(RemovalCampaign.requests))
                .order_by(RemovalCampaign.created_at.desc())
            )
        )
        .scalars()
        .all()
    )
    by_group: dict[str, list] = {}
    for t in (await svc.s.execute(_open_tasks_query(user.id))).scalars().all():
        prof = svc.profile_of(t.request.campaign)
        vals = prof.values(t.request.broker_id)
        wanted = t.payload.get("fields") or []
        by_group.setdefault(task_group(t), []).append(
            (t, {k: v for k, v in vals.items() if k in wanted})
        )
    task_groups = [
        (key, title, BULK_LABELS.get(bulk) and bulk, BULK_LABELS.get(bulk), by_group[key])
        for key, title, bulk in TASK_GROUPS
        if key in by_group
    ]
    summaries = []
    for c in camps:
        counts: dict[str, int] = {}
        for r in c.requests:
            counts[r.status.value] = counts.get(r.status.value, 0) + 1
        summaries.append((c, counts))
    return render(
        request,
        "removal/index.html",
        user=user,
        campaigns=summaries,
        task_groups=task_groups,
        task_count=sum(len(g[-1]) for g in task_groups),
        **(await _status_context(svc, user)),
    )


PROFILE_FIELDS = (
    "first_name", "middle_name", "last_name", "aliases", "emails", "phones",
    "street", "city", "state", "postal_code", "country", "dob",
)  # fmt: skip


def profile_from_form(form, catalog: Catalog, extra_urls: dict[str, list[str]] | None = None):
    """Build a SubjectProfile from the campaign form. Returns (profile, unmatched URL count)."""
    get = lambda k: str(form.get(k) or "").strip()  # noqa: E731
    urls, unknown = assign_urls(catalog, _split(get("listing_urls")))
    for bid, extra in (extra_urls or {}).items():
        urls[bid] = list(dict.fromkeys(urls.get(bid, []) + extra))
    try:
        profile = SubjectProfile(
            first_name=get("first_name"),
            middle_name=get("middle_name") or None,
            last_name=get("last_name"),
            aliases=_split(get("aliases")),
            emails=_split(get("emails")),
            phones=_split(get("phones")),
            addresses=[
                Address(
                    street=get("street") or None,
                    city=get("city") or None,
                    state=get("state").upper() or None,
                    postal_code=get("postal_code") or None,
                    country=(get("country") or "US").upper(),
                )
            ],
            dob=dt.date.fromisoformat(get("dob")) if get("dob") else None,
            profile_urls=urls,
        )
    except (ValidationError, ValueError) as e:
        raise HTTPException(400, f"Invalid profile: {e}") from e
    if not profile.first_name or not profile.last_name:
        raise HTTPException(400, "First and last name are required")
    return profile, len(unknown)


def _group_ids(form, catalog, profile) -> list[str]:
    """Expand the checked company groups (f*ck_data_brokers list) for where the person lives."""
    place = fdb.place_of(profile)
    ids: list[str] = []
    for group in form.getlist("groups"):
        if str(group) in BROKER_GROUPS:
            ids += [b.id for b in catalog.in_group(str(group), place)]
    return ids


def _place_of_form(p: dict) -> str | None:
    from types import SimpleNamespace

    addr = SimpleNamespace(country=p.get("country") or "US", state=p.get("state") or "")
    return fdb.place_of(SimpleNamespace(current_address=addr))


def _group_counts(catalog, place: str | None = None) -> list[tuple[str, str, int, bool]]:
    return [
        (key, label, len(catalog.in_group(key, place)), checked)
        for key, (label, _, checked) in BROKER_GROUPS.items()
    ]


async def _create_and_start(svc, user, enqueue, name: str, profile, broker_ids: list[str]):
    broker_ids = list(dict.fromkeys(broker_ids))
    if not broker_ids:
        raise HTTPException(400, "Pick at least one broker")
    try:
        camp = await svc.create_campaign(user.id, name or "Removal", profile, broker_ids)
    except KeyError as e:
        raise HTTPException(400, f"Unknown broker {e.args[0]}") from e
    await svc.s.commit()
    await enqueue("run_removal_campaign", str(camp.id))
    return camp


def _redirect(camp, unmatched: int) -> RedirectResponse:
    suffix = f"?unmatched={unmatched}" if unmatched else ""
    return RedirectResponse(f"/removal/campaigns/{camp.id}{suffix}", status_code=303)


@router.get("/new")
async def new_form(request: Request, user: User, svc: Service):
    return render(
        request,
        "removal/new.html",
        user=user,
        brokers=svc.catalog.curated(),
        daily_limit=(await email_limit(svc.s, get_settings(), user.id)).per_day,
        groups=_group_counts(svc.catalog, "us_other"),
        p={"country": "US"},
        action="/removal/new",
        **(await _status_context(svc, user)),
    )


@router.post("/new", dependencies=[Depends(verify_csrf)])
async def create(request: Request, user: User, svc: Service, enqueue: EnqueueDep):
    form = await request.form()
    profile, unmatched = profile_from_form(form, svc.catalog)
    name = str(form.get("name") or "").strip()
    ids = [str(b) for b in form.getlist("brokers")] + _group_ids(form, svc.catalog, profile)
    camp = await _create_and_start(svc, user, enqueue, name, profile, ids)
    return _redirect(camp, unmatched)


async def _scan_plan(svc, user, job_id: uuid.UUID):
    from pts.models import JobStatus, ScanJob

    job = await svc.s.get(ScanJob, job_id)
    if job is None:
        raise HTTPException(404)
    _check_owner(user, job.user_id)
    if job.status != JobStatus.succeeded or not job.result:
        raise HTTPException(409, "The scan hasn't finished")
    return job, build_plan(job.scanner, job.target, job.result, svc.catalog)


@router.get("/from-scan/{job_id}")
async def from_scan_form(job_id: uuid.UUID, request: Request, user: User, svc: Service):
    job, plan = await _scan_plan(svc, user, job_id)
    found = {i.broker_id for i in plan.items if i.kind == "broker"}
    others = [b for b in svc.catalog.curated() if b.id not in found]
    return render(
        request,
        "removal/new.html",
        user=user,
        brokers=others,
        brokers_checked=True,
        daily_limit=(await email_limit(svc.s, get_settings(), user.id)).per_day,
        groups=_group_counts(svc.catalog, _place_of_form(plan.profile)),
        plan=plan,
        job=job,
        p={**plan.profile, "name": f"From scan: {plan.scan_label}"[:200]},
        action=f"/removal/from-scan/{job.id}",
        **(await _status_context(svc, user)),
    )


@router.post("/from-scan/{job_id}", dependencies=[Depends(verify_csrf)])
async def from_scan_create(
    job_id: uuid.UUID, request: Request, user: User, svc: Service, enqueue: EnqueueDep
):
    job, plan = await _scan_plan(svc, user, job_id)
    form = await request.form()
    if not form.get("confirm"):
        raise HTTPException(400, "Confirm you are this person or are authorised to act for them")
    picked = [str(x) for x in form.getlist("items")]
    chosen = [i for i in plan.items if i.broker_id in picked]
    profile, unmatched = profile_from_form(
        form, svc.catalog, {i.broker_id: i.urls for i in chosen if i.urls}
    )
    ids = (
        [i.broker_id for i in chosen]
        + [str(b) for b in form.getlist("brokers")]
        + _group_ids(form, svc.catalog, profile)
    )
    name = str(form.get("name") or "").strip()
    camp = await _create_and_start(svc, user, enqueue, name, profile, ids)
    await audit.record(
        svc.s,
        "removal.campaign_from_scan",
        user_id=user.id,
        target=f"removal_campaign:{camp.id}",
        detail={"scan_job": str(job.id), "from_scan": len(chosen), "total": len(set(ids))},
    )
    return _redirect(camp, unmatched)


@router.get("/campaigns/{campaign_id}")
async def campaign(campaign_id: uuid.UUID, request: Request, user: User, svc: Service):
    camp = await _campaign(svc, user, campaign_id)
    names = {r.broker_id: svc.catalog.get(r.broker_id).name for r in camp.requests}
    return render(
        request,
        "removal/campaign.html",
        user=user,
        campaign=camp,
        names=names,
        unmatched=request.query_params.get("unmatched"),
        **(await _status_context(svc, user)),
    )


@router.post("/campaigns/{campaign_id}/urls", dependencies=[Depends(verify_csrf)])
async def add_urls(
    campaign_id: uuid.UUID,
    user: User,
    svc: Service,
    enqueue: EnqueueDep,
    listing_urls: str = Form(""),
):
    camp = await _campaign(svc, user, campaign_id)
    if camp.owner_id != user.id:
        raise HTTPException(403)
    found, unknown = assign_urls(svc.catalog, _split(listing_urls))
    profile = svc.profile_of(camp)
    for bid, urls in found.items():
        profile.profile_urls[bid] = list(dict.fromkeys(profile.profile_urls.get(bid, []) + urls))
    await svc.update_profile(camp, profile)
    await svc.s.commit()
    await enqueue("run_removal_campaign", str(camp.id))
    suffix = "?unmatched=" + str(len(unknown)) if unknown else ""
    return RedirectResponse(f"/removal/campaigns/{camp.id}{suffix}", status_code=303)


@router.post("/campaigns/{campaign_id}/run", dependencies=[Depends(verify_csrf)])
async def run(campaign_id: uuid.UUID, user: User, svc: Service, enqueue: EnqueueDep):
    camp = await _campaign(svc, user, campaign_id)
    await enqueue("run_removal_campaign", str(camp.id))
    return RedirectResponse(f"/removal/campaigns/{camp.id}", status_code=303)


@router.post("/tasks/bulk", dependencies=[Depends(verify_csrf)])
async def finish_task_group(
    user: User, svc: Service, group: str = Form(...), outcome: str = Form(...)
):
    """Close every open to-do in one group of the list at once."""
    allowed = {key: bulk for key, _, bulk in TASK_GROUPS}
    if not allowed.get(group) or outcome != allowed[group]:
        raise HTTPException(400)
    tasks = (await svc.s.execute(_open_tasks_query(user.id))).scalars().all()
    done = 0
    for t in tasks:
        if task_group(t) == group and t.status is TaskStatus.open:
            await svc.complete_task(t, outcome)
            done += 1
    await audit.record(
        svc.s,
        "removal.tasks_bulk",
        commit=False,
        user_id=user.id,
        detail={"group": group, "outcome": outcome, "count": done},
    )
    await svc.s.commit()
    return RedirectResponse("/removal/", status_code=303)


@router.post("/tasks/{task_id}", dependencies=[Depends(verify_csrf)])
async def finish_task(task_id: uuid.UUID, user: User, svc: Service, outcome: str = Form(...)):
    if outcome not in ("submitted", "completed", "dismissed"):
        raise HTTPException(400)
    q = (
        select(ManualTask)
        .where(ManualTask.id == task_id)
        .options(selectinload(ManualTask.request).selectinload(RemovalRequest.tasks))
    )
    t = (await svc.s.execute(q)).scalar_one_or_none()
    if t is None:
        raise HTTPException(404)
    _check_owner(user, t.owner_id)
    await svc.complete_task(t, outcome)
    await svc.s.commit()
    return RedirectResponse("/removal/", status_code=303)


# ------------------------------------------------------------ email settings
@router.get("/settings")
async def mailbox_settings(request: Request, user: User, svc: Service):
    box = await svc.s.get(RemovalMailbox, user.id)
    flash = request.session.pop("removal_flash", None)
    return render(
        request,
        "removal/settings.html",
        user=user,
        box=box,
        flash=flash,
        limit=await email_limit(svc.s, get_settings(), user.id),
        limit_max=MAX_EMAILS_PER_DAY,
        server_fallback=get_settings().server_mailbox_fallback,
        **(await _status_context(svc, user)),
    )


def _flash(request: Request, kind: str, text: str) -> RedirectResponse:
    request.session["removal_flash"] = {"kind": kind, "text": text}
    return RedirectResponse("/removal/settings", status_code=303)


async def _save_limit(request: Request, user, svc, raw: str) -> RedirectResponse:
    raw = raw.strip()
    try:
        value = int(raw) if raw else None
    except ValueError:
        return _flash(request, "error", "Not saved: the email limit must be a whole number.")
    try:
        limit = await save_email_limit(svc.s, get_settings(), user.id, value)
    except LimitError as e:
        return _flash(request, "error", f"Not saved: {e}.")
    await svc.s.commit()
    await audit.record(
        svc.s, "removal.email_limit_saved", user_id=user.id, detail={"max_emails_per_day": value}
    )
    now = f"up to {limit.per_day} emails a day" if limit.per_day else "no daily limit"
    return _flash(request, "ok", f"Email limit saved: {now}.")


@router.post("/settings", dependencies=[Depends(verify_csrf)])
async def save_settings(request: Request, user: User, svc: Service):
    form = await request.form()
    action = str(form.get("action") or "save")
    if action == "limit":
        return await _save_limit(request, user, svc, str(form.get("max_emails_per_day") or ""))
    box = await svc.s.get(RemovalMailbox, user.id)
    if action == "remove":
        if box:
            await svc.s.delete(box)
            await svc.s.commit()
            await audit.record(svc.s, "removal.mailbox_removed", user_id=user.id)
        return _flash(request, "ok", "Your mailbox was removed.")
    if action == "test":
        if box is None:
            return _flash(request, "error", "Save your mailbox first.")
        result = await run_mailbox_test(svc.s, get_settings(), box)
        ok = result.smtp_ok and result.imap_ok is not False
        return _flash(request, "ok" if ok else "error", result.message)
    data = {k: str(v).strip() for k, v in form.items() if k not in ("csrf", "action")}
    data["bcc_self"] = "bcc_self" in form
    for port in ("smtp_port", "imap_port"):
        if not data.get(port):
            data.pop(port, None)
    try:
        box = await save_mailbox(
            svc.s,
            get_settings(),
            user.id,
            MailboxIn.model_validate(data),
            allow_private=bool(getattr(user, "is_admin", False)),
        )
    except ValidationError as e:
        msgs = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors())
        return _flash(request, "error", f"Not saved: {msgs}")
    except MailboxError as e:
        return _flash(request, "error", f"Not saved: {e}")
    await svc.s.commit()
    await audit.record(svc.s, "removal.mailbox_saved", user_id=user.id, target=box.from_address)
    result = await run_mailbox_test(svc.s, get_settings(), box)
    ok = result.smtp_ok and result.imap_ok is not False
    return _flash(request, "ok" if ok else "error", "Saved. " + result.message)
