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

from .api import EnqueueDep, Service, User, _campaign, _check_owner
from .catalog import Catalog
from .config import get_settings
from .from_scan import build_plan
from .models import ManualTask, RemovalCampaign, RemovalRequest, TaskStatus
from .profile import Address, SubjectProfile

router = APIRouter(include_in_schema=False)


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


def _status_context() -> dict:
    s = get_settings()
    return {
        "dry_run": s.dry_run,
        "smtp_ready": bool(s.from_address and s.smtp_host),
        "imap_ready": bool(s.imap_host),
    }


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
    q = (
        select(ManualTask)
        .where(ManualTask.owner_id == user.id, ManualTask.status == TaskStatus.open)
        .options(selectinload(ManualTask.request).selectinload(RemovalRequest.campaign))
        .order_by(ManualTask.created_at)
    )
    tasks = []
    for t in (await svc.s.execute(q)).scalars().all():
        prof = svc.profile_of(t.request.campaign)
        vals = prof.values(t.request.broker_id)
        wanted = t.payload.get("fields") or []
        tasks.append((t, {k: v for k, v in vals.items() if k in wanted}))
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
        tasks=tasks,
        **_status_context(),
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
        brokers=svc.catalog.brokers,
        p={"country": "US"},
        action="/removal/new",
        **_status_context(),
    )


@router.post("/new", dependencies=[Depends(verify_csrf)])
async def create(request: Request, user: User, svc: Service, enqueue: EnqueueDep):
    form = await request.form()
    profile, unmatched = profile_from_form(form, svc.catalog)
    name = str(form.get("name") or "").strip()
    camp = await _create_and_start(
        svc, user, enqueue, name, profile, [str(b) for b in form.getlist("brokers")]
    )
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
    others = [b for b in svc.catalog.brokers if b.id not in found]
    return render(
        request,
        "removal/new.html",
        user=user,
        brokers=others,
        brokers_checked=True,
        plan=plan,
        job=job,
        p={**plan.profile, "name": f"From scan: {plan.scan_label}"[:200]},
        action=f"/removal/from-scan/{job.id}",
        **_status_context(),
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
    ids = [i.broker_id for i in chosen] + [str(b) for b in form.getlist("brokers")]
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
        **_status_context(),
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
