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

from pts.auth.csrf import verify_csrf
from pts.web.templating import render

from .api import EnqueueDep, Service, User, _campaign, _check_owner
from .catalog import Catalog
from .config import get_settings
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


@router.get("/new")
async def new_form(request: Request, user: User, svc: Service):
    return render(
        request, "removal/new.html", user=user, brokers=svc.catalog.brokers, **_status_context()
    )


@router.post("/new", dependencies=[Depends(verify_csrf)])
async def create(
    request: Request,
    user: User,
    svc: Service,
    enqueue: EnqueueDep,
    name: str = Form("My removal requests"),
    first_name: str = Form(...),
    middle_name: str = Form(""),
    last_name: str = Form(...),
    aliases: str = Form(""),
    emails: str = Form(...),
    phones: str = Form(""),
    street: str = Form(""),
    city: str = Form(""),
    state: str = Form(""),
    postal_code: str = Form(""),
    country: str = Form("US"),
    dob: str = Form(""),
    listing_urls: str = Form(""),
    brokers: list[str] = Form([]),
):
    urls, unknown = assign_urls(svc.catalog, _split(listing_urls))
    try:
        profile = SubjectProfile(
            first_name=first_name.strip(),
            middle_name=middle_name.strip() or None,
            last_name=last_name.strip(),
            aliases=_split(aliases),
            emails=_split(emails),
            phones=_split(phones),
            addresses=[
                Address(
                    street=street.strip() or None,
                    city=city.strip() or None,
                    state=state.strip().upper() or None,
                    postal_code=postal_code.strip() or None,
                    country=(country.strip() or "US").upper(),
                )
            ],
            dob=dt.date.fromisoformat(dob) if dob else None,
            profile_urls=urls,
        )
    except (ValidationError, ValueError) as e:
        raise HTTPException(400, f"Invalid profile: {e}") from e
    if not brokers:
        raise HTTPException(400, "Pick at least one broker")
    try:
        camp = await svc.create_campaign(user.id, name.strip() or "Removal", profile, brokers)
    except KeyError as e:
        raise HTTPException(400, f"Unknown broker {e.args[0]}") from e
    await svc.s.commit()
    await enqueue("run_removal_campaign", str(camp.id))
    suffix = "?unmatched=" + str(len(unknown)) if unknown else ""
    return RedirectResponse(f"/removal/campaigns/{camp.id}{suffix}", status_code=303)


@router.get("/campaigns/{campaign_id}")
async def campaign(campaign_id: uuid.UUID, request: Request, user: User, svc: Service):
    camp = await _campaign(svc, user, campaign_id)
    names = {b.id: b.name for b in svc.catalog.brokers}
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
