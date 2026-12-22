"""JSON API, mounted by the core app at /removal (see FEATURE_ROUTERS)."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from pts import audit
from pts.auth.deps import current_user
from pts.db import get_session

from . import fdb
from .catalog import BROKER_GROUPS, Catalog, get_catalog
from .config import get_settings
from .limits import MAX_EMAILS_PER_DAY, LimitError, email_limit, save_email_limit
from .mailbox import MailboxError, MailboxIn, MailboxOut, run_mailbox_test, save_mailbox
from .models import ManualTask, RemovalCampaign, RemovalMailbox, RemovalRequest, TaskStatus
from .profile import SubjectProfile
from .service import RemovalService

router = APIRouter(tags=["removal"])

Session = Annotated[AsyncSession, Depends(get_session)]
User = Annotated[Any, Depends(current_user)]
Enqueue = Callable[..., Awaitable[None]]


def get_enqueue() -> Enqueue:
    """Queue a job by name on arq (runs in-process in local mode)."""
    from pts.jobs import enqueue

    return enqueue


def get_service(session: Session) -> RemovalService:
    return RemovalService(session, get_settings(), get_catalog())


Service = Annotated[RemovalService, Depends(get_service)]
EnqueueDep = Annotated[Enqueue, Depends(get_enqueue)]


def _is_admin(user) -> bool:
    return bool(getattr(user, "is_admin", False) or getattr(user, "role", None) == "admin")


def _check_owner(user, owner_id: uuid.UUID) -> None:
    if owner_id != user.id and not _is_admin(user):
        raise HTTPException(404)


# ---------------------------------------------------------------- schemas
class MethodOut(BaseModel):
    type: str
    url: str | None
    email: str | None
    required_fields: list[str]
    automatable: bool
    captcha: bool
    id_verification: bool
    email_confirmation: bool


class BrokerOut(BaseModel):
    id: str
    name: str
    url: str
    category: str
    regions: list[str]
    covers: list[str]
    methods: list[MethodOut]
    notes: str | None
    last_verified: str | None


class CampaignIn(BaseModel):
    name: str = Field(max_length=200)
    profile: SubjectProfile
    # Default: curated brokers plus the data broker group for where the person lives.
    broker_ids: list[str] | None = None
    # Upstream company groups to add: data_brokers, platforms, telecom.
    groups: list[str] = Field(default_factory=list)
    start: bool = True


class RequestOut(BaseModel):
    id: uuid.UUID
    broker_id: str
    broker_name: str
    ref: str
    status: str
    status_reason: str | None
    method_type: str | None
    law: str | None
    to_address: str | None
    sent_at: Any
    deadline_at: Any
    next_followup_at: Any
    followup_count: int
    open_tasks: int


class CampaignOut(BaseModel):
    id: uuid.UUID
    name: str
    created_at: Any
    counts: dict[str, int]
    requests: list[RequestOut] | None = None


class EventOut(BaseModel):
    at: Any
    kind: str
    detail: dict


class RequestDetail(RequestOut):
    subject: str | None
    body: str | None
    events: list[EventOut]


class TaskOut(BaseModel):
    id: uuid.UUID
    request_id: uuid.UUID
    broker_id: str
    kind: str
    status: str
    title: str
    instructions: str
    url: str | None
    values: dict[str, str]  # profile values to paste into the broker's form
    created_at: Any


class TaskDone(BaseModel):
    outcome: Literal["submitted", "completed", "dismissed"]


def _req_out(r: RemovalRequest, catalog: Catalog) -> dict:
    try:
        name = catalog.get(r.broker_id).name
    except KeyError:
        name = r.broker_id
    return {
        **{
            k: getattr(r, k)
            for k in (
                "id",
                "broker_id",
                "ref",
                "status_reason",
                "method_type",
                "law",
                "to_address",
                "sent_at",
                "deadline_at",
                "next_followup_at",
                "followup_count",
            )
        },
        "status": r.status.value,
        "broker_name": name,
        "open_tasks": sum(t.status is TaskStatus.open for t in r.tasks),
    }


def _camp_out(c: RemovalCampaign, catalog: Catalog, with_requests: bool) -> CampaignOut:
    counts: dict[str, int] = {}
    for r in c.requests:
        counts[r.status.value] = counts.get(r.status.value, 0) + 1
    return CampaignOut(
        id=c.id,
        name=c.name,
        created_at=c.created_at,
        counts=counts,
        requests=[RequestOut(**_req_out(r, catalog)) for r in c.requests]
        if with_requests
        else None,
    )


async def _campaign(svc: RemovalService, user, campaign_id: uuid.UUID) -> RemovalCampaign:
    try:
        camp = await svc.load_campaign(campaign_id)
    except Exception as e:  # NoResultFound
        raise HTTPException(404) from e
    _check_owner(user, camp.owner_id)
    return camp


# ----------------------------------------------------------------- routes
@router.get("/api/brokers", response_model=list[BrokerOut])
async def list_brokers(user: User):
    cat = get_catalog()
    return [
        BrokerOut(
            id=b.id,
            name=b.name,
            url=str(b.url),
            category=b.category,
            regions=b.regions,
            covers=b.covers,
            notes=b.notes,
            last_verified=b.last_verified,
            methods=[
                MethodOut(
                    type=m.type.value,
                    url=str(m.url) if m.url else None,
                    email=m.email,
                    required_fields=[f.value for f in m.required_fields],
                    automatable=m.automatable,
                    captcha=m.captcha,
                    id_verification=m.id_verification,
                    email_confirmation=m.email_confirmation,
                )
                for m in b.methods
            ],
        )
        for b in cat.brokers
    ]


@router.get("/api/status")
async def status(user: User, svc: Service):
    from .mailbox import mail_status

    return await mail_status(svc.s, get_settings(), user.id)


@router.get("/api/mailbox", response_model=MailboxOut | None)
async def get_mailbox(user: User, svc: Service):
    box = await svc.s.get(RemovalMailbox, user.id)
    return MailboxOut.of(box) if box else None


@router.put("/api/mailbox", response_model=MailboxOut)
async def put_mailbox(body: MailboxIn, user: User, svc: Service):
    try:
        box = await save_mailbox(
            svc.s, get_settings(), user.id, body, allow_private=_is_admin(user)
        )
    except MailboxError as e:
        raise HTTPException(422, str(e)) from e
    await svc.s.commit()
    await audit.record(svc.s, "removal.mailbox_saved", user_id=user.id, target=box.from_address)
    return MailboxOut.of(box)


@router.delete("/api/mailbox", status_code=204)
async def delete_mailbox(user: User, svc: Service):
    box = await svc.s.get(RemovalMailbox, user.id)
    if box:
        await svc.s.delete(box)
        await svc.s.commit()
        await audit.record(svc.s, "removal.mailbox_removed", user_id=user.id)


@router.post("/api/mailbox/test")
async def test_mailbox_route(user: User, svc: Service):
    box = await svc.s.get(RemovalMailbox, user.id)
    if box is None:
        raise HTTPException(404, "No mailbox set up")
    result = await run_mailbox_test(svc.s, get_settings(), box)
    return {"smtp_ok": result.smtp_ok, "imap_ok": result.imap_ok, "message": result.message}


class EmailLimitIn(BaseModel):
    # null follows the server default, 0 is no limit
    max_emails_per_day: int | None = Field(ge=0, le=MAX_EMAILS_PER_DAY)


class EmailLimitOut(BaseModel):
    max_emails_per_day: int  # what applies now
    chosen: int | None
    server_default: int


@router.get("/api/email-limit", response_model=EmailLimitOut)
async def get_email_limit(user: User, svc: Service):
    lim = await email_limit(svc.s, get_settings(), user.id)
    return EmailLimitOut(
        max_emails_per_day=lim.per_day, chosen=lim.chosen, server_default=lim.default
    )


@router.put("/api/email-limit", response_model=EmailLimitOut)
async def put_email_limit(body: EmailLimitIn, user: User, svc: Service):
    try:
        lim = await save_email_limit(svc.s, get_settings(), user.id, body.max_emails_per_day)
    except LimitError as e:
        raise HTTPException(422, str(e)) from e
    await svc.s.commit()
    await audit.record(
        svc.s,
        "removal.email_limit_saved",
        user_id=user.id,
        detail={"max_emails_per_day": body.max_emails_per_day},
    )
    return EmailLimitOut(
        max_emails_per_day=lim.per_day, chosen=lim.chosen, server_default=lim.default
    )


@router.post("/api/campaigns", response_model=CampaignOut, status_code=201)
async def create_campaign(body: CampaignIn, user: User, svc: Service, enqueue: EnqueueDep):
    try:
        ids = list(body.broker_ids or [])
        place = fdb.place_of(body.profile)
        for group in body.groups:
            if group not in BROKER_GROUPS:
                raise HTTPException(422, f"Unknown group {group}")
            ids += [b.id for b in svc.catalog.in_group(group, place)]
        if body.groups and not body.broker_ids:
            ids = svc.default_broker_ids(body.profile) + ids
        camp = await svc.create_campaign(user.id, body.name, body.profile, ids or None)
    except KeyError as e:
        raise HTTPException(422, f"unknown broker {e.args[0]}") from e
    await svc.s.commit()
    if body.start:
        await enqueue("run_removal_campaign", str(camp.id))
    camp = await svc.load_campaign(camp.id)
    return _camp_out(camp, svc.catalog, True)


@router.get("/api/campaigns", response_model=list[CampaignOut])
async def list_campaigns(user: User, svc: Service):
    q = select(RemovalCampaign).options(
        selectinload(RemovalCampaign.requests).selectinload(RemovalRequest.tasks)
    )
    if not _is_admin(user):
        q = q.where(RemovalCampaign.owner_id == user.id)
    rows = (await svc.s.execute(q.order_by(RemovalCampaign.created_at.desc()))).scalars().all()
    return [_camp_out(c, svc.catalog, False) for c in rows]


@router.get("/api/campaigns/{campaign_id}", response_model=CampaignOut)
async def get_campaign(campaign_id: uuid.UUID, user: User, svc: Service):
    return _camp_out(await _campaign(svc, user, campaign_id), svc.catalog, True)


@router.get("/api/campaigns/{campaign_id}/profile", response_model=SubjectProfile)
async def get_profile(campaign_id: uuid.UUID, user: User, svc: Service):
    camp = await _campaign(svc, user, campaign_id)
    if camp.owner_id != user.id:  # admins can see campaigns, not the person's PII
        raise HTTPException(403)
    return svc.profile_of(camp)


@router.put("/api/campaigns/{campaign_id}/profile", status_code=204)
async def update_profile(
    campaign_id: uuid.UUID, profile: SubjectProfile, user: User, svc: Service, enqueue: EnqueueDep
):
    camp = await _campaign(svc, user, campaign_id)
    if camp.owner_id != user.id:
        raise HTTPException(403)
    await svc.update_profile(camp, profile)
    await svc.s.commit()
    await enqueue("run_removal_campaign", str(camp.id))


@router.post("/api/campaigns/{campaign_id}/run", status_code=202)
async def run_campaign(campaign_id: uuid.UUID, user: User, svc: Service, enqueue: EnqueueDep):
    camp = await _campaign(svc, user, campaign_id)
    await enqueue("run_removal_campaign", str(camp.id))
    return {"queued": True}


@router.delete("/api/campaigns/{campaign_id}", status_code=204)
async def delete_campaign(campaign_id: uuid.UUID, user: User, svc: Service):
    camp = await _campaign(svc, user, campaign_id)
    await svc.s.delete(camp)
    await svc.s.commit()


async def _request(svc: RemovalService, user, request_id: uuid.UUID) -> RemovalRequest:
    q = (
        select(RemovalRequest)
        .where(RemovalRequest.id == request_id)
        .options(
            selectinload(RemovalRequest.campaign),
            selectinload(RemovalRequest.events),
            selectinload(RemovalRequest.tasks),
        )
    )
    req = (await svc.s.execute(q)).scalar_one_or_none()
    if req is None:
        raise HTTPException(404)
    _check_owner(user, req.campaign.owner_id)
    return req


@router.get("/api/requests/{request_id}", response_model=RequestDetail)
async def get_request(request_id: uuid.UUID, user: User, svc: Service):
    r = await _request(svc, user, request_id)
    return RequestDetail(
        **_req_out(r, svc.catalog),
        subject=r.subject,
        body=r.body,
        events=[EventOut(at=e.at, kind=e.kind, detail=e.detail) for e in r.events],
    )


@router.post("/api/requests/{request_id}/retry", status_code=202)
async def retry_request(request_id: uuid.UUID, user: User, svc: Service, enqueue: EnqueueDep):
    from .letters import new_ref
    from .models import RequestStatus

    r = await _request(svc, user, request_id)
    if r.status in (RequestStatus.sent, RequestStatus.awaiting_confirmation):
        raise HTTPException(409, "request is in progress")
    r.status, r.ref, r.followup_count = RequestStatus.pending, new_ref(), 0
    await svc.s.commit()
    await enqueue("run_removal_campaign", str(r.campaign_id))
    return {"queued": True}


@router.get("/api/tasks", response_model=list[TaskOut])
async def list_tasks(user: User, svc: Service, status: TaskStatus | None = TaskStatus.open):
    q = (
        select(ManualTask)
        .where(ManualTask.owner_id == user.id)
        .options(selectinload(ManualTask.request).selectinload(RemovalRequest.campaign))
        .order_by(ManualTask.created_at)
    )
    if status:
        q = q.where(ManualTask.status == status)
    out = []
    profiles: dict[uuid.UUID, SubjectProfile] = {}
    for t in (await svc.s.execute(q)).scalars().all():
        camp = t.request.campaign
        if camp.id not in profiles:
            profiles[camp.id] = svc.profile_of(camp)
        vals = profiles[camp.id].values(t.request.broker_id)
        wanted = t.payload.get("fields") or []
        out.append(
            TaskOut(
                id=t.id,
                request_id=t.request_id,
                broker_id=t.request.broker_id,
                kind=t.kind.value,
                status=t.status.value,
                title=t.title,
                instructions=t.instructions,
                url=t.url,
                values={k: v for k, v in vals.items() if k in wanted},
                created_at=t.created_at,
            )
        )
    return out


@router.post("/api/tasks/{task_id}", status_code=204)
async def finish_task(task_id: uuid.UUID, body: TaskDone, user: User, svc: Service):
    q = (
        select(ManualTask)
        .where(ManualTask.id == task_id)
        .options(selectinload(ManualTask.request).selectinload(RemovalRequest.tasks))
    )
    t = (await svc.s.execute(q)).scalar_one_or_none()
    if t is None or t.owner_id != user.id:
        raise HTTPException(404)
    await svc.complete_task(t, body.outcome)
    await svc.s.commit()


# HTML pages share this router (mounted at /removal).
from .pages import router as _pages  # noqa: E402

router.include_router(_pages)
