"""JSON API for team workspaces, mounted by the core app at /teams (see FEATURE_ROUTERS).

Reports download from the same URLs as the web UI: /teams/{id}/report.{pdf,html,csv,json}.
"""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import audit
from pts.auth.deps import current_user
from pts.db import get_session
from pts.models import User

from . import service
from .models import Workspace, WorkspaceRole, WorkspaceSubject

router = APIRouter(tags=["teams"])

Session = Annotated[AsyncSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]


class WorkspaceIn(BaseModel):
    name: str
    purpose: str


class MemberIn(BaseModel):
    email: str
    role: WorkspaceRole = WorkspaceRole.viewer


class SubjectIn(BaseModel):
    name: str
    identifiers: str
    consent: bool
    consent_note: str = ""
    notes: str = ""
    scan_now: bool = False


class ShareIn(BaseModel):
    job_id: uuid.UUID
    subject_id: uuid.UUID | None = None


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _ws_json(ws: Workspace, role: WorkspaceRole) -> dict:
    return {
        "id": str(ws.id),
        "name": ws.name,
        "purpose": ws.purpose,
        "role": role.value,
        "created_at": ws.created_at.isoformat(),
    }


def _subject_json(s: WorkspaceSubject) -> dict:
    return {
        "id": str(s.id),
        "name": s.name,
        "identifiers": [x for x in s.identifiers.splitlines() if x.strip()],
        "notes": s.notes,
        "consent_note": s.consent_note,
        "consent_at": s.consent_at.isoformat() if s.consent_at else None,
    }


@router.get("/api/workspaces")
async def list_workspaces(user: CurrentUser, session: Session):
    return [_ws_json(w, r) for w, r in await service.list_for(session, user)]


@router.post("/api/workspaces", status_code=201)
async def create_workspace(
    body: WorkspaceIn, request: Request, user: CurrentUser, session: Session
):
    ws = await service.create(session, user, body.name, body.purpose)
    await audit.record(
        session,
        "workspace.create",
        user_id=user.id,
        target=ws.name,
        purpose=ws.purpose,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return _ws_json(ws, WorkspaceRole.owner)


@router.get("/api/workspaces/{ws_id}")
async def get_workspace(ws_id: uuid.UUID, user: CurrentUser, session: Session):
    ws, role = await service.load(session, user, ws_id, WorkspaceRole.viewer)
    subjects = (
        await session.scalars(
            select(WorkspaceSubject)
            .where(WorkspaceSubject.workspace_id == ws.id)
            .order_by(WorkspaceSubject.name)
        )
    ).all()
    out = _ws_json(ws, role)
    out["people"] = [_subject_json(s) for s in subjects]
    out["scans"] = [
        {
            "id": str(job.id),
            "scanner": job.scanner,
            "target": job.target,
            "status": job.status.value,
            "subject_id": str(link.subject_id) if link.subject_id else None,
            "run_by": email,
            "created_at": job.created_at.isoformat(),
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "result": job.result,
        }
        for job, link, email in await service.scans(session, ws.id)
    ]
    if role == WorkspaceRole.owner:
        out["members"] = [
            {"id": m.id, "email": m.email, "role": m.role.value, "signed_up": u is not None}
            for m, u in await service.members(session, ws.id)
        ]
    return out


@router.post("/api/workspaces/{ws_id}/members", status_code=201)
async def set_member(
    ws_id: uuid.UUID, body: MemberIn, request: Request, user: CurrentUser, session: Session
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.owner)
    member = await service.set_member(session, user, ws.id, body.email, body.role)
    await audit.record(
        session,
        "workspace.member",
        user_id=user.id,
        target=member.email,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id), "role": member.role.value},
    )
    return {"id": member.id, "email": member.email, "role": member.role.value}


@router.delete("/api/workspaces/{ws_id}/members/{member_id}", status_code=204)
async def remove_member(
    ws_id: uuid.UUID, member_id: int, request: Request, user: CurrentUser, session: Session
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.owner)
    email = await service.remove_member(session, ws.id, member_id)
    await audit.record(
        session,
        "workspace.member.remove",
        user_id=user.id,
        target=email,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )


@router.post("/api/workspaces/{ws_id}/people", status_code=201)
async def add_person(
    ws_id: uuid.UUID, body: SubjectIn, request: Request, user: CurrentUser, session: Session
):
    from .pages import run_subject_scan

    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    subject = await service.add_subject(
        session,
        user,
        ws.id,
        body.name,
        body.identifiers,
        body.consent,
        body.consent_note,
        body.notes,
    )
    await audit.record(
        session,
        "workspace.subject.add",
        user_id=user.id,
        target=subject.name,
        purpose=subject.consent_note,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id), "subject_id": str(subject.id)},
    )
    out = _subject_json(subject)
    if body.scan_now:
        out["scan_id"] = str(await run_subject_scan(session, user, ws, subject, _ip(request)))
    return out


@router.post("/api/workspaces/{ws_id}/people/{subject_id}/scan", status_code=201)
async def scan_person(
    ws_id: uuid.UUID, subject_id: uuid.UUID, request: Request, user: CurrentUser, session: Session
):
    from .pages import run_subject_scan

    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    subject = await service.get_subject(session, ws.id, subject_id)
    return {"scan_id": str(await run_subject_scan(session, user, ws, subject, _ip(request)))}


@router.post("/api/workspaces/{ws_id}/scans", status_code=201)
async def share_scan(
    ws_id: uuid.UUID, body: ShareIn, request: Request, user: CurrentUser, session: Session
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    await service.link_scan(session, user, ws.id, body.job_id, body.subject_id)
    await audit.record(
        session,
        "workspace.scan.share",
        user_id=user.id,
        target=str(body.job_id),
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return {"job_id": str(body.job_id), "subject_id": str(body.subject_id or "") or None}


# HTML pages share this router (mounted at /teams), after the API so /api/... matches first.
from .pages import router as _pages  # noqa: E402

router.include_router(_pages)
