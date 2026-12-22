"""HTML pages and report downloads for team workspaces, under /teams."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts import audit, reports
from pts.auth.csrf import verify_csrf
from pts.auth.deps import current_user
from pts.db import get_session
from pts.models import JobStatus, User
from pts.scanners.base import ScanResult
from pts.web.templating import render

from . import service
from .models import WorkspaceRole, WorkspaceSubject
from .reporting import REPORT_FORMATS, workspace_report

router = APIRouter(include_in_schema=False)

Session = Annotated[AsyncSession, Depends(get_session)]
CurrentUser = Annotated[User, Depends(current_user)]
CSRF = [Depends(verify_csrf)]

# Scanner used for "Scan" on a person: their identifiers go in one "Scan everything" run.
SUBJECT_SCANNER = "everything"


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _back(ws_id: uuid.UUID, anchor: str = "") -> RedirectResponse:
    return RedirectResponse(f"/teams/{ws_id}{'#' + anchor if anchor else ''}", status_code=303)


def _counts(result: dict | None) -> dict[str, int] | None:
    if not result:
        return None
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in result.get("findings", []):
        if f.get("category") != "summary" and f.get("severity") in counts:
            counts[f["severity"]] += 1
    counts["total"] = sum(counts.values())
    return counts


async def run_subject_scan(
    session: AsyncSession, user: User, ws, subject: WorkspaceSubject, ip: str
) -> uuid.UUID:
    from pts.web.routes import create_scan_job

    purpose = f'{ws.purpose} (team workspace "{ws.name}", person: {subject.name})'
    job = await create_scan_job(
        session,
        user,
        SUBJECT_SCANNER,
        subject.identifiers,
        purpose,
        {"workspace_id": str(ws.id)},
        ip=ip,
    )
    await service.link_scan(session, user, ws.id, job.id, subject.id)
    await session.commit()
    return job.id


# ----------------------------------------------------------------- list and create
@router.get("/")
async def index(request: Request, user: CurrentUser, session: Session):
    workspaces = await service.list_for(session, user)
    return render(request, "teams/index.html", user=user, workspaces=workspaces)


@router.post("/", dependencies=CSRF)
async def create(
    request: Request,
    user: CurrentUser,
    session: Session,
    name: str = Form(""),
    purpose: str = Form(""),
):
    ws = await service.create(session, user, name, purpose)
    await audit.record(
        session,
        "workspace.create",
        user_id=user.id,
        target=ws.name,
        purpose=ws.purpose,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return _back(ws.id)


# ----------------------------------------------------------------- one workspace
@router.get("/{ws_id}")
async def workspace(request: Request, ws_id: uuid.UUID, user: CurrentUser, session: Session):
    ws, role = await service.load(session, user, ws_id, WorkspaceRole.viewer)
    subjects = (
        await session.scalars(
            select(WorkspaceSubject)
            .where(WorkspaceSubject.workspace_id == ws.id)
            .order_by(WorkspaceSubject.name)
        )
    ).all()
    linked = await service.scans(session, ws.id)
    latest: dict[uuid.UUID, object] = {}
    for job, link, _ in linked:  # newest first
        if link.subject_id and link.subject_id not in latest:
            latest[link.subject_id] = job
    people = [
        (s, latest.get(s.id), _counts(getattr(latest.get(s.id), "result", None))) for s in subjects
    ]
    names = {s.id: s.name for s in subjects}
    my_scans = []
    if role.rank >= WorkspaceRole.editor.rank:
        from pts.web.routes import visible_jobs

        linked_ids = {j.id for j, _, _ in linked}
        my_scans = [
            j
            for j in (await session.scalars(visible_jobs(user).limit(50))).all()
            if j.id not in linked_ids
        ]
    members = await service.members(session, ws.id) if role == WorkspaceRole.owner else []
    running = any(j.status in (JobStatus.queued, JobStatus.running) for j, _, _ in linked)
    return render(
        request,
        "teams/workspace.html",
        user=user,
        ws=ws,
        role=role,
        can_edit=role.rank >= WorkspaceRole.editor.rank,
        is_owner=role == WorkspaceRole.owner,
        people=people,
        scans=[
            (j, link, email, names.get(link.subject_id), _counts(j.result))
            for j, link, email in linked
        ],
        my_scans=my_scans,
        members=members,
        roles=list(WorkspaceRole),
        running=running,
        formats=REPORT_FORMATS,
    )


@router.post("/{ws_id}/settings", dependencies=CSRF)
async def update_workspace(
    request: Request,
    ws_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
    name: str = Form(""),
    purpose: str = Form(""),
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.owner)
    if not name.strip() or not purpose.strip():
        raise HTTPException(400, "The workspace needs a name and a purpose")
    ws.name, ws.purpose = name.strip()[:200], purpose.strip()
    await audit.record(
        session,
        "workspace.update",
        user_id=user.id,
        target=ws.name,
        purpose=ws.purpose,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return _back(ws.id, "settings")


@router.post("/{ws_id}/delete", dependencies=CSRF)
async def delete_workspace(
    request: Request,
    ws_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
    confirm: str = Form(""),
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.owner)
    if confirm.strip() != ws.name:
        raise HTTPException(400, "Type the workspace name to confirm")
    name = ws.name
    await service.delete_workspace(session, ws)
    await audit.record(
        session,
        "workspace.delete",
        user_id=user.id,
        target=name,
        ip=_ip(request),
        detail={"workspace_id": str(ws_id)},
    )
    return RedirectResponse("/teams/", status_code=303)


# ----------------------------------------------------------------- members
@router.post("/{ws_id}/members", dependencies=CSRF)
async def set_member(
    request: Request,
    ws_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
    email: str = Form(""),
    role: WorkspaceRole = Form(WorkspaceRole.viewer),
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.owner)
    member = await service.set_member(session, user, ws.id, email, role)
    await audit.record(
        session,
        "workspace.member",
        user_id=user.id,
        target=member.email,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id), "role": member.role.value},
    )
    return _back(ws.id, "members")


@router.post("/{ws_id}/members/{member_id}/delete", dependencies=CSRF)
async def remove_member(
    request: Request, ws_id: uuid.UUID, member_id: int, user: CurrentUser, session: Session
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
    return _back(ws.id, "members")


# ----------------------------------------------------------------- people
@router.post("/{ws_id}/subjects", dependencies=CSRF)
async def add_subject(
    request: Request,
    ws_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
    name: str = Form(""),
    identifiers: str = Form(""),
    notes: str = Form(""),
    consent: bool = Form(False),
    consent_note: str = Form(""),
    scan_now: bool = Form(False),
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    subject = await service.add_subject(
        session, user, ws.id, name, identifiers, consent, consent_note, notes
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
    if scan_now:
        await run_subject_scan(session, user, ws, subject, _ip(request))
    return _back(ws.id, "people")


@router.post("/{ws_id}/subjects/{subject_id}/scan", dependencies=CSRF)
async def scan_subject(
    request: Request,
    ws_id: uuid.UUID,
    subject_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    subject = await service.get_subject(session, ws.id, subject_id)
    await run_subject_scan(session, user, ws, subject, _ip(request))
    return _back(ws.id, "people")


@router.post("/{ws_id}/scan-all", dependencies=CSRF)
async def scan_all(request: Request, ws_id: uuid.UUID, user: CurrentUser, session: Session):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    subjects = (
        await session.scalars(
            select(WorkspaceSubject).where(WorkspaceSubject.workspace_id == ws.id)
        )
    ).all()
    for subject in subjects:
        await run_subject_scan(session, user, ws, subject, _ip(request))
    return _back(ws.id, "people")


@router.post("/{ws_id}/subjects/{subject_id}/delete", dependencies=CSRF)
async def delete_subject(
    request: Request,
    ws_id: uuid.UUID,
    subject_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    subject = await service.get_subject(session, ws.id, subject_id)
    name = subject.name
    await service.remove_subject(session, subject)
    await audit.record(
        session,
        "workspace.subject.remove",
        user_id=user.id,
        target=name,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return _back(ws.id, "people")


# ----------------------------------------------------------------- shared scans
@router.post("/{ws_id}/scans", dependencies=CSRF)
async def attach_scan(
    request: Request,
    ws_id: uuid.UUID,
    user: CurrentUser,
    session: Session,
    job_id: uuid.UUID = Form(...),
    subject_id: str = Form(""),
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    sid = uuid.UUID(subject_id) if subject_id else None
    await service.link_scan(session, user, ws.id, job_id, sid)
    await audit.record(
        session,
        "workspace.scan.share",
        user_id=user.id,
        target=str(job_id),
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return _back(ws.id, "scans")


@router.post("/{ws_id}/scans/{job_id}/unlink", dependencies=CSRF)
async def unlink_scan(
    request: Request, ws_id: uuid.UUID, job_id: uuid.UUID, user: CurrentUser, session: Session
):
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.editor)
    await service.unlink_scan(session, ws.id, job_id)
    await audit.record(
        session,
        "workspace.scan.unshare",
        user_id=user.id,
        target=str(job_id),
        ip=_ip(request),
        detail={"workspace_id": str(ws.id)},
    )
    return _back(ws.id, "scans")


@router.get("/{ws_id}/scans/{job_id}")
async def shared_scan(
    request: Request, ws_id: uuid.UUID, job_id: uuid.UUID, user: CurrentUser, session: Session
):
    ws, role = await service.load(session, user, ws_id, WorkspaceRole.viewer)
    job, link = await service.linked_job(session, ws.id, job_id)
    subject = await session.get(WorkspaceSubject, link.subject_id) if link.subject_id else None
    runner = await session.get(User, job.user_id)
    return render(
        request,
        "teams/scan.html",
        user=user,
        ws=ws,
        job=job,
        subject=subject,
        runner=runner,
        formats=REPORT_FORMATS,
    )


@router.get("/{ws_id}/scans/{job_id}/report.{fmt}")
async def shared_scan_report(
    request: Request,
    ws_id: uuid.UUID,
    job_id: uuid.UUID,
    fmt: str,
    user: CurrentUser,
    session: Session,
):
    if fmt not in REPORT_FORMATS:
        raise HTTPException(404, "Unknown report format")
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.viewer)
    job, _ = await service.linked_job(session, ws.id, job_id)
    if not job.result:
        raise HTTPException(409, "This scan has no results yet")
    result = ScanResult.model_validate(job.result)
    if fmt == "pdf":
        from pts.reports_pdf import MEDIA_TYPE, scan_pdf

        body, media_type = scan_pdf(result), MEDIA_TYPE
    else:
        body, media_type = reports.export(result, fmt)
    await audit.record(
        session,
        "workspace.report",
        user_id=user.id,
        target=str(job.id),
        ip=_ip(request),
        detail={"workspace_id": str(ws.id), "format": fmt},
    )
    return _download(body, media_type, f"pts-{job.scanner}-{str(job.id)[:8]}.{fmt}")


# ----------------------------------------------------------------- audit report
@router.get("/{ws_id}/report.{fmt}")
async def audit_report(
    request: Request,
    ws_id: uuid.UUID,
    fmt: str,
    user: CurrentUser,
    session: Session,
    history: bool = False,
):
    if fmt not in REPORT_FORMATS:
        raise HTTPException(404, "Unknown report format")
    ws, _ = await service.load(session, user, ws_id, WorkspaceRole.viewer)
    body, media_type = await workspace_report(session, ws, user, fmt, latest_only=not history)
    await audit.record(
        session,
        "workspace.report",
        user_id=user.id,
        target=ws.name,
        purpose=ws.purpose,
        ip=_ip(request),
        detail={"workspace_id": str(ws.id), "format": fmt, "history": history},
    )
    slug = "".join(c if c.isalnum() else "-" for c in ws.name.lower()).strip("-")[:40] or "team"
    return _download(body, media_type, f"pts-audit-{slug}.{fmt}")


def _download(body: str | bytes, media_type: str, filename: str) -> Response:
    return Response(
        body,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
        },
    )
