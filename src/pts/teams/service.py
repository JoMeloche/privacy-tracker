"""Workspace access rules and queries shared by the HTML pages and the JSON API."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime

from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.models import JobStatus, ScanJob, User
from pts.scanners.base import ScanResult

from .models import Workspace, WorkspaceMember, WorkspaceRole, WorkspaceScan, WorkspaceSubject

MAX_SUBJECTS = 500


def norm_email(email: str) -> str:
    return email.strip().lower()


async def role_in(session: AsyncSession, user: User, ws_id: uuid.UUID) -> WorkspaceRole | None:
    """The user's role in a workspace. Site admins are owners of every workspace."""
    if user.is_admin:
        return WorkspaceRole.owner
    return await session.scalar(
        select(WorkspaceMember.role).where(
            WorkspaceMember.workspace_id == ws_id,
            WorkspaceMember.email == norm_email(user.email),
        )
    )


async def load(
    session: AsyncSession, user: User, ws_id: uuid.UUID, need: WorkspaceRole
) -> tuple[Workspace, WorkspaceRole]:
    """Return the workspace and the user's role, or 404 (not a member) / 403 (role too low)."""
    ws = await session.get(Workspace, ws_id)
    role = await role_in(session, user, ws_id) if ws else None
    if ws is None or role is None:
        raise HTTPException(404, "Workspace not found")
    if role.rank < need.rank:
        raise HTTPException(403, f"This needs the {need.value} role in the workspace")
    return ws, role


async def list_for(session: AsyncSession, user: User) -> list[tuple[Workspace, WorkspaceRole]]:
    if user.is_admin:
        rows = (await session.scalars(select(Workspace).order_by(Workspace.name))).all()
        return [(w, WorkspaceRole.owner) for w in rows]
    rows = (
        await session.execute(
            select(Workspace, WorkspaceMember.role)
            .join(WorkspaceMember, WorkspaceMember.workspace_id == Workspace.id)
            .where(WorkspaceMember.email == norm_email(user.email))
            .order_by(Workspace.name)
        )
    ).all()
    return [(w, r) for w, r in rows]


async def create(session: AsyncSession, user: User, name: str, purpose: str) -> Workspace:
    name, purpose = name.strip(), purpose.strip()
    if not name:
        raise HTTPException(400, "Give the workspace a name")
    if not purpose:
        raise HTTPException(
            400,
            'Say why this team runs audits, for example "annual staff '
            'exposure review". It is stored with every scan.',
        )
    ws = Workspace(name=name[:200], purpose=purpose, created_by=user.id)
    session.add(ws)
    await session.flush()
    session.add(
        WorkspaceMember(
            workspace_id=ws.id,
            email=norm_email(user.email),
            role=WorkspaceRole.owner,
            added_by=user.id,
        )
    )
    await session.flush()
    return ws


async def members(
    session: AsyncSession, ws_id: uuid.UUID
) -> list[tuple[WorkspaceMember, User | None]]:
    rows = (
        await session.execute(
            select(WorkspaceMember, User)
            .outerjoin(User, func.lower(User.email) == WorkspaceMember.email)
            .where(WorkspaceMember.workspace_id == ws_id)
            .order_by(WorkspaceMember.created_at)
        )
    ).all()
    return [(m, u) for m, u in rows]


async def owner_count(session: AsyncSession, ws_id: uuid.UUID) -> int:
    return (
        await session.scalar(
            select(func.count())
            .select_from(WorkspaceMember)
            .where(
                WorkspaceMember.workspace_id == ws_id, WorkspaceMember.role == WorkspaceRole.owner
            )
        )
        or 0
    )


async def set_member(
    session: AsyncSession, user: User, ws_id: uuid.UUID, email: str, role: WorkspaceRole
) -> WorkspaceMember:
    email = norm_email(email)
    if "@" not in email or len(email) > 320:
        raise HTTPException(400, "Enter the member's email address")
    member = await session.scalar(
        select(WorkspaceMember).where(
            WorkspaceMember.workspace_id == ws_id, WorkspaceMember.email == email
        )
    )
    if member is None:
        member = WorkspaceMember(workspace_id=ws_id, email=email, role=role, added_by=user.id)
        session.add(member)
    else:
        if member.role == WorkspaceRole.owner and role != WorkspaceRole.owner:
            if await owner_count(session, ws_id) <= 1:
                raise HTTPException(400, "A workspace needs at least one owner")
        member.role = role
    await session.flush()
    return member


async def remove_member(session: AsyncSession, ws_id: uuid.UUID, member_id: int) -> str:
    member = await session.get(WorkspaceMember, member_id)
    if member is None or member.workspace_id != ws_id:
        raise HTTPException(404, "Member not found")
    if member.role == WorkspaceRole.owner and await owner_count(session, ws_id) <= 1:
        raise HTTPException(400, "A workspace needs at least one owner")
    await session.delete(member)
    await session.flush()
    return member.email


async def add_subject(
    session: AsyncSession,
    user: User,
    ws_id: uuid.UUID,
    name: str,
    identifiers: str,
    consent: bool,
    consent_note: str = "",
    notes: str = "",
) -> WorkspaceSubject:
    name, identifiers = name.strip(), identifiers.strip()
    if not name:
        raise HTTPException(400, "Enter the person's name")
    if not identifiers:
        raise HTTPException(400, "Enter at least one email, username, name or phone to scan")
    if len(identifiers) > 1000:
        raise HTTPException(400, "Too many identifiers (1000 characters at most)")
    if not consent:
        raise HTTPException(400, "Confirm that this person knows about the audit and agreed to it")
    count = await session.scalar(
        select(func.count())
        .select_from(WorkspaceSubject)
        .where(WorkspaceSubject.workspace_id == ws_id)
    )
    if (count or 0) >= MAX_SUBJECTS:
        raise HTTPException(400, f"A workspace holds {MAX_SUBJECTS} people at most")
    subject = WorkspaceSubject(
        workspace_id=ws_id,
        name=name[:200],
        identifiers=identifiers,
        notes=notes.strip(),
        consent_note=consent_note.strip(),
        consent_by=user.id,
        consent_at=datetime.now(UTC),
    )
    session.add(subject)
    await session.flush()
    return subject


async def get_subject(
    session: AsyncSession, ws_id: uuid.UUID, subject_id: uuid.UUID
) -> WorkspaceSubject:
    subject = await session.get(WorkspaceSubject, subject_id)
    if subject is None or subject.workspace_id != ws_id:
        raise HTTPException(404, "Person not found")
    return subject


async def remove_subject(session: AsyncSession, subject: WorkspaceSubject) -> None:
    """Remove a person. Their scans stay linked to the workspace as unassigned scans."""
    await session.execute(
        WorkspaceScan.__table__.update()
        .where(WorkspaceScan.subject_id == subject.id)
        .values(subject_id=None)
    )
    await session.delete(subject)
    await session.flush()


async def link_scan(
    session: AsyncSession,
    user: User,
    ws_id: uuid.UUID,
    job_id: uuid.UUID,
    subject_id: uuid.UUID | None = None,
) -> WorkspaceScan:
    job = await session.get(ScanJob, job_id)
    # Members can only share scans they could already see
    if job is None or (job.user_id != user.id and not user.is_admin):
        raise HTTPException(404, "Scan not found")
    if subject_id is not None:
        await get_subject(session, ws_id, subject_id)
    link = await session.scalar(
        select(WorkspaceScan).where(
            WorkspaceScan.workspace_id == ws_id, WorkspaceScan.job_id == job_id
        )
    )
    if link is None:
        link = WorkspaceScan(workspace_id=ws_id, job_id=job_id, added_by=user.id)
        session.add(link)
    link.subject_id = subject_id
    await session.flush()
    return link


async def unlink_scan(session: AsyncSession, ws_id: uuid.UUID, job_id: uuid.UUID) -> None:
    await session.execute(
        delete(WorkspaceScan).where(
            WorkspaceScan.workspace_id == ws_id, WorkspaceScan.job_id == job_id
        )
    )
    await session.flush()


async def scans(
    session: AsyncSession, ws_id: uuid.UUID
) -> list[tuple[ScanJob, WorkspaceScan, str]]:
    """Linked scans, newest first, with the email of who ran each one."""
    rows = (
        await session.execute(
            select(ScanJob, WorkspaceScan, User.email)
            .join(WorkspaceScan, WorkspaceScan.job_id == ScanJob.id)
            .outerjoin(User, User.id == ScanJob.user_id)
            .where(WorkspaceScan.workspace_id == ws_id)
            .order_by(ScanJob.created_at.desc())
        )
    ).all()
    return [(j, link, email or "") for j, link, email in rows]


async def linked_job(
    session: AsyncSession, ws_id: uuid.UUID, job_id: uuid.UUID
) -> tuple[ScanJob, WorkspaceScan]:
    row = (
        await session.execute(
            select(ScanJob, WorkspaceScan)
            .join(WorkspaceScan, WorkspaceScan.job_id == ScanJob.id)
            .where(WorkspaceScan.workspace_id == ws_id, ScanJob.id == job_id)
        )
    ).first()
    if row is None:
        raise HTTPException(404, "Scan not found in this workspace")
    return row[0], row[1]


async def delete_workspace(session: AsyncSession, ws: Workspace) -> None:
    """Delete the workspace and its links. The scans themselves stay with whoever ran them."""
    for model in (WorkspaceScan, WorkspaceSubject, WorkspaceMember):
        await session.execute(delete(model).where(model.workspace_id == ws.id))
    await session.delete(ws)
    await session.flush()


@dataclass
class SubjectReport:
    """One section of a workspace audit report."""

    title: str
    subject: WorkspaceSubject | None
    jobs: list[ScanJob] = field(default_factory=list)

    @property
    def results(self) -> list[ScanResult]:
        return [ScanResult.model_validate(j.result) for j in self.jobs if j.result]


async def report_sections(
    session: AsyncSession, ws_id: uuid.UUID, latest_only: bool = True
) -> list[SubjectReport]:
    """Group finished scans by person. With latest_only, keep each person's newest scan of
    each scanner, so the report shows where things stand now."""
    subjects = (
        await session.scalars(
            select(WorkspaceSubject)
            .where(WorkspaceSubject.workspace_id == ws_id)
            .order_by(WorkspaceSubject.name)
        )
    ).all()
    sections = {s.id: SubjectReport(s.name, s) for s in subjects}
    other = SubjectReport("Other shared scans", None)
    seen: set[tuple[uuid.UUID | None, str]] = set()
    for job, link, _ in await scans(session, ws_id):  # newest first
        if job.status != JobStatus.succeeded or not job.result:
            continue
        key = (link.subject_id, job.scanner)
        if latest_only and link.subject_id is not None and key in seen:
            continue
        seen.add(key)
        (sections.get(link.subject_id) or other).jobs.append(job)
    out = list(sections.values())
    if other.jobs:
        out.append(other)
    return out
