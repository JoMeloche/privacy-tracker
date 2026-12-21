"""Database tables for team workspaces."""

from __future__ import annotations

import datetime as dt
import uuid
from enum import StrEnum

from sqlalchemy import DateTime, Enum, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from pts.db import Base


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


class WorkspaceRole(StrEnum):
    owner = "owner"  # everything, plus managing members and deleting the workspace
    editor = "editor"  # add people, run scans, attach scans
    viewer = "viewer"  # read results and download reports

    @property
    def rank(self) -> int:
        return {"viewer": 0, "editor": 1, "owner": 2}[self.value]


class Workspace(Base):
    __tablename__ = "workspaces"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(200))
    # Why this team runs audits. Used as the scan purpose, so it lands in the audit log.
    purpose: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class WorkspaceMember(Base):
    """A member, keyed by email so people can be added before their first sign-in."""

    __tablename__ = "workspace_members"
    __table_args__ = (UniqueConstraint("workspace_id", "email"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    email: Mapped[str] = mapped_column(String(320), index=True)
    role: Mapped[WorkspaceRole] = mapped_column(
        Enum(WorkspaceRole, native_enum=False, length=16), default=WorkspaceRole.viewer
    )
    added_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class WorkspaceSubject(Base):
    """A person audited by the workspace, such as an employee."""

    __tablename__ = "workspace_subjects"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(200))
    # What to scan: emails, usernames, full name, phone, one per line ("Scan everything" input)
    identifiers: Mapped[str] = mapped_column(Text, default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    consent_note: Mapped[str] = mapped_column(Text, default="")
    consent_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), default=None)
    consent_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)


class WorkspaceScan(Base):
    """Links a scan job to a workspace (and optionally to one of its subjects)."""

    __tablename__ = "workspace_scans"
    __table_args__ = (UniqueConstraint("workspace_id", "job_id"),)

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    workspace_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("workspaces.id", ondelete="CASCADE"), index=True
    )
    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scan_jobs.id"), index=True)
    subject_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("workspace_subjects.id", ondelete="SET NULL"), default=None, index=True
    )
    added_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"), default=None)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
