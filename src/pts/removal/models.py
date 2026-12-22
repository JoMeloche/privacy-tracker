"""Database tables for removal campaigns, requests, their history and manual tasks."""

from __future__ import annotations

import datetime as dt
import uuid
from enum import StrEnum
from typing import Any

from sqlalchemy import JSON, DateTime, Enum, ForeignKey, Index, Integer, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from pts.db import Base


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _enum(e: type[StrEnum]) -> Enum:
    return Enum(e, native_enum=False, length=32, values_callable=lambda x: [m.value for m in x])


class RequestStatus(StrEnum):
    pending = "pending"  # queued, not yet attempted
    needs_info = "needs_info"  # profile lacks a field the broker requires
    sent = "sent"  # email sent or form submitted; waiting for the broker
    awaiting_confirmation = "awaiting_confirmation"  # broker asked us to confirm/verify
    completed = "completed"  # broker confirmed removal
    rejected = "rejected"  # broker refused
    no_record = "no_record"  # broker holds nothing about the person: nothing to remove
    manual = "manual"  # handed to the user as a manual task
    dry_run = "dry_run"  # rendered/filled but nothing was sent
    failed = "failed"


OPEN_STATUSES = {RequestStatus.sent, RequestStatus.awaiting_confirmation}


class TaskKind(StrEnum):
    captcha = "captcha"
    id_verification = "id_verification"
    phone_verification = "phone_verification"
    missing_info = "missing_info"
    confirm_link = "confirm_link"
    review_reply = "review_reply"
    escalate = "escalate"
    platform = "platform"
    other = "other"


class TaskStatus(StrEnum):
    open = "open"
    done = "done"
    dismissed = "dismissed"


class RemovalCampaign(Base):
    __tablename__ = "removal_campaigns"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    owner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(200))
    profile_blob: Mapped[str] = mapped_column(
        Text
    )  # encrypted SubjectProfile, see profile.ProfileCipher
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)

    requests: Mapped[list[RemovalRequest]] = relationship(
        back_populates="campaign", cascade="all, delete-orphan", order_by="RemovalRequest.broker_id"
    )


class RemovalRequest(Base):
    __tablename__ = "removal_requests"
    __table_args__ = (Index("ix_removal_requests_status_followup", "status", "next_followup_at"),)

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    campaign_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("removal_campaigns.id", ondelete="CASCADE"), index=True
    )
    broker_id: Mapped[str] = mapped_column(String(100))
    ref: Mapped[str] = mapped_column(
        String(32), unique=True
    )  # tag in email subjects, used to match replies
    status: Mapped[RequestStatus] = mapped_column(
        _enum(RequestStatus), default=RequestStatus.pending
    )
    status_reason: Mapped[str | None] = mapped_column(Text)
    method_type: Mapped[str | None] = mapped_column(String(16))
    law: Mapped[str | None] = mapped_column(String(16))
    to_address: Mapped[str | None] = mapped_column(String(320))
    subject: Mapped[str | None] = mapped_column(Text)
    body: Mapped[str | None] = mapped_column(Text)
    message_ids: Mapped[list[str]] = mapped_column(JSON, default=list)  # every Message-ID we sent
    sent_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    deadline_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    next_followup_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    followup_count: Mapped[int] = mapped_column(Integer, default=0)
    last_reply_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    recheck_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )

    campaign: Mapped[RemovalCampaign] = relationship(back_populates="requests")
    events: Mapped[list[RemovalEvent]] = relationship(
        back_populates="request", cascade="all, delete-orphan", order_by="RemovalEvent.at"
    )
    tasks: Mapped[list[ManualTask]] = relationship(
        back_populates="request", cascade="all, delete-orphan"
    )


class RemovalEvent(Base):
    __tablename__ = "removal_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("removal_requests.id", ondelete="CASCADE"), index=True
    )
    at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), default=_now)
    kind: Mapped[str] = mapped_column(String(32))
    message_id: Mapped[str | None] = mapped_column(
        String(998), index=True
    )  # for de-duplicating replies
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)

    request: Mapped[RemovalRequest] = relationship(back_populates="events")


class ManualTask(Base):
    __tablename__ = "removal_manual_tasks"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    request_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("removal_requests.id", ondelete="CASCADE"), index=True
    )
    owner_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[TaskKind] = mapped_column(_enum(TaskKind))
    status: Mapped[TaskStatus] = mapped_column(_enum(TaskStatus), default=TaskStatus.open)
    title: Mapped[str] = mapped_column(String(300))
    instructions: Mapped[str] = mapped_column(Text, default="")
    url: Mapped[str | None] = mapped_column(Text)
    # Non-sensitive hints only (which fields to enter); values are read from the
    # encrypted profile when the task is shown.
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, server_default=func.now()
    )
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))

    request: Mapped[RemovalRequest] = relationship(back_populates="tasks")


class RemovalMailbox(Base):
    """A user's own mailbox for sending requests and reading replies.

    Users without one fall back to the server-wide PTS_REMOVAL_* settings.
    Passwords are encrypted (see ``pts.removal.mailbox``) and never returned by the API.
    """

    __tablename__ = "removal_mailboxes"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    from_address: Mapped[str] = mapped_column(String(320))
    from_name: Mapped[str] = mapped_column(String(200), default="")
    smtp_host: Mapped[str] = mapped_column(String(255))
    smtp_port: Mapped[int] = mapped_column(Integer, default=587)
    smtp_security: Mapped[str] = mapped_column(String(16), default="starttls")
    smtp_username: Mapped[str] = mapped_column(String(320), default="")
    smtp_password_enc: Mapped[str] = mapped_column(Text, default="")
    imap_host: Mapped[str] = mapped_column(String(255), default="")
    imap_port: Mapped[int] = mapped_column(Integer, default=993)
    imap_username: Mapped[str] = mapped_column(String(320), default="")
    imap_password_enc: Mapped[str] = mapped_column(Text, default="")
    imap_folder: Mapped[str] = mapped_column(String(200), default="INBOX")
    bcc_self: Mapped[bool] = mapped_column(default=True)
    verified_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class RemovalPreference(Base):
    """A user's own data removal options, kept apart from the mailbox because people who
    send from the server's address have no mailbox row."""

    __tablename__ = "removal_preferences"

    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    # None: the server default (PTS_REMOVAL_MAX_EMAILS_PER_DAY). 0: no limit.
    max_emails_per_day: Mapped[int | None] = mapped_column(Integer)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )
