"""Tables for personal API tokens and two-factor login.

They live in their own tables (not new columns on ``users``) so ``create_all`` adds them to
existing databases without a migration.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from pts.db import Base
from pts.models import utcnow


class ApiToken(Base):
    """A personal access token for the JSON API. Only a SHA-256 hash of it is stored."""

    __tablename__ = "api_tokens"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), index=True)
    name: Mapped[str] = mapped_column(String(100))
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    hint: Mapped[str] = mapped_column(String(16))  # first characters, to tell tokens apart
    read_only: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class UserTotp(Base):
    """Two-factor login with an authenticator app (TOTP, RFC 6238) for password users."""

    __tablename__ = "user_totp"

    user_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("users.id"), primary_key=True)
    secret: Mapped[str] = mapped_column(Text)  # base32 secret, Fernet-encrypted
    last_step: Mapped[int] = mapped_column(Integer, default=0)  # blocks reusing a code
    recovery_codes: Mapped[list[Any]] = mapped_column(JSON, default=list)  # SHA-256 hashes
    enabled_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
