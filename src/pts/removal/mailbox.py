"""Per-user mailboxes: each user can send requests from (and track replies in) their
own email account. Users without one use the server-wide PTS_REMOVAL_* settings,
unless PTS_REMOVAL_SERVER_MAILBOX_FALLBACK is false.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import imaplib
import ipaddress
import socket
import uuid
from dataclasses import dataclass

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, EmailStr, Field, SecretStr
from sqlalchemy.ext.asyncio import AsyncSession

from .config import RemovalSettings
from .mailer import MailerError, OutgoingEmail, SmtpMailer
from .models import RemovalMailbox


class MailboxError(ValueError):
    pass


def _cipher(settings: RemovalSettings) -> Fernet:
    """PTS_REMOVAL_PROFILE_KEY when set, else a key derived from the app's PTS_SECRET_KEY."""
    if settings.profile_key:
        return Fernet(settings.profile_key.get_secret_value().encode())
    from pts.config import get_settings

    digest = hashlib.sha256(b"pts.removal.mailbox:" + get_settings().secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_secret(settings: RemovalSettings, value: str) -> str:
    return _cipher(settings).encrypt(value.encode()).decode() if value else ""


def decrypt_secret(settings: RemovalSettings, token: str) -> str:
    if not token:
        return ""
    try:
        return _cipher(settings).decrypt(token.encode()).decode()
    except InvalidToken as e:
        raise MailboxError(
            "Saved mail password can't be decrypted (the encryption key changed). "
            "Enter the password again."
        ) from e


class MailboxIn(BaseModel):
    from_address: EmailStr
    from_name: str = Field("", max_length=200)
    smtp_host: str = Field(min_length=1, max_length=255)
    smtp_port: int = Field(587, ge=1, le=65535)
    smtp_security: str = Field("starttls", pattern="^(starttls|tls|none)$")
    smtp_username: str = Field("", max_length=320)
    smtp_password: SecretStr | None = None  # None/empty keeps the saved one
    imap_host: str = Field("", max_length=255)
    imap_port: int = Field(993, ge=1, le=65535)
    imap_username: str = Field("", max_length=320)
    imap_password: SecretStr | None = None
    imap_folder: str = Field("INBOX", max_length=200)
    bcc_self: bool = True


class MailboxOut(BaseModel):
    from_address: str
    from_name: str
    smtp_host: str
    smtp_port: int
    smtp_security: str
    smtp_username: str
    smtp_password_set: bool
    imap_host: str
    imap_port: int
    imap_username: str
    imap_password_set: bool
    imap_folder: str
    bcc_self: bool
    verified_at: object | None
    last_error: str | None

    @classmethod
    def of(cls, m: RemovalMailbox) -> MailboxOut:
        return cls(
            **{k: getattr(m, k) for k in cls.model_fields if hasattr(m, k)},
            smtp_password_set=bool(m.smtp_password_enc),
            imap_password_set=bool(m.imap_password_enc),
        )


def check_host(host: str, settings: RemovalSettings, allow_private: bool) -> None:
    """Refuse mail hosts on private or loopback addresses, so users can't make the server
    probe its own network. Admins, and installs with PTS_REMOVAL_ALLOW_PRIVATE_MAIL_HOSTS,
    may use them (e.g. Proton Mail Bridge on localhost)."""
    if allow_private or settings.allow_private_mail_hosts:
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as e:
        raise MailboxError(f"Can't resolve mail server {host!r}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise MailboxError(
                f"{host} resolves to a private address ({ip}); ask an admin to allow it"
            )


async def save_mailbox(
    session: AsyncSession,
    settings: RemovalSettings,
    user_id: uuid.UUID,
    data: MailboxIn,
    *,
    allow_private: bool = False,
) -> RemovalMailbox:
    await asyncio.to_thread(check_host, data.smtp_host.strip(), settings, allow_private)
    if data.imap_host.strip():
        await asyncio.to_thread(check_host, data.imap_host.strip(), settings, allow_private)
    m = await session.get(RemovalMailbox, user_id)
    if m is None:
        m = RemovalMailbox(user_id=user_id)
        session.add(m)
    for k in (
        "from_name", "smtp_port", "smtp_security", "imap_port", "bcc_self",
    ):  # fmt: skip
        setattr(m, k, getattr(data, k))
    m.from_address = str(data.from_address).lower()
    m.smtp_host = data.smtp_host.strip()
    m.smtp_username = data.smtp_username.strip()
    m.imap_host = data.imap_host.strip()
    m.imap_username = data.imap_username.strip()
    m.imap_folder = data.imap_folder.strip() or "INBOX"
    if data.smtp_password and data.smtp_password.get_secret_value():
        m.smtp_password_enc = encrypt_secret(settings, data.smtp_password.get_secret_value())
    if data.imap_password and data.imap_password.get_secret_value():
        m.imap_password_enc = encrypt_secret(settings, data.imap_password.get_secret_value())
    m.verified_at = None
    m.last_error = None
    return m


def effective_settings(base: RemovalSettings, m: RemovalMailbox | None) -> RemovalSettings:
    """Server settings with a user's mailbox laid over them. Safety switches such as
    dry_run stay server-wide."""
    if m is None:
        if not base.server_mailbox_fallback:
            return base.model_copy(update={"from_address": None, "imap_host": None})
        return base
    imap_pw = decrypt_secret(base, m.imap_password_enc)
    smtp_pw = decrypt_secret(base, m.smtp_password_enc)
    return base.model_copy(
        update={
            "from_address": m.from_address,
            "from_name": m.from_name or None,
            "smtp_host": m.smtp_host,
            "smtp_port": m.smtp_port,
            "smtp_security": m.smtp_security,
            "smtp_username": m.smtp_username or None,
            "smtp_password": SecretStr(smtp_pw) if smtp_pw else None,
            "bcc_self": m.bcc_self,
            # replies go to this address, so only this mailbox can see them
            "imap_host": m.imap_host or None,
            "imap_port": m.imap_port,
            "imap_username": m.imap_username or m.smtp_username or None,
            "imap_password": SecretStr(imap_pw) if imap_pw else None,
            "imap_folder": m.imap_folder,
        }
    )


@dataclass
class TestResult:
    smtp_ok: bool
    imap_ok: bool | None  # None: no IMAP configured
    message: str


def _imap_login(s: RemovalSettings) -> None:
    conn = imaplib.IMAP4_SSL(s.imap_host, s.imap_port, timeout=20)
    try:
        conn.login(
            s.imap_username or "", s.imap_password.get_secret_value() if s.imap_password else ""
        )
        typ, _ = conn.select(s.imap_folder, readonly=True)
        if typ != "OK":
            raise MailboxError(f"folder {s.imap_folder!r} not found")
    finally:
        try:
            conn.logout()
        except Exception:  # noqa: BLE001
            pass


async def test_mailbox(base: RemovalSettings, m: RemovalMailbox) -> TestResult:
    """Send a test email to the user's own address and log in to IMAP. This sends even in
    dry-run mode: it only ever goes to the user themselves, never to a broker."""
    s = effective_settings(base, m)
    smtp_ok, imap_ok, notes = False, None, []
    try:
        await SmtpMailer(s).send(
            OutgoingEmail(
                to=m.from_address,
                subject="Privacy Trace Scanner: test email",
                body="Your mailbox is set up. Data removal requests will be sent from this "
                "address, and brokers will reply to it.\n",
            )
        )
        smtp_ok = True
        notes.append(f"Test email sent to {m.from_address}.")
    except (MailerError, OSError) as e:
        notes.append(f"Sending failed: {e}")
    if s.imap_host:
        try:
            await asyncio.to_thread(_imap_login, s)
            imap_ok = True
            notes.append("Signed in to the inbox; replies will be tracked.")
        except (imaplib.IMAP4.error, OSError, MailboxError) as e:
            imap_ok = False
            notes.append(f"Inbox sign-in failed: {e}")
    else:
        notes.append("No inbox (IMAP) set, so broker replies won't be tracked automatically.")
    return TestResult(smtp_ok, imap_ok, " ".join(notes))


async def run_mailbox_test(
    session: AsyncSession, base: RemovalSettings, m: RemovalMailbox
) -> TestResult:
    """Test a saved mailbox and record the outcome on it."""
    import datetime as dt

    try:
        result = await test_mailbox(base, m)
    except MailboxError as e:
        result = TestResult(False, None, str(e))
    ok = result.smtp_ok and result.imap_ok is not False
    m.verified_at = dt.datetime.now(dt.UTC) if ok else None
    m.last_error = None if ok else result.message
    await session.commit()
    return result


async def mail_status(session: AsyncSession, base: RemovalSettings, user_id: uuid.UUID) -> dict:
    """Which mailbox a user's requests go out from, for banners and the API."""
    box = await session.get(RemovalMailbox, user_id)
    if box is not None:
        return {
            "dry_run": base.dry_run,
            "mailbox": "own",
            "from_address": box.from_address,
            "smtp_ready": True,
            "imap_ready": bool(box.imap_host),
            "verified": box.verified_at is not None,
            "last_error": box.last_error,
            "profile_encryption": bool(base.profile_key),
        }
    server = base.server_mailbox_fallback and bool(base.from_address and base.smtp_host)
    return {
        "dry_run": base.dry_run,
        "mailbox": "server" if server else "none",
        "from_address": base.from_address if server else None,
        "smtp_ready": server,
        "imap_ready": server and bool(base.imap_host),
        "verified": None,
        "last_error": None,
        "profile_encryption": bool(base.profile_key),
    }
