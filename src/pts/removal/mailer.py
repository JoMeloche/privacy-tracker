"""Outgoing email: SMTP for real sends, an in-memory outbox for dry runs."""

from __future__ import annotations

from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formataddr, formatdate, make_msgid
from typing import Protocol

import aiosmtplib

from .config import RemovalSettings


@dataclass
class OutgoingEmail:
    to: str
    subject: str
    body: str
    in_reply_to: str | None = None
    references: list[str] = field(default_factory=list)


@dataclass
class SentEmail:
    message_id: str
    dry_run: bool


class MailerError(RuntimeError):
    pass


class Mailer(Protocol):
    async def send(self, mail: OutgoingEmail) -> SentEmail: ...


def build_message(mail: OutgoingEmail, settings: RemovalSettings) -> EmailMessage:
    if not settings.from_address:
        raise MailerError("PTS_REMOVAL_FROM_ADDRESS is not set")
    domain = settings.from_address.rsplit("@", 1)[-1]
    msg = EmailMessage()
    msg["From"] = formataddr((settings.from_name or "", settings.from_address))
    msg["To"] = mail.to
    msg["Subject"] = mail.subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=domain)
    if mail.in_reply_to:
        msg["In-Reply-To"] = mail.in_reply_to
    if mail.references:
        msg["References"] = " ".join(mail.references)
    msg.set_content(mail.body)
    return msg


class SmtpMailer:
    def __init__(self, settings: RemovalSettings):
        self.settings = settings

    async def send(self, mail: OutgoingEmail) -> SentEmail:
        s = self.settings
        msg = build_message(mail, s)
        recipients = [mail.to] + ([s.from_address] if s.bcc_self and s.from_address else [])
        try:
            await aiosmtplib.send(
                msg,
                recipients=recipients,
                hostname=s.smtp_host,
                port=s.smtp_port,
                username=s.smtp_username,
                password=s.smtp_password.get_secret_value() if s.smtp_password else None,
                use_tls=s.smtp_security == "tls",
                start_tls=s.smtp_security == "starttls",
                timeout=s.smtp_timeout,
            )
        except aiosmtplib.SMTPException as e:
            raise MailerError(str(e)) from e
        return SentEmail(message_id=msg["Message-ID"], dry_run=False)


class OutboxMailer:
    """Dry-run mailer: builds the exact message but keeps it in memory."""

    def __init__(self, settings: RemovalSettings):
        self.settings = settings
        self.outbox: list[EmailMessage] = []

    async def send(self, mail: OutgoingEmail) -> SentEmail:
        if not self.settings.from_address:
            self.settings = self.settings.model_copy(update={"from_address": "dry-run@localhost"})
        msg = build_message(mail, self.settings)
        self.outbox.append(msg)
        return SentEmail(message_id=msg["Message-ID"], dry_run=True)


def make_mailer(settings: RemovalSettings) -> Mailer:
    return OutboxMailer(settings) if settings.dry_run else SmtpMailer(settings)
