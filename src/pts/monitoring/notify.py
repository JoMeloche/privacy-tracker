"""Alerts: store each one, then send it to the user's channels that want that event.

Channels: email (through the user's own mailbox from Data removal > Email settings, or the
server mailbox), ntfy (ntfy.sh or a self-hosted server), Discord and Slack webhooks.

Other modules call ``notify(...)`` for one alert, or collect ``Notice`` objects and call
``deliver(...)``, which merges several notices of the same kind into one message.
"""

from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import ipaddress
import json
import logging
import socket
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography.fernet import Fernet, InvalidToken
from email_validator import EmailNotValidError, validate_email
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.config import get_settings as core_settings

from .config import get_settings
from .models import Alert, NotificationChannel

log = logging.getLogger(__name__)

# event key -> (label on the settings page, on for new channels)
EVENTS: dict[str, tuple[str, bool]] = {
    "monitor.changes": ("A scheduled scan found something new", True),
    "breach.new": ("A new data breach includes you", True),
    "removal.listing_back": ("A removed listing came back", True),
    "removal.reply": ("A company answered a removal request", True),
    "removal.task": ("New to-dos in Data removal", True),
    "scan.finished": ("A scan you started has finished", False),
}
DEFAULT_EVENTS = [k for k, (_, on) in EVENTS.items() if on]

KINDS: dict[str, str] = {
    "email": "Email",
    "ntfy": "ntfy push",
    "discord": "Discord",
    "slack": "Slack",
}
WEBHOOK_HOSTS = {
    "discord": ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"),
    "slack": ("hooks.slack.com",),
}
WEBHOOK_PATHS = {"discord": "/api/webhooks/", "slack": "/services/"}


class ChannelError(ValueError):
    pass


@dataclass
class Notice:
    user_id: uuid.UUID
    event: str
    title: str
    body: str = ""
    url: str | None = None


# ---------------------------------------------------------------- secrets
def _cipher() -> Fernet:
    digest = hashlib.sha256(b"pts.monitoring.channels:" + core_settings().secret_key.encode())
    return Fernet(base64.urlsafe_b64encode(digest.digest()))


def encrypt_config(config: dict[str, str]) -> str:
    return _cipher().encrypt(json.dumps(config).encode()).decode()


def decrypt_config(token: str) -> dict[str, str]:
    try:
        return json.loads(_cipher().decrypt(token.encode()))
    except (InvalidToken, ValueError):  # PTS_SECRET_KEY changed
        return {}


def summary(channel: NotificationChannel) -> str:
    """Where a channel sends to, without its secrets."""
    c = decrypt_config(channel.config_enc)
    if not c:
        return "settings unreadable (the server's secret key changed): add it again"
    if channel.kind == "email":
        return c.get("to", "")
    if channel.kind == "ntfy":
        topic = c.get("topic", "")
        shown = topic[:3] + "…" if len(topic) > 3 else topic
        return f"{urlsplit(c.get('server', '')).hostname} / {shown}"
    return urlsplit(c.get("url", "")).hostname or ""


# ---------------------------------------------------------------- validation
def _private(host: str) -> str | None:
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return f"Can't find the server {host!r}"
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return f"{host} is on a private network ({ip}); ask an admin to allow it"
    return None


async def clean_config(
    kind: str, form: dict[str, str], *, allow_private: bool = False
) -> dict[str, str]:
    """Check what a user typed for a channel and return the config to store."""
    if kind not in KINDS:
        raise ChannelError("Choose email, ntfy, Discord or Slack")
    if kind == "email":
        try:
            to = validate_email(form.get("email_to", "").strip(), check_deliverability=False)
        except EmailNotValidError as e:
            raise ChannelError(f"Email address: {e}") from e
        return {"to": to.normalized}
    if kind == "ntfy":
        server = (form.get("ntfy_server") or "https://ntfy.sh").strip().rstrip("/")
        topic = form.get("ntfy_topic", "").strip().strip("/")
        parts = urlsplit(server)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ChannelError("ntfy server must start with https://")
        if not topic or len(topic) > 64 or not all(c.isalnum() or c in "-_" for c in topic):
            raise ChannelError("ntfy topic: letters, digits, - and _ only (64 at most)")
        if not (allow_private or get_settings().allow_private_hosts):
            if problem := await asyncio.to_thread(_private, parts.hostname):
                raise ChannelError(problem)
        out = {"server": server, "topic": topic}
        if token := form.get("ntfy_token", "").strip():
            out["token"] = token
        return out
    url = form.get("webhook_url", "").strip()
    parts = urlsplit(url)
    if (
        parts.scheme != "https"
        or (parts.hostname or "") not in WEBHOOK_HOSTS[kind]
        or not parts.path.startswith(WEBHOOK_PATHS[kind])
    ):
        example = (
            "https://discord.com/api/webhooks/…"
            if kind == "discord"
            else "https://hooks.slack.com/services/…"
        )
        raise ChannelError(f"Paste the webhook address {KINDS[kind]} gave you ({example})")
    return {"url": url}


def clean_events(events: Iterable[str]) -> list[str]:
    wanted = set(events)
    return [e for e in EVENTS if e in wanted]


# ---------------------------------------------------------------- sending
Http = Callable[[], httpx.AsyncClient]


def _http() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=get_settings().http_timeout, follow_redirects=False)


async def _send_email(session: AsyncSession, user_id: uuid.UUID, to: str, n: Notice) -> None:
    from pts.removal.config import get_settings as removal_settings
    from pts.removal.mailbox import MailboxError, effective_settings
    from pts.removal.mailer import MailerError, OutgoingEmail, SmtpMailer
    from pts.removal.models import RemovalMailbox

    box = await session.get(RemovalMailbox, user_id)
    try:
        eff = effective_settings(removal_settings(), box)
    except MailboxError as e:
        raise ChannelError(str(e)) from e
    if not eff.from_address:
        raise ChannelError("No sending email set up: add one under Data removal > Email settings")
    # Alerts go to yourself, so the removal dry-run switch doesn't apply, and no copy is needed.
    mailer = SmtpMailer(eff.model_copy(update={"bcc_self": False}))
    body = n.body + (f"\n\nOpen: {n.url}" if n.url else "")
    body += "\n\nSent by Privacy Trace Scanner. Change alerts under Monitoring."
    try:
        await mailer.send(OutgoingEmail(to=to, subject=f"[Privacy alert] {n.title}", body=body))
    except MailerError as e:
        raise ChannelError(str(e)) from e


async def _post(http: Http, url: str, **kwargs: Any) -> None:
    try:
        async with http() as client:
            resp = await client.post(url, **kwargs)
    except httpx.HTTPError as e:
        raise ChannelError(f"could not connect: {e}") from e
    if resp.status_code >= 300:
        raise ChannelError(f"HTTP {resp.status_code}: {resp.text[:200]}")


def _header(text: str) -> str:
    # keep headers ASCII; ntfy decodes RFC 2047 for anything else
    if text.isascii():
        return text
    return "=?UTF-8?B?" + base64.b64encode(text.encode()).decode() + "?="


async def send(
    session: AsyncSession, channel: NotificationChannel, n: Notice, http: Http | None = None
) -> None:
    """Send one notice through one channel. Raises ChannelError with a readable reason."""
    c = decrypt_config(channel.config_enc)
    if not c:
        raise ChannelError("settings unreadable (the server's secret key changed): add it again")
    http = http or _http
    text = n.body[:1800]
    if channel.kind == "email":
        await _send_email(session, channel.user_id, c["to"], n)
    elif channel.kind == "ntfy":
        headers = {"Title": _header(n.title[:200]), "Tags": "shield"}
        if n.url:
            headers["Click"] = n.url
        if n.event in ("breach.new", "removal.listing_back"):
            headers["Priority"] = "high"
        if c.get("token"):
            headers["Authorization"] = f"Bearer {c['token']}"
        await _post(http, f"{c['server']}/{c['topic']}", content=text.encode(), headers=headers)
    elif channel.kind == "discord":
        embed: dict[str, Any] = {"title": n.title[:250], "description": text, "color": 0x4F46E5}
        if n.url:
            embed["url"] = n.url
        await _post(http, c["url"], json={"embeds": [embed], "allowed_mentions": {"parse": []}})
    elif channel.kind == "slack":
        link = f"\n<{n.url}|Open in Privacy Trace Scanner>" if n.url else ""
        await _post(http, c["url"], json={"text": f"*{n.title}*\n{text}{link}"})
    else:
        raise ChannelError(f"unknown channel type {channel.kind!r}")


async def notify(
    session: AsyncSession,
    user_id: uuid.UUID,
    event: str,
    title: str,
    body: str = "",
    url: str | None = None,
    *,
    http: Http | None = None,
) -> Alert:
    """Store an alert and send it to every enabled channel of the user that wants ``event``.
    A failing channel is recorded on the channel and the alert, never raised."""
    n = Notice(user_id, event, title, body, url)
    alert = Alert(user_id=user_id, event=event, title=title[:300], body=body, url=url)
    session.add(alert)
    channels = (
        await session.scalars(
            select(NotificationChannel).where(
                NotificationChannel.user_id == user_id, NotificationChannel.enabled.is_(True)
            )
        )
    ).all()
    delivered = []
    for ch in channels:
        if event not in (ch.events or []):
            continue
        try:
            await send(session, ch, n, http)
        except ChannelError as e:
            ch.last_error = f"{dt.datetime.now(dt.UTC):%Y-%m-%d %H:%M} UTC: {e}"[:500]
            delivered.append({"channel": ch.name or KINDS[ch.kind], "ok": False, "error": str(e)})
            log.warning("notify: channel %s of user %s failed: %s", ch.id, user_id, e)
            continue
        ch.last_sent_at, ch.last_error = dt.datetime.now(dt.UTC), None
        delivered.append({"channel": ch.name or KINDS.get(ch.kind, ch.kind), "ok": True})
    alert.delivered = delivered
    await session.commit()
    return alert


def merge(notices: Iterable[Notice]) -> list[Notice]:
    """One notice per (user, event): five new to-dos become one message listing them."""
    groups: dict[tuple[uuid.UUID, str], list[Notice]] = {}
    for n in notices:
        groups.setdefault((n.user_id, n.event), []).append(n)
    out = []
    for (user_id, event), items in groups.items():
        if len(items) == 1:
            out.append(items[0])
            continue
        lines = [f"- {i.title}" for i in items[:10]]
        if len(items) > 10:
            lines.append(f"- and {len(items) - 10} more")
        title = {
            "removal.task": f"{len(items)} new to-dos in Data removal",
            "removal.reply": f"{len(items)} companies answered your removal requests",
            "removal.listing_back": f"{len(items)} removed listings came back",
        }.get(event, f"{len(items)} new alerts")
        out.append(Notice(user_id, event, title, "\n".join(lines), items[0].url))
    return out


async def deliver(
    session: AsyncSession, notices: Iterable[Notice], *, http: Http | None = None
) -> int:
    """Send collected notices, merged. Never raises: alerts must not break the caller."""
    count = 0
    for n in merge(notices):
        try:
            await notify(session, n.user_id, n.event, n.title, n.body, n.url, http=http)
            count += 1
        except Exception:  # noqa: BLE001
            log.exception("notify: could not deliver %s to user %s", n.event, n.user_id)
            await session.rollback()
    return count


async def prune(session: AsyncSession, now: dt.datetime | None = None) -> None:
    now = now or dt.datetime.now(dt.UTC)
    cutoff = now - dt.timedelta(days=get_settings().keep_alerts_days)
    await session.execute(delete(Alert).where(Alert.created_at < cutoff))
    await session.commit()


def link(path: str) -> str:
    return core_settings().base_url.rstrip("/") + path
