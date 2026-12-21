"""Reading broker replies: fetch from IMAP, match to requests, classify."""

from __future__ import annotations

import asyncio
import datetime as dt
import email
import imaplib
import re
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.policy import default as default_policy
from email.utils import parseaddr, parsedate_to_datetime
from enum import StrEnum
from html.parser import HTMLParser

from .config import RemovalSettings

REF_RE = re.compile(r"PTS-[0-9A-F]{10}")
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


class ReplyKind(StrEnum):
    confirm_link = "confirm_link"  # click a link to confirm the request
    completed = "completed"  # broker says data was removed
    rejected = "rejected"  # refused
    no_record = "no_record"  # the company holds nothing about the person
    needs_info = "needs_info"  # asks for ID, more details, a form, a call
    acknowledged = "acknowledged"  # automatic receipt / ticket opened
    use_form = "use_form"  # broker won't act on email; asks for its web form
    bounced = "bounced"  # our email was not delivered
    unknown = "unknown"


def _any(*alternatives: str) -> re.Pattern[str]:
    return re.compile("|".join(alternatives), re.I)


# Checked in this order; first match wins.
_RULES: list[tuple[ReplyKind, re.Pattern[str]]] = [
    (
        ReplyKind.confirm_link,
        _any(
            r"(click|tap|follow|visit|open)[^.]{0,80}(link|button|below)[^.]{0,80}"
            r"(confirm|verify|complete|finali[sz]e|validate)",
            r"(confirm|verify)[^.]{0,40}(your )?(opt.?out|removal|request|e-?mail)[^.]{0,80}"
            r"(link|button|clicking)",
        ),
    ),
    (
        ReplyKind.no_record,
        _any(
            r"(unable|could not|couldn.t|cannot|can.t) (to )?(locate|find|identify) (any )?"
            r"(records?|data|information|account|profile|match)",
            r"no (matching )?(records?|data|information|account|profile)s? (was |were )?"
            r"(found|located|associated|matching|on file)",
            r"do(es)? not (have|hold|maintain|possess|store) any (personal )?"
            r"(data|information|records)",
            r"(have|hold|found) no (personal )?(data|information|records?) (about|on|for|matching)",
            r"we are not (a|the) (data )?(controller|broker)",
        ),
    ),
    (
        ReplyKind.rejected,
        _any(
            r"(unable|could not|couldn.t|cannot|can.t) (to )?(locate|find|identify)",
            r"(request|it) (has been|is) (denied|declined|rejected)",
            r"unable to (verify|process) your request",
        ),
    ),
    (
        ReplyKind.completed,
        _any(
            r"(has|have) been (successfully )?"
            r"(deleted|removed|erased|suppressed|opted.?out|processed|completed)",
            r"(deletion|removal|opt.?out|suppression|erasure)( request)? (is|was|has been) (now )?"
            r"(complete|completed|processed|successful|honou?red)",
            r"we (have|ve) (deleted|removed|erased|suppressed|processed)",
        ),
    ),
    (
        ReplyKind.use_form,
        _any(
            r"(use|complete|submit|fill (in|out)) (our|the) (online |secure )?(web ?|privacy )?"
            r"(request )?(form|portal)",
            r"submit (your|the|a) request (using|through|via|on) (our|the)",
        ),
    ),
    (
        ReplyKind.needs_info,
        _any(
            r"(please|kindly) (provide|send|attach|submit|confirm|complete|call|fill)",
            r"(government|photo|valid)[- ]?(issued )?id\b",
            r"driver.?s licen[sc]e",
            r"verify your identity|additional information|more information|we (need|require)",
        ),
    ),
    (
        ReplyKind.acknowledged,
        _any(
            r"(we|we.ve|we have) (have )?received your",
            r"thank you for (contacting|your request|reaching)",
            r"ticket (number|#|id)|request (number|#|id)|auto.?reply|automatic reply",
        ),
    ),
]
_NEEDS_INFO = dict(_RULES)[ReplyKind.needs_info]
_LINK_HINT = re.compile(
    r"confirm|verif|optout|opt-out|removal|validate|token|activate|unsubscribe", re.I
)


@dataclass
class IncomingEmail:
    message_id: str
    from_addr: str
    subject: str
    text: str
    date: dt.datetime | None = None
    in_reply_to: list[str] = field(default_factory=list)  # In-Reply-To + References

    @property
    def from_domain(self) -> str:
        return self.from_addr.rsplit("@", 1)[-1].lower()

    @property
    def refs(self) -> list[str]:
        return list(dict.fromkeys(REF_RE.findall(self.subject) + REF_RE.findall(self.text)))


class _Text(HTMLParser):
    def __init__(self):
        super().__init__()
        self.out: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.out.append(f" {href} ")
        if tag in ("br", "p", "div", "tr", "li"):
            self.out.append("\n")

    def handle_data(self, data):
        self.out.append(data)


def html_to_text(html: str) -> str:
    p = _Text()
    p.feed(html)
    return re.sub(r"[ \t]+", " ", "".join(p.out))


def parse_email(raw: bytes) -> IncomingEmail:
    msg: EmailMessage = email.message_from_bytes(raw, policy=default_policy)  # type: ignore[assignment]
    parts: list[str] = []
    plain = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    if plain is not None:
        parts.append(plain.get_content())
    if html is not None:
        parts.append(html_to_text(html.get_content()))
    refs = f"{msg.get('In-Reply-To', '')} {msg.get('References', '')}"
    try:
        date = parsedate_to_datetime(msg["Date"]) if msg["Date"] else None
    except (TypeError, ValueError):
        date = None
    return IncomingEmail(
        message_id=(msg.get("Message-ID") or "").strip(),
        from_addr=parseaddr(msg.get("From", ""))[1].lower(),
        subject=str(msg.get("Subject", "")),
        text="\n".join(parts),
        date=date,
        in_reply_to=re.findall(r"<[^>]+>", refs),
    )


# Reply phrases collected by f*ck_data_brokers (learned.json, MIT): upstream kind -> ours.
_LEARNED_KINDS = {
    "received": ReplyKind.acknowledged,
    "use_form": ReplyKind.use_form,
    "refused": ReplyKind.rejected,
    "no_record": ReplyKind.no_record,
    "done": ReplyKind.completed,
}
_BOUNCE_FROM = re.compile(r"^(mailer-daemon|postmaster|mail-daemon|bounces?)@", re.I)
_BOUNCE_SUBJECT = _any(
    r"undeliver(able|ed)",
    r"delivery (status notification|has failed|failure|incomplete)",
    r"(mail|message) delivery (failed|failure)",
    r"returned mail",
    r"failure notice",
    r"address not found",
)


def is_bounce(mail: IncomingEmail) -> bool:
    return bool(_BOUNCE_FROM.search(mail.from_addr)) or bool(_BOUNCE_SUBJECT.search(mail.subject))


def _learned(text: str) -> ReplyKind | None:
    from . import fdb

    low = " ".join(text.lower().split())
    for phrase, kind in fdb.learned_phrases():
        if phrase in low and kind in _LEARNED_KINDS:
            return _LEARNED_KINDS[kind]
    return None


def classify(mail: IncomingEmail) -> ReplyKind:
    if is_bounce(mail):
        return ReplyKind.bounced
    text = f"{mail.subject}\n{mail.text}"
    # Drop quoted copies of our own request so its wording doesn't match the rules.
    text = re.split(
        r"\n-+ ?Original (request|message) ?-+|\nOn .{5,80} wrote:\n", text, maxsplit=1
    )[0]
    text = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))
    for kind, pat in _RULES:
        if kind is not ReplyKind.confirm_link and (learned := _learned(text)):
            return learned
        if pat.search(text):
            if kind is ReplyKind.confirm_link and not URL_RE.search(mail.text):
                continue
            if kind is ReplyKind.no_record and _NEEDS_INFO.search(text):
                # "We couldn't find you, please send your address": not a final answer.
                return ReplyKind.needs_info
            return kind
    return ReplyKind.unknown


def extract_links(mail: IncomingEmail, owns_url) -> list[str]:
    """Links on the broker's own domains, likeliest confirmation links first."""
    links = [u.rstrip(".,;") for u in URL_RE.findall(mail.text)]
    links = [u for u in dict.fromkeys(links) if owns_url(u)]
    return sorted(links, key=lambda u: 0 if _LINK_HINT.search(u) else 1)


def _fetch_sync(s: RemovalSettings, since: dt.date) -> list[bytes]:
    assert s.imap_host
    conn = imaplib.IMAP4_SSL(s.imap_host, s.imap_port)
    try:
        conn.login(
            s.imap_username or "", s.imap_password.get_secret_value() if s.imap_password else ""
        )
        conn.select(s.imap_folder, readonly=True)
        typ, data = conn.search(None, "SINCE", since.strftime("%d-%b-%Y"))
        if typ != "OK":
            return []
        out = []
        for num in data[0].split():
            typ, msg = conn.fetch(num, "(BODY.PEEK[])")
            if typ == "OK" and msg and isinstance(msg[0], tuple):
                out.append(msg[0][1])
        return out
    finally:
        try:
            conn.logout()
        except Exception:  # noqa: BLE001
            pass


async def fetch_recent(s: RemovalSettings) -> list[IncomingEmail]:
    """Messages from the last ``imap_lookback_days`` days (read-only, nothing is flagged)."""
    if not s.imap_host:
        return []
    since = dt.date.today() - dt.timedelta(days=s.imap_lookback_days)
    raws = await asyncio.to_thread(_fetch_sync, s, since)
    return [parse_email(r) for r in raws]
