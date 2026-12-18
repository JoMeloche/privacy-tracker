import datetime as dt
import uuid

import pytest
import pytest_asyncio

from pts import db
from pts.models import User
from pts.removal.catalog import builtin_catalog
from pts.removal.config import RemovalSettings
from pts.removal.forms import FormOutcome, FormResult
from pts.removal.mailer import OutgoingEmail, SentEmail
from pts.removal.profile import Address, SubjectProfile


@pytest.fixture
def settings(tmp_path):
    # Never real: dry run on, no SMTP host that resolves, evidence in tmp.
    return RemovalSettings(
        _env_file=None,
        dry_run=True,
        from_address="me@example.org",
        evidence_dir=str(tmp_path / "evidence"),
        smtp_host="127.0.0.1",
        smtp_port=1,
    )


@pytest.fixture
def catalog():
    return builtin_catalog()


@pytest.fixture
def profile():
    return SubjectProfile(
        first_name="Jane",
        last_name="Doe",
        emails=["jane@example.org"],
        phones=["+1 555 0100"],
        addresses=[
            Address(street="1 Main St", city="Los Angeles", state="CA", postal_code="90001")
        ],
        dob=dt.date(1990, 1, 2),
        profile_urls={"spokeo": ["https://www.spokeo.com/Jane-Doe/California/p123"]},
    )


@pytest_asyncio.fixture
async def session(tmp_path, monkeypatch):
    from pts.config import get_settings

    monkeypatch.setenv("PTS_DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path}/test.db")
    monkeypatch.setenv("PTS_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    await db.reset_engine()
    await db.create_all()
    async with db.sessionmaker()() as s:
        yield s
    await db.reset_engine()
    get_settings.cache_clear()


@pytest_asyncio.fixture
async def user(session):
    u = User(id=uuid.uuid4(), email="jane@example.org")
    session.add(u)
    await session.commit()
    return u


class FakeMailer:
    def __init__(self, dry_run=False, fail=False):
        self.sent: list[OutgoingEmail] = []
        self.dry_run, self.fail = dry_run, fail

    async def send(self, mail):
        from pts.removal.mailer import MailerError

        if self.fail:
            raise MailerError("connection refused")
        self.sent.append(mail)
        return SentEmail(message_id=f"<m{len(self.sent)}@example.org>", dry_run=self.dry_run)


class FakeForms:
    def __init__(self, outcome=FormOutcome.submitted, reason=""):
        self.calls = []
        self.outcome, self.reason = outcome, reason

    async def submit(self, broker, method, profile, **kw):
        self.calls.append(broker.id)
        return FormResult(self.outcome, self.reason, {"email": "x"}, confirmed=True)


class Clock:
    def __init__(self):
        self.t = dt.datetime(2026, 1, 1, 12, tzinfo=dt.UTC)

    def __call__(self):
        return self.t

    def advance(self, **kw):
        self.t += dt.timedelta(**kw)


@pytest.fixture
def clock():
    return Clock()


class Sink:
    def __init__(self):
        self.messages = []

    async def handle_DATA(self, server, session, envelope):
        self.messages.append((envelope.rcpt_tos, envelope.content))
        return "250 OK"


@pytest.fixture
def smtp_sink():
    """A local SMTP server that records messages (nothing leaves the machine)."""
    import socket

    from aiosmtpd.controller import Controller

    sink = Sink()
    with socket.socket() as so:
        so.bind(("127.0.0.1", 0))
        port = so.getsockname()[1]
    ctl = Controller(sink, hostname="127.0.0.1", port=port)
    ctl.start()
    yield sink, port
    ctl.stop()
