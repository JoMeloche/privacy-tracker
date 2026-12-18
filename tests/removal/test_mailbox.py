"""Per-user mailboxes: storage, routing of sends and replies, settings page."""

import asyncio
import re

import pytest
from pydantic import SecretStr
from sqlalchemy import select

from pts.models import User
from pts.removal.mailbox import (
    MailboxError,
    MailboxIn,
    check_host,
    decrypt_secret,
    effective_settings,
    encrypt_secret,
    run_mailbox_test,
    save_mailbox,
)
from pts.removal.models import RemovalRequest, RequestStatus
from pts.removal.replies import IncomingEmail
from pts.removal.service import RemovalService

from .conftest import FakeForms


def box_in(**kw):
    data = {
        "from_address": "Jane@Example.org",
        "smtp_host": "8.8.8.8",  # public IP literal: passes the host check without DNS
        "smtp_username": "jane",
        "smtp_password": "app-password",
        "imap_host": "",
    }
    return MailboxIn.model_validate({**data, **kw})


def test_secret_roundtrip(settings):
    token = encrypt_secret(settings, "hunter2")
    assert token and "hunter2" not in token
    assert decrypt_secret(settings, token) == "hunter2"
    other = settings.model_copy(update={"profile_key": SecretStr(_key())})
    with pytest.raises(MailboxError):
        decrypt_secret(other, token)


def _key():
    from pts.removal.profile import generate_key

    return generate_key()


@pytest.mark.parametrize("host", ["127.0.0.1", "10.1.2.3", "192.168.1.5", "169.254.169.254"])
def test_private_hosts_refused(settings, host):
    with pytest.raises(MailboxError):
        check_host(host, settings, allow_private=False)
    check_host(host, settings, allow_private=True)  # admins may
    check_host(host, settings.model_copy(update={"allow_private_mail_hosts": True}), False)


def test_public_host_allowed(settings):
    check_host("8.8.8.8", settings, allow_private=False)


async def test_save_and_effective_settings(session, settings, user):
    box = await save_mailbox(session, settings, user.id, box_in(imap_host="9.9.9.9"))
    await session.commit()
    assert box.from_address == "jane@example.org" and "app-password" not in box.smtp_password_enc
    eff = effective_settings(settings, box)
    assert eff.from_address == "jane@example.org" and eff.smtp_host == "8.8.8.8"
    assert eff.smtp_password.get_secret_value() == "app-password"
    assert eff.imap_host == "9.9.9.9" and eff.imap_username == "jane"  # IMAP user defaults
    assert eff.dry_run is settings.dry_run  # safety switch stays server-wide

    # saving again without a password keeps the old one
    box = await save_mailbox(session, settings, user.id, box_in(smtp_password=""))
    assert effective_settings(settings, box).smtp_password.get_secret_value() == "app-password"


def test_fallback_can_be_disabled(settings):
    assert effective_settings(settings, None).from_address == "me@example.org"
    off = settings.model_copy(update={"server_mailbox_fallback": False})
    assert effective_settings(off, None).from_address is None


async def test_each_owner_sends_from_their_own_mailbox(session, settings, catalog, clock, profile):
    alice, bob = User(email="a@x.org"), User(email="b@x.org")
    session.add_all([alice, bob])
    await session.commit()
    await save_mailbox(session, settings, alice.id, box_in(from_address="alice@mail.example"))
    await session.commit()

    used: list[tuple[str, str]] = []

    class Recorder:
        def __init__(self, s):
            self.s = s

        async def send(self, mail):
            from pts.removal.mailer import SentEmail

            used.append((self.s.from_address, mail.to))
            return SentEmail(message_id=f"<{len(used)}@x>", dry_run=False)

    live = settings.model_copy(update={"dry_run": False})
    svc = RemovalService(
        session, live, catalog, forms=FakeForms(), clock=clock, mailer_factory=Recorder
    )
    for owner in (alice, bob):
        camp = await svc.create_campaign(owner.id, "x", profile, ["spyfly"])
        await session.commit()
        await svc.run_campaign(camp.id)
    assert used == [
        ("alice@mail.example", "support@spyfly.com"),
        ("me@example.org", "support@spyfly.com"),  # bob: server fallback
    ]


async def test_live_without_any_mailbox_fails_with_reason(
    session, settings, catalog, clock, user, profile
):
    s = settings.model_copy(update={"dry_run": False, "server_mailbox_fallback": False})
    svc = RemovalService(session, s, catalog, forms=FakeForms(), clock=clock)
    camp = await svc.create_campaign(user.id, "x", profile, ["spyfly"])
    await session.commit()
    await svc.run_campaign(camp.id)
    req = (await session.execute(select(RemovalRequest))).scalars().one()
    assert req.status is RequestStatus.failed and "Email settings" in req.status_reason


async def test_replies_scoped_to_owner(session, settings, catalog, clock, profile):
    from .conftest import FakeMailer

    alice, bob = User(email="a@x.org"), User(email="b@x.org")
    session.add_all([alice, bob])
    await session.commit()
    svc = RemovalService(session, settings, catalog, FakeMailer(), FakeForms(), clock=clock)
    refs = {}
    for owner in (alice, bob):
        camp = await svc.create_campaign(owner.id, "x", profile, ["spyfly"])
        await session.commit()
        await svc.run_campaign(camp.id)
        refs[owner.id] = (
            await session.execute(
                select(RemovalRequest.ref).where(RemovalRequest.campaign_id == camp.id)
            )
        ).scalar_one()

    def reply(ref, n):
        return IncomingEmail(
            f"<r{n}@spyfly.com>",
            "help@spyfly.com",
            f"Re: [Ref {ref}]",
            "Your data has been deleted.",
        )

    # Alice's inbox can't complete Bob's request, even with his ref
    assert await svc.ingest([reply(refs[bob.id], 1)], owner_id=alice.id) == 0
    assert await svc.ingest([reply(refs[alice.id], 2)], owner_id=alice.id) == 1
    # the server inbox skips users who read their own inbox
    assert await svc.ingest([reply(refs[alice.id], 3)], exclude_owners={alice.id}) == 0
    assert await svc.ingest([reply(refs[bob.id], 4)], exclude_owners={alice.id}) == 1


async def test_poll_reads_each_inbox(session, settings, user, monkeypatch):
    from pts.removal import jobs

    await save_mailbox(session, settings, user.id, box_in(imap_host="9.9.9.9"))
    await session.commit()
    s = settings.model_copy(update={"imap_host": "imap.server.example"})
    monkeypatch.setattr(jobs, "get_settings", lambda: s)
    seen = []

    async def fake_fetch(eff):
        seen.append((eff.imap_host, eff.imap_username))
        return []

    await jobs.poll_removal_replies({}, fetch=fake_fetch)
    assert seen == [("9.9.9.9", "jane"), ("imap.server.example", None)]


async def test_mailbox_test_sends_to_self(session, settings, user, smtp_sink):
    sink, port = smtp_sink
    data = box_in(
        smtp_host="127.0.0.1",
        smtp_port=port,
        smtp_security="none",
        smtp_username="",
        smtp_password="",
    )
    box = await save_mailbox(session, settings, user.id, data, allow_private=True)
    await session.commit()
    result = await run_mailbox_test(session, settings, box)  # works even in dry-run mode
    assert result.smtp_ok and result.imap_ok is None
    assert sink.messages[0][0][0] == "jane@example.org"
    assert box.verified_at is not None


# ------------------------------------------------------------------ pages


def csrf_from(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client, email="admin@example.com", password="correct horse battery"):
    page = client.get("/login")
    return client.post(
        "/login",
        data={"email": email, "password": password, "csrf": csrf_from(page.text), "next": "/"},
        follow_redirects=False,
    )


def test_settings_page(make_client, smtp_sink):
    sink, port = smtp_sink
    client = make_client()
    login(client)
    page = client.get("/removal/settings")
    assert page.status_code == 200 and "Sending (SMTP)" in page.text
    r = client.post(
        "/removal/settings",
        data={
            "csrf": csrf_from(page.text),
            "action": "save",
            "from_address": "admin@example.com",
            "smtp_host": "127.0.0.1",  # admins may use private hosts
            "smtp_port": str(port),
            "smtp_security": "none",
            "smtp_username": "",
            "smtp_password": "s3cret-pass",
            "bcc_self": "on",
        },
        follow_redirects=True,
    )
    assert "Saved. Test email sent to admin@example.com" in r.text
    assert "s3cret-pass" not in r.text
    assert len(sink.messages) == 1
    assert "Requests go out from <strong>admin@example.com</strong>" in client.get("/removal/").text
    api = client.get("/removal/api/mailbox").json()
    assert api["smtp_password_set"] and "smtp_password" not in api
    assert client.get("/removal/api/status").json()["mailbox"] == "own"

    remove = client.post(
        "/removal/settings",
        data={"csrf": csrf_from(r.text), "action": "remove"},
        follow_redirects=True,
    )
    assert "Your mailbox was removed" in remove.text
    assert client.get("/removal/api/mailbox").json() is None


def test_non_admin_cannot_use_private_hosts(make_client):
    from pts.auth.passwords import hash_password
    from pts.db import sessionmaker

    client = make_client()

    async def add_user():
        async with sessionmaker()() as s:
            s.add(User(email="bob@example.com", password_hash=hash_password("bob password 1")))
            await s.commit()

    asyncio.run(add_user())
    login(client, "bob@example.com", "bob password 1")
    r = client.put(
        "/removal/api/mailbox",
        json={"from_address": "bob@example.com", "smtp_host": "127.0.0.1", "smtp_password": "x"},
    )
    assert r.status_code == 422 and "private address" in r.json()["detail"]
