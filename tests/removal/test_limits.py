"""Each user's own daily email limit."""

import asyncio

import pytest

from pts.models import Role, User
from pts.removal.catalog import builtin_catalog, with_fdb
from pts.removal.limits import LimitError, email_limit, save_email_limit
from pts.removal.mailbox import save_mailbox
from pts.removal.service import RemovalService

from .conftest import FakeForms, FakeMailer
from .test_fdb import email_ids
from .test_mailbox import box_in
from .test_pages import csrf_from, login


async def test_default_then_own_choice(session, settings, user):
    lim = await email_limit(session, settings, user.id)
    assert (lim.per_day, lim.chosen, lim.default) == (10, None, 10)
    await save_mailbox(session, settings, user.id, box_in())
    for value, per_day in ((50, 50), (0, 0), (3, 3), (None, 10)):
        assert (await save_email_limit(session, settings, user.id, value)).per_day == per_day
    for bad in (-1, 2001):
        with pytest.raises(LimitError):
            await save_email_limit(session, settings, user.id, bad)


async def test_shared_address_only_admins_go_above_the_default(session, settings, user):
    assert (await save_email_limit(session, settings, user.id, 4)).per_day == 4
    for higher in (11, 0):  # 0 is no limit
        with pytest.raises(LimitError):
            await save_email_limit(session, settings, user.id, higher)
    admin = User(email="root@x.org", role=Role.admin)
    session.add(admin)
    await session.commit()
    assert (await save_email_limit(session, settings, admin.id, 40)).per_day == 40


async def test_removing_the_mailbox_brings_the_server_cap_back(session, settings, user):
    box = await save_mailbox(session, settings, user.id, box_in())
    await save_email_limit(session, settings, user.id, 100)
    await session.delete(box)
    await session.commit()
    lim = await email_limit(session, settings, user.id)
    assert (lim.per_day, lim.chosen) == (10, 100)


async def test_raising_the_limit_releases_waiting_requests(session, settings, clock, user, profile):
    full_catalog = with_fdb(builtin_catalog())
    ids = email_ids(full_catalog, 6)
    mailer = FakeMailer()
    live = settings.model_copy(update={"dry_run": False})

    def service():  # each job run builds a new one
        return RemovalService(session, live, full_catalog, mailer, FakeForms(), clock=clock)

    await save_mailbox(session, settings, user.id, box_in())
    await save_email_limit(session, settings, user.id, 2)
    camp = await service().create_campaign(user.id, "Me", profile, ids)
    await session.commit()
    await service().run_campaign(camp.id)
    assert len(mailer.sent) == 2
    await save_email_limit(session, settings, user.id, 5)
    await service().continue_waiting()
    assert len(mailer.sent) == 5
    await save_email_limit(session, settings, user.id, 0)
    await service().continue_waiting()
    assert len(mailer.sent) == 6


def test_settings_page_saves_the_limit(make_client):
    client = make_client()
    login(client)

    def save(value):
        page = client.get("/removal/settings")
        assert "Daily email limit" in page.text
        return client.post(
            "/removal/settings",
            data={"csrf": csrf_from(page.text), "action": "limit", "max_emails_per_day": value},
            follow_redirects=True,
        ).text

    assert "Email limit saved: up to 25 emails a day." in save("25")
    assert "Up to 25 emails go out per day" in client.get("/removal/new").text
    assert "must be a whole number" in save("lots")
    assert "Choose a number from 0 to 2000" in save("9999")
    assert client.get("/removal/api/email-limit").json()["max_emails_per_day"] == 25
    assert "Email limit saved: no daily limit." in save("0")
    assert "There is no daily limit" in client.get("/removal/new").text
    assert "up to 10 emails a day" in save("")


def test_api_limit_for_a_non_admin(make_client):
    from pts.auth.passwords import hash_password
    from pts.db import sessionmaker

    client = make_client()

    async def add_user():
        async with sessionmaker()() as s:
            s.add(User(email="bob@example.com", password_hash=hash_password("bob password 1")))
            await s.commit()

    asyncio.run(add_user())
    login(client, "bob@example.com", "bob password 1")
    url = "/removal/api/email-limit"
    assert client.put(url, json={"max_emails_per_day": 20}).status_code == 422
    assert client.put(url, json={"max_emails_per_day": 5}).json() == {
        "max_emails_per_day": 5,
        "chosen": 5,
        "server_default": 10,
    }
