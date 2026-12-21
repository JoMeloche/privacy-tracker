"""f*ck_data_brokers integration: company list, groups, daily limit, bounces, update command."""

import json

import httpx
import pytest
from sqlalchemy import select

from pts.removal import fdb
from pts.removal.catalog import builtin_catalog, fdb_catalog, with_fdb
from pts.removal.cli import update_brokers
from pts.removal.models import ManualTask, RemovalRequest, RequestStatus, TaskKind
from pts.removal.profile import Address
from pts.removal.replies import IncomingEmail
from pts.removal.service import DAILY_LIMIT_REASON, RemovalService

from .conftest import FakeForms, FakeMailer


@pytest.fixture(scope="module")
def full_catalog():
    return with_fdb(builtin_catalog())


def make(session, settings, catalog, clock, mailer=None, **over):
    s = settings.model_copy(update={"dry_run": False, **over})
    return RemovalService(session, s, catalog, mailer or FakeMailer(), FakeForms(), clock=clock)


def email_ids(catalog, n):
    return [
        b.id
        for b in catalog.in_group("data_brokers", None)
        if b.methods[0].type == "email" and not b.places
    ][:n]


def test_upstream_list_loads_without_duplicates(full_catalog):
    upstream = [b for b in full_catalog.brokers if b.id.startswith("fdb-")]
    assert len(upstream) > 900
    domains = [d for b in full_catalog.brokers for d in b.domains]
    assert len(domains) == len(set(domains))  # same_as and curated overlaps were skipped
    assert all(b.methods for b in upstream)
    assert {b.category for b in upstream} == {
        "registered_broker",
        "international_broker",
        "platform",
        "telecom",
    }


def test_groups_follow_where_the_person_lives(full_catalog):
    us = full_catalog.in_group("data_brokers", "california")
    eu = full_catalog.in_group("data_brokers", "eu")
    assert all(not b.places or "california" in b.places for b in us)
    assert any("eu" in b.places for b in eu) and not any(b.places == ["uk"] for b in eu)
    assert full_catalog.in_group("platforms", "eu")
    assert full_catalog.in_group("telecom", "california")


def test_curated_brokers_get_the_registered_privacy_email_as_a_last_route(full_catalog):
    spokeo = full_catalog.get("spokeo")
    assert [m.type.value for m in spokeo.methods] == ["web_form", "email"]
    assert spokeo.methods[-1].email == "customercare@spokeo.com"
    assert spokeo.methods[-1].required_fields == ["full_name", "email"]
    # An address the curated entry already uses isn't added twice.
    intelius = full_catalog.get("intelius")
    assert [m.email for m in intelius.methods].count("support@mailer.intelius.com") == 1
    assert len(full_catalog.get("pimeyes").methods) == 1  # no registered email: unchanged


async def test_email_instead_of_a_to_do_when_a_form_needs_a_person(
    session, settings, full_catalog, clock, user, profile
):
    p = profile.model_copy(update={"profile_urls": {}})  # no listing URL for Spokeo's form
    mailer = FakeMailer()
    svc = make(session, settings, full_catalog, clock, mailer)
    camp = await svc.create_campaign(user.id, "Me", p, ["spokeo", "whitepages", "pimeyes"])
    await session.commit()
    await svc.run_campaign(camp.id)
    camp = await svc.load_campaign(camp.id)
    by = {r.broker_id: r for r in camp.requests}
    assert by["spokeo"].status is RequestStatus.sent
    assert by["spokeo"].to_address == "customercare@spokeo.com"
    assert by["whitepages"].status is RequestStatus.sent  # manual-only broker, emailed instead
    assert by["pimeyes"].status is RequestStatus.manual  # nothing to email: still a to-do
    assert sorted(m.to for m in mailer.sent) == ["customercare@spokeo.com", "legal@whitepages.com"]
    assert not by["spokeo"].tasks and not by["whitepages"].tasks


def test_default_campaign_skips_apps_and_phone_companies(
    session, settings, full_catalog, clock, profile
):
    svc = make(session, settings, full_catalog, clock)
    ids = svc.default_broker_ids(profile)
    cats = {full_catalog.get(i).category for i in ids if i.startswith("fdb-")}
    assert "platform" not in cats and "telecom" not in cats
    assert "spokeo" in ids and len(ids) > 500


async def test_daily_email_limit_holds_the_rest_until_tomorrow(
    session, settings, full_catalog, clock, user, profile
):
    mailer = FakeMailer()
    ids = email_ids(full_catalog, 5)
    svc = make(session, settings, full_catalog, clock, mailer, max_emails_per_day=3)
    camp = await svc.create_campaign(user.id, "Me", profile, ids)
    await session.commit()
    await svc.run_campaign(camp.id)
    rows = (
        (await session.execute(select(RemovalRequest).where(RemovalRequest.campaign_id == camp.id)))
        .scalars()
        .all()
    )
    assert sorted(r.status for r in rows).count(RequestStatus.sent) == 3
    waiting = [r for r in rows if r.status is RequestStatus.pending]
    assert len(waiting) == 2 and all(r.status_reason == DAILY_LIMIT_REASON for r in waiting)

    # an hour later: still over the limit
    clock.advance(hours=1)
    svc = make(session, settings, full_catalog, clock, mailer, max_emails_per_day=3)
    assert await svc.continue_waiting() == 1
    assert len(mailer.sent) == 3
    # the next day the rest go out
    clock.advance(days=1)
    svc = make(session, settings, full_catalog, clock, mailer, max_emails_per_day=3)
    await svc.continue_waiting()
    assert len(mailer.sent) == 5
    for r in waiting:
        await session.refresh(r)
        assert r.status is RequestStatus.sent


async def test_upstream_letter_and_bounce_falls_back_to_privacy_page(
    session, settings, full_catalog, clock, user, profile
):
    mailer = FakeMailer()
    bid = email_ids(full_catalog, 1)[0]
    broker = full_catalog.get(bid)
    svc = make(session, settings, full_catalog, clock, mailer)
    camp = await svc.create_campaign(user.id, "Me", profile, [bid])
    await session.commit()
    await svc.run_campaign(camp.id)
    sent = mailer.sent[0]
    assert sent.to == broker.methods[0].email
    assert "1798.105" in sent.body and "not just a single listing" in sent.body
    assert "Jane Doe" in sent.subject

    req = (await session.execute(select(RemovalRequest))).scalars().one()
    bounce = IncomingEmail(
        message_id="<b1@mx.example>",
        from_addr="mailer-daemon@mx.example",
        subject="Undeliverable: " + sent.subject,
        text="550 5.1.1 user unknown",
    )
    assert await svc.ingest([bounce]) == 1
    await session.refresh(req)
    assert req.status is RequestStatus.manual and req.status_reason == "email bounced"
    assert req.next_followup_at is None
    task = (await session.execute(select(ManualTask))).scalars().one()
    assert task.kind is TaskKind.other and task.url == str(broker.methods[1].url)


async def test_escalation_explains_how_to_complain(
    session, settings, full_catalog, clock, user, profile
):
    eu = profile.model_copy(update={"addresses": [Address(city="Paris", country="FR")]})
    svc = make(session, settings, full_catalog, clock, max_followups=0)
    camp = await svc.create_campaign(user.id, "Me", eu, email_ids(full_catalog, 1))
    await session.commit()
    await svc.run_campaign(camp.id)
    req = (await session.execute(select(RemovalRequest))).scalars().one()
    assert req.law == "gdpr"
    clock.advance(days=40)
    await svc.send_due_followups()
    task = (await session.execute(select(ManualTask))).scalars().one()
    assert task.kind is TaskKind.escalate and "edpb.europa.eu" in task.instructions


def test_legacy_law_codes_still_work():
    assert fdb.normalize_law("generic") == "policy"
    assert fdb.deadline_days("us_state") == 45
    assert fdb.deadline_days(None) == 30


def _client(payload, status=200):
    def handler(request):
        assert request.url.host == "raw.githubusercontent.com"
        return httpx.Response(status, content=payload)

    return httpx.Client(transport=httpx.MockTransport(handler))


def test_update_brokers_writes_a_valid_copy(tmp_path):
    raw = fdb.bundled_path().read_bytes()
    out = tmp_path / "fdb.json"
    assert update_brokers(str(out), http=_client(raw)) == 0
    assert json.loads(out.read_text())["brokers"]
    assert len(fdb_catalog(builtin_catalog(), out).brokers) > 900


@pytest.mark.parametrize("payload,status", [(b"{}", 200), (b"nope", 200), (b"", 500)])
def test_update_brokers_keeps_the_old_copy_on_bad_download(tmp_path, payload, status):
    out = tmp_path / "fdb.json"
    out.write_text("old")
    assert update_brokers(str(out), http=_client(payload, status)) == 1
    assert out.read_text() == "old"
