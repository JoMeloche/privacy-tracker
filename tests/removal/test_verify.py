import datetime as dt

import httpx
from sqlalchemy import select

from pts.removal.models import ManualTask, RemovalEvent, RemovalRequest, RequestStatus
from pts.removal.service import RemovalService
from pts.removal.verify import ListingCheck, Verdict, check_listing, shows_person, verifiable

from .conftest import FakeForms, FakeMailer


def client(pages):
    def handler(request):
        status, text = pages.get(str(request.url), (404, ""))
        return httpx.Response(status, text=text)

    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def searcher(results=None, fail=False):
    queries = []

    async def search(client, query, options):
        queries.append(query)
        if fail:
            raise RuntimeError("all engines failed")
        return results or [], "searxng"

    search.queries = queries
    return search


def test_shows_person_needs_first_and_last_name(profile):
    assert shows_person("<b>Jane</b> Doe, 36, Los Angeles", profile)
    assert not shows_person("John Doe, Los Angeles", profile)
    assert not shows_person("Janet Doe", profile)


def test_only_brokers_with_listings_are_verified(catalog, profile):
    assert verifiable(catalog.get("spokeo"), profile)
    assert not verifiable(catalog.get("zoominfo"))  # B2B: no public listing to look for


async def test_profile_url_back_online(catalog, profile):
    url = profile.profile_urls["spokeo"][0]
    async with client({url: (200, "Jane Doe age 36")}) as c:
        r = await check_listing(c, catalog.get("spokeo"), profile, search=searcher())
    assert r.verdict is Verdict.present and r.evidence == url


async def test_search_result_on_broker_domain(catalog, profile):
    s = searcher([
        {"url": "https://example.com/jane", "title": "Jane Doe", "description": ""},
        {"url": "https://www.spokeo.com/Jane-Doe/p9", "title": "Jane Doe in CA", "description": ""},
    ])  # fmt: skip
    async with client({}) as c:
        r = await check_listing(c, catalog.get("spokeo"), profile, search=s)
    assert r.verdict is Verdict.present and "spokeo.com" in r.evidence
    assert s.queries == ['site:spokeo.com "Jane Doe"']


async def test_gone_and_unknown(catalog, profile):
    async with client({}) as c:  # listing URL answers 404, search finds nothing
        r = await check_listing(c, catalog.get("spokeo"), profile, search=searcher())
        assert r.verdict is Verdict.gone
        r = await check_listing(c, catalog.get("spokeo"), profile, search=searcher(fail=True))
        assert r.verdict is Verdict.gone  # the 404 is enough
        r = await check_listing(c, catalog.get("radaris"), profile, search=searcher(fail=True))
        assert r.verdict is Verdict.unknown and "search failed" in r.detail


async def completed(session, settings, catalog, clock, user, profile, broker):
    svc = RemovalService(session, settings, catalog, FakeMailer(), FakeForms(), clock=clock)
    camp = await svc.create_campaign(user.id, "Me", profile, [broker])
    await session.commit()
    req = (await session.execute(select(RemovalRequest))).scalars().one()
    req.status = RequestStatus.completed
    req.recheck_at = svc.recheck_after(catalog.get(broker), clock())
    await session.commit()
    return svc, camp, req


def checker(verdict, evidence=None):
    calls = []

    async def check(broker, profile):
        calls.append(broker.id)
        return ListingCheck(verdict, evidence, "test")

    check.calls = calls
    return check


async def test_listing_back_reopens_and_alerts(session, settings, catalog, clock, user, profile):
    days = settings.verify_after_days
    svc, camp, req = await completed(session, settings, catalog, clock, user, profile, "spokeo")
    assert req.recheck_at == clock() + dt.timedelta(days=days)  # not the 90-day resend
    old_ref = req.ref
    check = checker(Verdict.present, "https://www.spokeo.com/Jane-Doe/p9")
    clock.advance(days=days - 1)
    assert await svc.requeue_rechecks(check) == 0 and check.calls == []  # not due yet
    clock.advance(days=2)
    assert await svc.requeue_rechecks(check) == 1
    await session.refresh(req)
    assert req.status is RequestStatus.pending and req.ref != old_ref
    kinds = [e.kind for e in (await session.execute(select(RemovalEvent))).scalars()]
    assert "listing_check" in kinds and "listing_returned" in kinds
    assert [n.event for n in svc.notices] == ["removal.listing_back"]
    assert "spokeo.com/Jane-Doe" in svc.notices[0].body
    assert svc.notices[0].url.endswith(f"/removal/campaigns/{camp.id}")


async def test_still_gone_checks_again_later(session, settings, catalog, clock, user, profile):
    svc, _, req = await completed(session, settings, catalog, clock, user, profile, "spokeo")
    clock.advance(days=46)
    assert await svc.requeue_rechecks(checker(Verdict.gone)) == 0
    await session.refresh(req)
    assert req.status is RequestStatus.completed
    assert req.recheck_at.replace(tzinfo=dt.UTC) == clock() + dt.timedelta(days=45)
    assert svc.notices == []


async def test_cant_tell_becomes_a_to_do(session, settings, catalog, clock, user, profile):
    svc, _, req = await completed(session, settings, catalog, clock, user, profile, "radaris")
    clock.advance(days=46)
    assert await svc.requeue_rechecks(checker(Verdict.unknown)) == 0
    task = (await session.execute(select(ManualTask))).scalars().one()
    assert "still gone" in task.title
    assert [n.event for n in svc.notices] == ["removal.task"]


async def test_brokers_without_listings_are_simply_asked_again(
    session, settings, catalog, clock, user, profile
):
    svc, _, req = await completed(session, settings, catalog, clock, user, profile, "zoominfo")
    check = checker(Verdict.present)
    clock.advance(days=46)
    assert await svc.requeue_rechecks(check) == 0  # its 90 days are not up
    clock.advance(days=45)
    assert await svc.requeue_rechecks(check) == 1 and check.calls == []
    await session.refresh(req)
    assert req.status is RequestStatus.pending


async def test_reply_raises_a_notice(session, settings, catalog, clock, user, profile):
    from pts.removal.replies import IncomingEmail

    svc = RemovalService(session, settings.model_copy(update={"dry_run": False}), catalog,
                         FakeMailer(), FakeForms(), clock=clock)  # fmt: skip
    camp = await svc.create_campaign(user.id, "Me", profile, ["spyfly"])
    await session.commit()
    await svc.run_campaign(camp.id)
    req = (await session.execute(select(RemovalRequest))).scalars().one()
    svc.notices.clear()
    await svc.ingest(
        [IncomingEmail(message_id="<r@x>", from_addr="help@spyfly.com",
                       subject=f"Re: [Ref {req.ref}]", text="Your data has been deleted.")]
    )  # fmt: skip
    assert [n.event for n in svc.notices] == ["removal.reply"]
    assert svc.notices[0].title.endswith("answered your removal request")


async def test_daily_job_checks_listings_and_sends_alerts(
    session, settings, catalog, clock, user, profile, monkeypatch
):
    import pts.removal.jobs as jobs
    from pts.monitoring.models import Alert

    svc, _, req = await completed(session, settings, catalog, clock, user, profile, "spokeo")
    req.recheck_at = dt.datetime.now(dt.UTC) - dt.timedelta(hours=1)
    req_id = req.id
    await session.commit()

    async def found(http, broker, profile, options):
        return ListingCheck(Verdict.present, "https://www.spokeo.com/Jane-Doe/p9", "test")

    monkeypatch.setattr(jobs, "check_listing", found)
    monkeypatch.setattr(jobs, "get_catalog", lambda: catalog)
    monkeypatch.setattr(jobs, "get_settings", lambda: settings)
    await jobs.send_removal_followups({})
    alerts = (await session.execute(select(Alert))).scalars().all()
    assert any(a.event == "removal.listing_back" for a in alerts)
    session.expire_all()
    req = await session.get(RemovalRequest, req_id)
    assert req.status is not RequestStatus.completed  # reopened and sent again
