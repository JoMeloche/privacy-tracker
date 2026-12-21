import datetime as dt

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from pts.models import AuditLog
from pts.removal.forms import FormOutcome
from pts.removal.models import (
    ManualTask,
    RemovalEvent,
    RemovalRequest,
    RequestStatus,
    TaskKind,
    TaskStatus,
)
from pts.removal.profile import generate_key
from pts.removal.replies import IncomingEmail
from pts.removal.service import RemovalService

from .conftest import FakeForms, FakeMailer


def make(session, settings, catalog, clock, mailer=None, forms=None, http=None, live=True):
    s = settings.model_copy(update={"dry_run": not live})
    return RemovalService(
        session,
        s,
        catalog,
        mailer or FakeMailer(dry_run=not live),
        forms or FakeForms(),
        http=http,
        clock=clock,
    )


async def reqs(session, camp_id):
    q = select(RemovalRequest).where(RemovalRequest.campaign_id == camp_id)
    return {r.broker_id: r for r in (await session.execute(q)).scalars().all()}


async def test_campaign_routes_each_broker(session, settings, catalog, clock, user, profile):
    mailer, forms = FakeMailer(), FakeForms()
    svc = make(session, settings, catalog, clock, mailer, forms)
    camp = await svc.create_campaign(
        user.id,
        "Me",
        profile,
        ["spyfly", "spokeo", "radaris", "whitepages", "pimeyes", "ca-drop", "zoominfo"],
    )
    await session.commit()
    await svc.run_campaign(camp.id)
    r = await reqs(session, camp.id)
    # email route: CCPA letter (CA resident) with deadline clock started
    assert r["spyfly"].status is RequestStatus.sent and r["spyfly"].law == "ccpa"
    assert r["spyfly"].deadline_at.date() == (clock.t + dt.timedelta(days=45)).date()
    assert mailer.sent[0].to == "support@spyfly.com" and r["spyfly"].ref in mailer.sent[0].subject
    # web form with email confirmation
    assert r["spokeo"].status is RequestStatus.awaiting_confirmation
    assert forms.calls.count("spokeo") == 1
    # radaris: form has captcha and no profile URL; email route works with name/city/state
    assert r["radaris"].status is RequestStatus.sent and r["radaris"].method_type == "email"
    # phone/ID/platform checks become manual tasks
    for bid, kind in [
        ("whitepages", TaskKind.phone_verification),
        ("pimeyes", TaskKind.id_verification),
        ("ca-drop", TaskKind.platform),
    ]:
        assert r[bid].status is RequestStatus.manual
        tasks = (
            (await session.execute(select(ManualTask).where(ManualTask.request_id == r[bid].id)))
            .scalars()
            .all()
        )
        assert [t.kind for t in tasks] == [kind]
    actions = (await session.execute(select(AuditLog.action))).scalars().all()
    assert "removal.email_sent" in actions and "removal.campaign_created" in actions


async def test_dry_run_sends_nothing(session, settings, catalog, clock, user, profile):
    from pts.removal.mailer import make_mailer

    s = settings.model_copy(update={"dry_run": True})
    mailer = make_mailer(s)
    forms = FakeForms(outcome=FormOutcome.dry_run)
    svc = RemovalService(session, s, catalog, mailer, forms, clock=clock)
    camp = await svc.create_campaign(user.id, "Me", profile, ["spyfly", "spokeo"])
    await session.commit()
    await svc.run_campaign(camp.id)
    r = await reqs(session, camp.id)
    assert {x.status for x in r.values()} == {RequestStatus.dry_run}
    assert r["spyfly"].sent_at is None and len(mailer.outbox) == 1  # rendered only


async def test_missing_info_then_profile_update(session, settings, catalog, clock, user, profile):
    p = profile.model_copy(update={"profile_urls": {}})
    svc = make(session, settings, catalog, clock)
    camp = await svc.create_campaign(user.id, "Me", p, ["spokeo"])
    await session.commit()
    await svc.run_campaign(camp.id)
    r = (await reqs(session, camp.id))["spokeo"]
    assert r.status is RequestStatus.needs_info
    camp = await svc.load_campaign(camp.id)
    assert camp.requests[0].tasks[0].payload["fields"] == ["profile_url"]
    await svc.update_profile(camp, profile)
    await session.commit()
    await svc.run_campaign(camp.id)
    camp = await svc.load_campaign(camp.id)
    assert camp.requests[0].status is RequestStatus.awaiting_confirmation
    assert camp.requests[0].tasks[0].status is TaskStatus.done


async def test_form_failure_falls_back_to_manual(session, settings, catalog, clock, user, profile):
    svc = make(
        session,
        settings,
        catalog,
        clock,
        forms=FakeForms(FormOutcome.manual, "bot protection page"),
    )
    camp = await svc.create_campaign(user.id, "Me", profile, ["spokeo"])
    await session.commit()
    await svc.run_campaign(camp.id)
    camp = await svc.load_campaign(camp.id)
    r = camp.requests[0]
    assert r.status is RequestStatus.manual and "bot protection" in r.status_reason
    assert r.tasks[0].url == "https://www.spokeo.com/optout"


async def test_smtp_failure_marks_failed(session, settings, catalog, clock, user, profile):
    svc = make(session, settings, catalog, clock, mailer=FakeMailer(fail=True))
    camp = await svc.create_campaign(user.id, "Me", profile, ["spyfly"])
    await session.commit()
    await svc.run_campaign(camp.id)
    assert (await reqs(session, camp.id))["spyfly"].status is RequestStatus.failed


async def sent_campaign(session, settings, catalog, clock, user, profile, brokers, **kw):
    svc = make(session, settings, catalog, clock, **kw)
    camp = await svc.create_campaign(user.id, "Me", profile, brokers)
    await session.commit()
    await svc.run_campaign(camp.id)
    return svc, camp


async def test_reply_matched_by_ref_completes(session, settings, catalog, clock, user, profile):
    svc, camp = await sent_campaign(session, settings, catalog, clock, user, profile, ["spyfly"])
    r = (await reqs(session, camp.id))["spyfly"]
    reply = IncomingEmail(
        message_id="<r1@spyfly.com>",
        from_addr="help@zendesk.example",
        subject=f"Re: CCPA request [Ref {r.ref}]",
        text="Your data has been deleted.",
    )
    assert await svc.ingest([reply, reply]) == 1  # second copy de-duplicated
    await session.refresh(r)
    assert r.status is RequestStatus.completed and r.next_followup_at is None
    assert r.recheck_at is not None


async def test_no_record_reply_closes_the_request_without_a_to_do(
    session, settings, catalog, clock, user, profile
):
    svc, camp = await sent_campaign(session, settings, catalog, clock, user, profile, ["spyfly"])
    r = (await reqs(session, camp.id))["spyfly"]
    reply = IncomingEmail(
        message_id="<n1@spyfly.com>",
        from_addr="privacy@spyfly.com",
        subject=f"Re: request [Ref {r.ref}]",
        text="We were unable to locate any records matching the information you provided.",
    )
    assert await svc.ingest([reply]) == 1
    camp = await svc.load_campaign(camp.id)
    r = camp.requests[0]
    assert r.status is RequestStatus.no_record and r.next_followup_at is None
    assert not [t for t in r.tasks if t.status is TaskStatus.open]


async def test_refusal_still_becomes_a_to_do(session, settings, catalog, clock, user, profile):
    svc, camp = await sent_campaign(session, settings, catalog, clock, user, profile, ["spyfly"])
    r = (await reqs(session, camp.id))["spyfly"]
    reply = IncomingEmail(
        message_id="<n2@spyfly.com>",
        from_addr="privacy@spyfly.com",
        subject=f"Re: request [Ref {r.ref}]",
        text="Your request has been denied.",
    )
    await svc.ingest([reply])
    camp = await svc.load_campaign(camp.id)
    r = camp.requests[0]
    assert r.status is RequestStatus.rejected
    assert [t.kind for t in r.tasks] == [TaskKind.review_reply]


async def test_form_confirmation_matched_by_domain_and_link_opened(
    session, settings, catalog, clock, user, profile
):
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(200, text="Your opt-out request has been confirmed. Success.")

    http = lambda: httpx.AsyncClient(transport=httpx.MockTransport(handler))  # noqa: E731
    svc, camp = await sent_campaign(
        session, settings, catalog, clock, user, profile, ["spokeo"], http=http
    )
    mail = IncomingEmail(
        message_id="<c1@spokeo.com>",
        from_addr="noreply@spokeo.com",
        subject="Confirm your opt-out",
        text="Please click the link below to confirm your opt-out: "
        "https://www.spokeo.com/optout/confirm?t=1 "
        "or https://tracker.evil.example/x",
    )
    assert await svc.ingest([mail]) == 1
    r = (await reqs(session, camp.id))["spokeo"]
    await session.refresh(r)
    assert seen == ["https://www.spokeo.com/optout/confirm?t=1"]
    assert r.status is RequestStatus.sent


async def test_confirmation_link_becomes_task_when_auto_confirm_off(
    session, settings, catalog, clock, user, profile
):
    svc, camp = await sent_campaign(session, settings, catalog, clock, user, profile, ["spokeo"])
    svc.settings = svc.settings.model_copy(update={"auto_confirm_links": False})
    mail = IncomingEmail(
        message_id="<c2@spokeo.com>",
        from_addr="noreply@spokeo.com",
        subject="Confirm",
        text="Click the link below to confirm your removal https://www.spokeo.com/c?t=2",
    )
    await svc.ingest([mail])
    task = (await session.execute(select(ManualTask))).scalars().one()
    assert task.kind is TaskKind.confirm_link and task.url == "https://www.spokeo.com/c?t=2"


async def test_unrelated_mail_ignored(session, settings, catalog, clock, user, profile):
    svc, _ = await sent_campaign(session, settings, catalog, clock, user, profile, ["spyfly"])
    assert await svc.ingest([IncomingEmail("<x@y>", "friend@gmail.com", "hi", "lunch?")]) == 0


async def test_followups_then_escalation(session, settings, catalog, clock, user, profile):
    mailer = FakeMailer()
    svc, camp = await sent_campaign(
        session, settings, catalog, clock, user, profile, ["spyfly"], mailer=mailer
    )
    assert await svc.send_due_followups() == 0
    clock.advance(days=49)  # 45-day CCPA deadline + 3 days grace has passed
    assert await svc.send_due_followups() == 1
    fu = mailer.sent[-1]
    assert (
        fu.in_reply_to == "<m1@example.org>"
        and "Follow-up" in fu.subject
        and "California Privacy Protection Agency" in fu.body
    )
    clock.advance(days=15)
    assert await svc.send_due_followups() == 1
    clock.advance(days=15)
    assert await svc.send_due_followups() == 1  # max_followups reached -> escalate
    assert len(mailer.sent) == 3
    task = (await session.execute(select(ManualTask))).scalars().one()
    assert task.kind is TaskKind.escalate
    clock.advance(days=30)
    assert await svc.send_due_followups() == 0


async def test_form_only_broker_followup_is_a_check_task(
    session, settings, catalog, clock, user, profile
):
    svc, camp = await sent_campaign(session, settings, catalog, clock, user, profile, ["spokeo"])
    clock.advance(days=40)
    await svc.send_due_followups()
    r = (await reqs(session, camp.id))["spokeo"]
    await session.refresh(r)
    assert r.status is RequestStatus.manual


async def test_complete_task_and_recheck(session, settings, catalog, clock, user, profile):
    svc, camp = await sent_campaign(
        session, settings, catalog, clock, user, profile, ["whitepages"]
    )
    task = (await session.execute(select(ManualTask))).scalars().one()
    await session.refresh(task, ["request"])
    await svc.complete_task(task, "completed")
    await session.commit()
    r = (await reqs(session, camp.id))["whitepages"]
    old_ref = r.ref
    assert r.status is RequestStatus.completed
    clock.advance(days=91)
    assert await svc.requeue_rechecks() == 1
    await session.refresh(r)
    assert r.status is RequestStatus.pending and r.ref != old_ref


async def test_profile_encrypted_at_rest(session, settings, catalog, clock, user, profile):
    s = settings.model_copy(update={"profile_key": SecretStr(generate_key())})
    svc = RemovalService(session, s, catalog, FakeMailer(), FakeForms(), clock=clock)
    camp = await svc.create_campaign(user.id, "Me", profile, ["spyfly"])
    await session.commit()
    assert "Jane" not in camp.profile_blob
    assert svc.profile_of(camp) == profile


async def test_unknown_broker_rejected(session, settings, catalog, clock, user, profile):
    with pytest.raises(KeyError):
        await make(session, settings, catalog, clock).create_campaign(
            user.id, "x", profile, ["nope"]
        )


async def test_events_recorded(session, settings, catalog, clock, user, profile):
    await sent_campaign(session, settings, catalog, clock, user, profile, ["spyfly"])
    kinds = [e.kind for e in (await session.execute(select(RemovalEvent))).scalars()]
    assert "email_sent" in kinds and "status" in kinds
