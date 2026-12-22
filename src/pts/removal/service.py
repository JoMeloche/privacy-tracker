"""Orchestrates removal requests: choose a method, send, track, follow up."""

from __future__ import annotations

import datetime as dt
import logging
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from pts import audit

from . import fdb
from .catalog import BROKER_GROUPS, Broker, Catalog, Field_, MethodType, RemovalMethod, site_broker
from .config import RemovalSettings
from .forms import SUCCESS_TEXT, FormEngine, FormOutcome
from .letters import new_ref, regulator_name, render_followup, render_request
from .limits import email_limit
from .mailbox import MailboxError, effective_settings
from .mailer import Mailer, MailerError, OutgoingEmail, SentEmail, make_mailer
from .models import (
    OPEN_STATUSES,
    ManualTask,
    RemovalCampaign,
    RemovalEvent,
    RemovalMailbox,
    RemovalRequest,
    RequestStatus,
    TaskKind,
    TaskStatus,
)
from .profile import ProfileCipher, SubjectProfile
from .replies import IncomingEmail, ReplyKind, classify, extract_links
from .verify import ListingCheck, Verdict, verifiable

log = logging.getLogger(__name__)
# (broker, profile) -> is the listing back? See pts.removal.verify.check_listing.
ListingChecker = Callable[[Broker, SubjectProfile], Awaitable[ListingCheck]]
DAILY_LIMIT_REASON = "waiting: daily email limit reached, sends on the next run"

# Task titles for sites that came from a scan rather than the catalog.
SITE_TASK_TITLES = {
    "site": "Ask {} to remove your listing",
    "account": "Review your account on {}",
    "breach": "Ask {} to delete your data (breached service)",
}


class _FailingMailer:
    """Stands in when a user's mailbox can't be used, so each request fails with the reason."""

    def __init__(self, reason: str):
        self.reason = reason

    async def send(self, mail: OutgoingEmail) -> SentEmail:
        raise MailerError(self.reason)


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def _aware(d: dt.datetime | None) -> dt.datetime | None:
    # SQLite returns naive datetimes; treat them as UTC.
    return d.replace(tzinfo=dt.UTC) if d is not None and d.tzinfo is None else d


class RemovalService:
    def __init__(
        self,
        session: AsyncSession,
        settings: RemovalSettings,
        catalog: Catalog,
        mailer: Mailer | None = None,
        forms: FormEngine | None = None,
        http: Callable[[], httpx.AsyncClient] | None = None,
        clock: Callable[[], dt.datetime] = utcnow,
        mailer_factory: Callable[[RemovalSettings], Mailer] = make_mailer,
    ):
        self.s = session
        self.settings = settings
        self.catalog = catalog
        # A fixed mailer (tests) is used for everyone; otherwise each campaign owner's
        # own mailbox is used, falling back to the server settings.
        self.mailer = mailer
        self.mailer_factory = mailer_factory
        self._mailers: dict[uuid.UUID, Mailer] = {}
        self._budget: dict[uuid.UUID, int] = {}
        self.forms = forms or FormEngine(settings)
        self.http = http or (lambda: httpx.AsyncClient(follow_redirects=True, timeout=30))
        self.now = clock
        self.cipher = ProfileCipher(
            settings.profile_key.get_secret_value() if settings.profile_key else None
        )
        # Alerts for the owner (replies, new to-dos, listings back), sent by the job that
        # used this service through pts.monitoring.notify.deliver.
        self.notices: list[Any] = []

    def _notice(self, owner_id: uuid.UUID, event: str, title: str, body: str, path: str) -> None:
        try:
            from pts.monitoring.notify import Notice, link
        except ImportError:  # monitoring is optional for the removal module
            return
        self.notices.append(Notice(owner_id, event, title, body, link(path)))

    def recheck_after(self, broker: Broker, now: dt.datetime) -> dt.datetime:
        """When to look again after a removal: soon for brokers with public listings
        (they relist people), otherwise after the broker's ``recheck_days``."""
        if self.settings.verify_listings and verifiable(broker):
            return now + dt.timedelta(days=self.settings.verify_after_days)
        return now + dt.timedelta(days=broker.recheck_days)

    async def email_budget(self, owner_id: uuid.UUID) -> int:
        """Emails this owner may still send in the current 24 hours (dry runs don't count)."""
        if owner_id not in self._budget:
            cap = (await email_limit(self.s, self.settings, owner_id)).per_day
            if cap <= 0:
                self._budget[owner_id] = 1 << 30
                return self._budget[owner_id]
            since = self.now() - dt.timedelta(days=1)
            q = (
                select(RemovalEvent.detail)
                .join(RemovalRequest, RemovalEvent.request_id == RemovalRequest.id)
                .join(RemovalCampaign, RemovalRequest.campaign_id == RemovalCampaign.id)
                .where(
                    RemovalCampaign.owner_id == owner_id,
                    RemovalEvent.kind.in_(("email_sent", "followup_sent")),
                    RemovalEvent.at >= since,
                )
            )
            used = sum(
                1 for (d,) in (await self.s.execute(q)).all() if not (d or {}).get("dry_run")
            )
            self._budget[owner_id] = cap - used
        return self._budget[owner_id]

    def _spend(self, owner_id: uuid.UUID, dry_run: bool) -> None:
        if not dry_run and owner_id in self._budget:
            self._budget[owner_id] -= 1

    async def mailer_for(self, owner_id: uuid.UUID) -> Mailer:
        if self.mailer is not None:
            return self.mailer
        if owner_id not in self._mailers:
            box = await self.s.get(RemovalMailbox, owner_id)
            try:
                eff = effective_settings(self.settings, box)
            except MailboxError as e:
                self._mailers[owner_id] = _FailingMailer(str(e))
            else:
                if not eff.from_address and not eff.dry_run:
                    msg = "no sending email set up: add one under Data removal > Email settings"
                    self._mailers[owner_id] = _FailingMailer(msg)
                else:
                    self._mailers[owner_id] = self.mailer_factory(eff)
        return self._mailers[owner_id]

    # ------------------------------------------------------------ campaigns
    def default_broker_ids(self, profile: SubjectProfile) -> list[str]:
        """Curated brokers plus the groups checked by default, for where the person lives."""
        place = fdb.place_of(profile)
        ids = [b.id for b in self.catalog.curated()]
        for group, (_, _, checked) in BROKER_GROUPS.items():
            if checked:
                ids += [b.id for b in self.catalog.in_group(group, place)]
        return list(dict.fromkeys(ids))

    async def create_campaign(
        self,
        owner_id: uuid.UUID,
        name: str,
        profile: SubjectProfile,
        broker_ids: Sequence[str] | None = None,
    ) -> RemovalCampaign:
        ids = list(dict.fromkeys(broker_ids or [])) or self.default_broker_ids(profile)
        for bid in ids:
            self.catalog.get(bid)  # KeyError for unknown ids
        camp = RemovalCampaign(owner_id=owner_id, name=name, profile_blob=self.cipher.dump(profile))
        camp.requests = [
            RemovalRequest(broker_id=bid, ref=new_ref(), message_ids=[]) for bid in ids
        ]
        self.s.add(camp)
        await self.s.flush()
        await audit.record(
            self.s,
            "removal.campaign_created",
            commit=False,
            user_id=owner_id,
            target=f"removal_campaign:{camp.id}",
            detail={"brokers": ids},
        )
        return camp

    def profile_of(self, camp: RemovalCampaign) -> SubjectProfile:
        return self.cipher.load(camp.profile_blob)

    async def update_profile(self, camp: RemovalCampaign, profile: SubjectProfile) -> None:
        camp.profile_blob = self.cipher.dump(profile)
        # Requests blocked on missing info can be retried now.
        for r in camp.requests:
            if r.status is RequestStatus.needs_info:
                r.status = RequestStatus.pending
                for t in r.tasks:
                    if t.kind is TaskKind.missing_info and t.status is TaskStatus.open:
                        t.status, t.completed_at = TaskStatus.done, self.now()

    async def load_campaign(self, campaign_id: uuid.UUID) -> RemovalCampaign:
        q = (
            select(RemovalCampaign)
            .where(RemovalCampaign.id == campaign_id)
            .options(selectinload(RemovalCampaign.requests).selectinload(RemovalRequest.tasks))
        )
        return (await self.s.execute(q)).scalar_one()

    async def continue_waiting(self) -> int:
        """Run campaigns that have requests held back by the daily email limit."""
        q = select(RemovalRequest.campaign_id).where(
            RemovalRequest.status == RequestStatus.pending,
            RemovalRequest.status_reason == DAILY_LIMIT_REASON,
        )
        ids = list(dict.fromkeys((await self.s.execute(q)).scalars().all()))
        for cid in ids:
            await self.run_campaign(cid)
        return len(ids)

    async def run_campaign(self, campaign_id: uuid.UUID) -> None:
        camp = await self.load_campaign(campaign_id)
        profile = self.profile_of(camp)
        for req in camp.requests:
            if req.status is RequestStatus.pending:
                try:
                    await self.process(req, camp, profile)
                except Exception as e:  # one broker failing must not stop the rest
                    log.exception("removal request %s failed", req.id)
                    await self._set(req, RequestStatus.failed, f"{type(e).__name__}: {e}")
                await self.s.commit()

    # -------------------------------------------------------------- process
    async def process(
        self, req: RemovalRequest, camp: RemovalCampaign, profile: SubjectProfile
    ) -> None:
        broker = self.catalog.get(req.broker_id)
        reasons: list[str] = []
        missing: set[Field_] = set()
        for method in broker.methods:
            if not method.automatable:
                continue
            gaps = profile.missing(method.required_fields, broker.id)
            if gaps:
                missing.update(gaps)
                reasons.append(f"{method.type}: missing {', '.join(gaps)}")
                continue
            if method.type is MethodType.email:
                if not self.settings.dry_run and await self.email_budget(camp.owner_id) <= 0:
                    await self._set(req, RequestStatus.pending, DAILY_LIMIT_REASON)
                    return
                await self._send_email(req, camp, broker, method, profile)
                return
            if method.type is MethodType.web_form:
                if await self._submit_form(req, camp, broker, method, profile, reasons):
                    return
        # Nothing automatable worked: hand over to the user.
        await self._manual_fallback(req, camp, broker, profile, reasons, missing)

    async def _send_email(self, req, camp, broker: Broker, method: RemovalMethod, profile) -> None:
        letter = render_request(broker, method, profile, ref=req.ref)
        try:
            mailer = await self.mailer_for(camp.owner_id)
            sent = await mailer.send(
                OutgoingEmail(to=method.email, subject=letter.subject, body=letter.body)
            )
        except MailerError as e:
            await self._set(req, RequestStatus.failed, f"email not sent: {e}")
            await self._event(req, "error", {"stage": "email", "error": str(e)})
            return
        now = self.now()
        self._spend(camp.owner_id, sent.dry_run)
        req.method_type, req.law, req.to_address = method.type.value, letter.law, method.email
        req.subject, req.body = letter.subject, letter.body
        req.message_ids = [*req.message_ids, sent.message_id]
        await self._event(
            req,
            "email_sent",
            {"to": method.email, "law": letter.law, "dry_run": sent.dry_run},
            message_id=sent.message_id,
        )
        await audit.record(
            self.s,
            "removal.email_dry_run" if sent.dry_run else "removal.email_sent",
            commit=False,
            user_id=camp.owner_id,
            target=f"removal_request:{req.id}",
            detail={"broker": broker.id, "to": method.email, "law": letter.law},
        )
        if sent.dry_run:
            await self._set(req, RequestStatus.dry_run, "dry run: email rendered, not sent")
            return
        self._start_clock(req, letter.law, now)
        await self._set(req, RequestStatus.sent, None)

    async def _submit_form(self, req, camp, broker, method, profile, reasons: list[str]) -> bool:
        res = await self.forms.submit(broker, method, profile, evidence_prefix=f"{req.ref}-")
        await self._event(
            req,
            "form_" + res.outcome.value,
            {
                "url": str(method.url),
                "reason": res.reason,
                "fields": sorted(res.filled),
                "confirmed": res.confirmed,
                "evidence": res.evidence,
                "final_url": res.final_url,
            },
        )
        if res.outcome in (FormOutcome.manual, FormOutcome.failed):
            reasons.append(f"web form: {res.reason}")
            return False
        req.method_type, req.to_address = method.type.value, str(method.url)
        req.law = "policy"
        await audit.record(
            self.s,
            "removal.form_dry_run"
            if res.outcome is FormOutcome.dry_run
            else "removal.form_submitted",
            commit=False,
            user_id=camp.owner_id,
            target=f"removal_request:{req.id}",
            detail={"broker": broker.id, "url": str(method.url), "confirmed": res.confirmed},
        )
        if res.outcome is FormOutcome.dry_run:
            await self._set(req, RequestStatus.dry_run, res.reason)
            return True
        self._start_clock(req, "policy", self.now())
        if method.email_confirmation:
            await self._set(
                req,
                RequestStatus.awaiting_confirmation,
                "waiting for the broker's confirmation email",
            )
        else:
            await self._set(req, RequestStatus.sent, res.reason or None)
        return True

    async def _manual_fallback(self, req, camp, broker: Broker, profile, reasons, missing) -> None:
        manual = [m for m in broker.methods if not m.automatable]
        automatable_blocked_only_by_missing = (
            missing and not manual and all("missing" in r for r in reasons)
        )
        if automatable_blocked_only_by_missing:
            fields = sorted(f.value for f in missing)
            await self._task(
                req,
                camp,
                TaskKind.missing_info,
                f"{broker.name}: add {', '.join(fields)} to the profile",
                "This broker needs more details to find your record. "
                "Add them to the campaign profile "
                "and the request is retried automatically."
                + (
                    " Find your listing URL by searching your name on the broker's site."
                    if "profile_url" in fields
                    else ""
                ),
                str(broker.search_url or broker.url),
                {"fields": fields},
            )
            await self._set(req, RequestStatus.needs_info, "; ".join(reasons))
            return
        method = manual[0] if manual else next(m for m in broker.methods)
        kind = (
            TaskKind.platform
            if method.type is MethodType.platform
            else TaskKind.id_verification
            if method.id_verification
            else TaskKind.phone_verification
            if method.phone_verification
            else TaskKind.captcha
            if method.captcha or any("captcha" in r for r in reasons)
            else TaskKind.other
        )
        url = (
            str(method.url)
            if method.url
            else (f"mailto:{method.email}" if method.email else str(broker.url))
        )
        steps = (
            method.instructions
            or "Open the link, fill in the form with the values below and submit it."
        )
        if reasons:
            steps += "\n\nAutomation stopped because: " + "; ".join(reasons)
        fields = [f.value for f in method.required_fields] or ["full_name", "email"]
        site_kind = broker.id.split("-", 1)[0] if site_broker(broker.id) else None
        title = SITE_TASK_TITLES.get(site_kind, "Finish the opt-out on {}").format(broker.name)
        if site_kind:
            # Sites added from a scan: open the exact page the scan found.
            url = profile.value(Field_.profile_url, broker.id) or url
        await self._task(
            req,
            camp,
            kind,
            title,
            steps,
            url,
            {"fields": fields, "search_url": str(broker.search_url) if broker.search_url else None},
        )
        req.method_type = method.type.value
        await self._set(
            req, RequestStatus.manual, "; ".join(reasons) or f"{method.type} needs a person"
        )

    def _start_clock(self, req: RemovalRequest, law: str | None, now: dt.datetime) -> None:
        req.sent_at = now
        req.deadline_at = now + dt.timedelta(days=fdb.deadline_days(law))
        req.next_followup_at = req.deadline_at + dt.timedelta(
            days=self.settings.followup_grace_days
        )

    # -------------------------------------------------------------- replies
    async def ingest(
        self,
        mails: Sequence[IncomingEmail],
        owner_id: uuid.UUID | None = None,
        exclude_owners: set[uuid.UUID] | None = None,
    ) -> int:
        """Match incoming emails to requests and act on them. Returns how many matched.

        ``owner_id`` limits matching to that user's requests (their own inbox);
        ``exclude_owners`` skips users who read replies in their own inbox.
        """
        matched = 0
        for mail in mails:
            if mail.message_id and await self._seen(mail.message_id):
                continue
            req = await self._match(mail, owner_id, exclude_owners or set())
            if req is None:
                continue
            matched += 1
            await self._handle_reply(req, mail)
            await self.s.commit()
        return matched

    async def _seen(self, message_id: str) -> bool:
        q = select(RemovalEvent.id).where(RemovalEvent.message_id == message_id).limit(1)
        return (await self.s.execute(q)).first() is not None

    async def _match(
        self, mail: IncomingEmail, owner_id: uuid.UUID | None, exclude: set[uuid.UUID]
    ) -> RemovalRequest | None:
        opts = [selectinload(RemovalRequest.campaign), selectinload(RemovalRequest.tasks)]

        def scoped(q):
            q = q.join(RemovalCampaign, RemovalRequest.campaign_id == RemovalCampaign.id)
            if owner_id is not None:
                q = q.where(RemovalCampaign.owner_id == owner_id)
            if exclude:
                q = q.where(RemovalCampaign.owner_id.not_in(exclude))
            return q

        if mail.refs:
            q = scoped(select(RemovalRequest).where(RemovalRequest.ref.in_(mail.refs))).options(
                *opts
            )
            if r := (await self.s.execute(q)).scalars().first():
                return r
            return None  # our ref, but not a request this inbox may update
        # Fallback: the sender's domain belongs to a broker we have an open request with
        # (form confirmations don't quote our reference).
        brokers = [b.id for b in self.catalog.brokers if b.owns_url(f"https://{mail.from_domain}/")]
        if not brokers:
            return None
        q = (
            scoped(select(RemovalRequest))
            .where(
                RemovalRequest.broker_id.in_(brokers),
                RemovalRequest.status.in_([*OPEN_STATUSES, RequestStatus.manual]),
            )
            .order_by(RemovalRequest.sent_at.desc().nullslast(), RemovalRequest.updated_at.desc())
            .options(*opts)
        )
        candidates = (await self.s.execute(q)).scalars().all()
        if mail.in_reply_to:
            for r in candidates:
                if set(r.message_ids) & set(mail.in_reply_to):
                    return r
        return candidates[0] if candidates else None

    async def _handle_reply(self, req: RemovalRequest, mail: IncomingEmail) -> None:
        broker = self.catalog.get(req.broker_id)
        kind = classify(mail)
        req.last_reply_at = mail.date or self.now()
        await self._event(
            req,
            "reply",
            {
                "from": mail.from_addr,
                "subject": mail.subject,
                "kind": kind,
                "excerpt": mail.text[:2000],
            },
            message_id=mail.message_id or None,
        )
        camp = req.campaign
        self._notice(
            camp.owner_id,
            "removal.reply",
            f"{broker.name} answered your removal request",
            f"Subject: {mail.subject}\nWhat it looks like: {kind.value.replace('_', ' ')}",
            f"/removal/campaigns/{camp.id}",
        )
        if kind is ReplyKind.confirm_link:
            links = extract_links(mail, broker.owns_url)
            if links and self.settings.auto_confirm_links and not self.settings.dry_run:
                if await self._open_link(req, links[0]):
                    await self._set(req, RequestStatus.sent, "confirmation link opened")
                    return
            await self._task(
                req,
                camp,
                TaskKind.confirm_link,
                f"Confirm your opt-out with {broker.name}",
                "Open the confirmation link the broker emailed you.",
                links[0] if links else None,
                {"email_subject": mail.subject},
            )
            await self._set(
                req, RequestStatus.awaiting_confirmation, "broker sent a confirmation link"
            )
        elif kind is ReplyKind.completed:
            req.next_followup_at = None
            req.recheck_at = self.recheck_after(broker, self.now())
            self._close_tasks(req, TaskKind.confirm_link, TaskKind.review_reply)
            await self._set(req, RequestStatus.completed, "broker confirmed removal")
        elif kind is ReplyKind.no_record:
            # Nothing to remove, so no to-do: any open step for this broker is moot too.
            req.next_followup_at = None
            self._close_tasks(req, *TaskKind)
            await self._set(req, RequestStatus.no_record, "broker holds no data about you")
        elif kind is ReplyKind.rejected:
            req.next_followup_at = None
            await self._task(
                req,
                camp,
                TaskKind.review_reply,
                f"{broker.name} declined your request",
                "Check the reply. If you believe they hold your data, reply with your listing URL.",
                None,
                {"email_subject": mail.subject},
            )
            await self._set(req, RequestStatus.rejected, "broker declined the request")
        elif kind is ReplyKind.needs_info:
            await self._task(
                req,
                camp,
                TaskKind.review_reply,
                f"{broker.name} is asking for more information",
                "Read the reply and answer it. Only send what they need to find your record; "
                "black out ID numbers on any document.",
                None,
                {"email_subject": mail.subject},
            )
            await self._set(req, RequestStatus.manual, "broker asked for more information")
        elif kind in (ReplyKind.use_form, ReplyKind.bounced):
            req.next_followup_at = None
            page = next((m.url for m in broker.methods if m.url), None) or broker.url
            why = (
                "Your email to this company could not be delivered."
                if kind is ReplyKind.bounced
                else "The company answered that it only takes requests through its own form."
            )
            await self._task(
                req,
                camp,
                TaskKind.other,
                f"Send your request on {broker.name}'s privacy page",
                f"{why} Open its privacy page and submit a deletion and opt-out request with "
                "the details below. Don't upload an ID unless the law requires it.",
                str(page),
                {"email_subject": mail.subject},
            )
            await self._set(
                req,
                RequestStatus.manual,
                "email bounced" if kind is ReplyKind.bounced else "broker asked for its web form",
            )
        elif kind is ReplyKind.acknowledged:
            if req.status is RequestStatus.awaiting_confirmation:
                return
            await self._set(req, RequestStatus.sent, "broker acknowledged the request")
        else:
            await self._task(
                req,
                camp,
                TaskKind.review_reply,
                f"Read the reply from {broker.name}",
                "The reply couldn't be classified automatically.",
                None,
                {"email_subject": mail.subject},
            )

    async def _open_link(self, req: RemovalRequest, url: str) -> bool:
        try:
            async with self.http() as client:
                resp = await client.get(url)
        except httpx.HTTPError as e:
            await self._event(req, "error", {"stage": "confirm_link", "url": url, "error": str(e)})
            return False
        broker = self.catalog.get(req.broker_id)
        ok = (
            resp.status_code < 400
            and broker.owns_url(str(resp.url))
            and bool(SUCCESS_TEXT.search(resp.text))
        )
        await self._event(
            req, "confirm_link_opened", {"url": url, "status": resp.status_code, "confirmed": ok}
        )
        await audit.record(
            self.s,
            "removal.confirm_link_opened",
            commit=False,
            user_id=req.campaign.owner_id,
            target=f"removal_request:{req.id}",
            detail={"broker": broker.id, "ok": ok},
        )
        return ok

    # ------------------------------------------------------------ follow-ups
    async def send_due_followups(self) -> int:
        now = self.now()
        q = (
            select(RemovalRequest)
            .where(
                RemovalRequest.status.in_(list(OPEN_STATUSES)),
                RemovalRequest.next_followup_at <= now,
            )
            .options(selectinload(RemovalRequest.campaign), selectinload(RemovalRequest.tasks))
        )
        count = 0
        for req in (await self.s.execute(q)).scalars().all():
            await self._followup(req, now)
            count += 1
            await self.s.commit()
        return count

    async def _followup(self, req: RemovalRequest, now: dt.datetime) -> None:
        broker = self.catalog.get(req.broker_id)
        camp = req.campaign
        law = fdb.normalize_law(req.law)
        if req.followup_count >= self.settings.max_followups:
            req.next_followup_at = None
            reg = regulator_name(law) or "the regulator for your jurisdiction"
            how = (fdb.regulator(law) or ("", ""))[1] if law != "policy" else ""
            await self._task(
                req,
                camp,
                TaskKind.escalate,
                f"{broker.name} has not answered: consider a complaint",
                f"{broker.name} ignored the request and {req.followup_count} follow-ups. "
                f"You can file a complaint with {reg}. {how}".strip(),
                None,
                {"ref": req.ref},
            )
            await self._event(req, "escalated", {"followups": req.followup_count})
            return
        email_method = next((m for m in broker.methods if m.type is MethodType.email), None)
        to = (
            req.to_address
            if req.method_type == MethodType.email
            else (email_method.email if email_method else None)
        )
        if not to:
            # Form-only broker: ask the user to check the listing is gone.
            req.next_followup_at = None
            await self._task(
                req,
                camp,
                TaskKind.other,
                f"Check that your listing on {broker.name} is gone",
                "The opt-out form was submitted a while ago. Search for yourself again; if the "
                "listing is still there, submit the form again.",
                str(broker.search_url or broker.url),
                {},
            )
            await self._set(req, RequestStatus.manual, "form-only broker: needs a manual check")
            return
        if not self.settings.dry_run and await self.email_budget(camp.owner_id) <= 0:
            req.next_followup_at = now + dt.timedelta(days=1)
            return
        profile = self.profile_of(camp)
        original = (
            req.body
            or f"Opt-out form submitted at {req.to_address} on {_aware(req.sent_at).date()}."
        )
        letter = render_followup(
            broker, profile, law, req.ref, _aware(req.sent_at).date(), original
        )
        try:
            mailer = await self.mailer_for(camp.owner_id)
            sent = await mailer.send(
                OutgoingEmail(
                    to=to,
                    subject=letter.subject,
                    body=letter.body,
                    in_reply_to=req.message_ids[-1] if req.message_ids else None,
                    references=req.message_ids,
                )
            )
        except MailerError as e:
            await self._event(req, "error", {"stage": "followup", "error": str(e)})
            req.next_followup_at = now + dt.timedelta(days=1)
            return
        self._spend(camp.owner_id, sent.dry_run)
        req.followup_count += 1
        req.message_ids = [*req.message_ids, sent.message_id]
        req.next_followup_at = now + dt.timedelta(days=14)
        await self._event(
            req,
            "followup_sent",
            {"to": to, "n": req.followup_count, "dry_run": sent.dry_run},
            message_id=sent.message_id,
        )
        await audit.record(
            self.s,
            "removal.followup_sent",
            commit=False,
            user_id=camp.owner_id,
            target=f"removal_request:{req.id}",
            detail={
                "broker": broker.id,
                "to": to,
                "n": req.followup_count,
                "dry_run": sent.dry_run,
            },
        )

    async def requeue_rechecks(self, checker: ListingChecker | None = None) -> int:
        """Look again at completed removals whose ``recheck_at`` has come.

        With a ``checker``, brokers with public listings are checked first: a listing that
        is back reopens the request (new reference, sent again) and alerts the owner; one
        that is still gone is checked again later; one that can't be checked becomes a
        to-do. Other brokers, or every broker without a checker, are simply asked again.
        Returns how many requests were reopened."""
        now = self.now()
        q = (
            select(RemovalRequest)
            .where(
                RemovalRequest.status == RequestStatus.completed,
                RemovalRequest.recheck_at <= now,
            )
            .order_by(RemovalRequest.recheck_at)
            .options(selectinload(RemovalRequest.campaign), selectinload(RemovalRequest.tasks))
        )
        n = checked = 0
        for req in (await self.s.execute(q)).scalars().all():
            try:
                broker = self.catalog.get(req.broker_id)
            except KeyError:
                broker = None
            if checker is not None and broker is not None and self.settings.verify_listings:
                profile = self.profile_of(req.campaign)
                if verifiable(broker, profile):
                    if checked >= self.settings.max_verifications_per_run:
                        continue  # the rest stay due for the next run
                    checked += 1
                    if await self._verify(req, broker, profile, checker, now):
                        n += 1
                    await self.s.commit()
                    continue
            self._reopen(req)
            await self._event(req, "recheck_queued", {})
            n += 1
        await self.s.commit()
        return n

    def _reopen(self, req: RemovalRequest) -> None:
        req.ref, req.status, req.followup_count = new_ref(), RequestStatus.pending, 0
        req.recheck_at = req.next_followup_at = req.deadline_at = None

    async def _verify(
        self, req, broker: Broker, profile: SubjectProfile, checker: ListingChecker, now
    ) -> bool:
        try:
            result = await checker(broker, profile)
        except Exception as e:  # noqa: BLE001  (a broken check must not stop the others)
            log.warning("removal: listing check for %s failed: %s", broker.id, e)
            result = ListingCheck(Verdict.unknown, None, f"{type(e).__name__}: {e}")
        await self._event(
            req,
            "listing_check",
            {"verdict": result.verdict, "evidence": result.evidence, "detail": result.detail},
        )
        camp = req.campaign
        if result.verdict is Verdict.present:
            self._reopen(req)
            await self._event(req, "listing_returned", {"url": result.evidence})
            req.status_reason = "listing came back: sending the request again"
            self._notice(
                camp.owner_id,
                "removal.listing_back",
                f"Your listing is back on {broker.name}",
                f"It was removed earlier, but {result.detail}"
                + (f": {result.evidence}" if result.evidence else "")
                + ". A new removal request goes out automatically.",
                f"/removal/campaigns/{camp.id}",
            )
            return True
        req.recheck_at = now + dt.timedelta(days=self.settings.verify_after_days)
        if result.verdict is Verdict.unknown:
            await self._task(
                req,
                camp,
                TaskKind.other,
                f"Check that your listing on {broker.name} is still gone",
                f"It was removed earlier, but an automatic check couldn't tell ({result.detail}). "
                "Search for yourself on the site. If it's gone, choose 'It's removed'. If it's "
                "back, submit the opt-out again and choose 'I did it, keep tracking'.",
                str(broker.search_url or broker.url),
                {"recheck": True},
            )
        return False

    # ------------------------------------------------------------- tasks
    async def complete_task(self, task: ManualTask, outcome: str) -> None:
        """outcome: 'submitted' (user did the step, keep tracking), 'completed', or 'dismissed'."""
        req = task.request
        now = self.now()
        task.status = TaskStatus.dismissed if outcome == "dismissed" else TaskStatus.done
        task.completed_at = now
        await self._event(
            req,
            "task_" + task.status.value,
            {"task": str(task.id), "kind": task.kind, "outcome": outcome},
        )
        if outcome == "completed":
            broker = self.catalog.get(req.broker_id)
            req.next_followup_at = None
            req.recheck_at = self.recheck_after(broker, now)
            await self._set(req, RequestStatus.completed, "marked done by user")
        elif outcome == "submitted":
            if req.sent_at is None:
                self._start_clock(req, req.law, now)
            await self._set(req, RequestStatus.sent, "submitted by user")

    # ------------------------------------------------------------- helpers
    async def _set(self, req: RemovalRequest, status: RequestStatus, reason: str | None) -> None:
        if req.status != status:
            await self._event(req, "status", {"from": req.status, "to": status, "reason": reason})
        req.status, req.status_reason = status, reason

    async def _event(
        self, req: RemovalRequest, kind: str, detail: dict, message_id: str | None = None
    ) -> None:
        self.s.add(
            RemovalEvent(
                request_id=req.id,
                kind=kind,
                detail=_jsonable(detail),
                message_id=message_id,
                at=self.now(),
            )
        )

    async def _task(
        self, req, camp, kind: TaskKind, title, instructions, url, payload
    ) -> ManualTask:
        for t in req.tasks:  # don't pile up duplicates
            if t.kind is kind and t.status is TaskStatus.open:
                return t
        t = ManualTask(
            request_id=req.id,
            owner_id=camp.owner_id,
            kind=kind,
            title=title,
            instructions=instructions,
            url=url,
            payload=_jsonable(payload),
        )
        req.tasks.append(t)
        self.s.add(t)
        self._notice(camp.owner_id, "removal.task", title, instructions, "/removal/")
        return t

    def _close_tasks(self, req: RemovalRequest, *kinds: TaskKind) -> None:
        for t in req.tasks:
            if t.kind in kinds and t.status is TaskStatus.open:
                t.status, t.completed_at = TaskStatus.done, self.now()


def _jsonable(d: dict) -> dict:
    import json

    return json.loads(json.dumps(d, default=str))
