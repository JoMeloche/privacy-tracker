"""Renders legal removal requests as plain-text emails.

The law a letter quotes, its wording, deadlines and regulators come from the vendored
f*ck_data_brokers law tables (``pts.removal.fdb``): the person's place of residence picks one
of 55+ laws, and companies get a letter in upstream's shape (law text, scope, our details).
"""

from __future__ import annotations

import datetime as dt
import re
import secrets
from dataclasses import dataclass

from jinja2 import Environment, PackageLoader, StrictUndefined

from . import fdb
from .catalog import Broker, Field_, Law, RemovalMethod
from .profile import SubjectProfile

_env = Environment(
    loader=PackageLoader("pts.removal", "templates/letters"),
    undefined=StrictUndefined,
    autoescape=False,  # plain-text email
    keep_trailing_newline=True,
    trim_blocks=True,
)

FIELD_LABELS = {
    Field_.full_name: "Full name",
    Field_.first_name: "First name",
    Field_.last_name: "Last name",
    Field_.email: "Email",
    Field_.phone: "Phone",
    Field_.street: "Street address",
    Field_.city: "City",
    Field_.state: "State/province",
    Field_.postal_code: "Postal code",
    Field_.country: "Country",
    Field_.dob: "Date of birth",
}
# Law codes of the US state laws (everything a US place maps to, except California's).
_US_CODES = {fdb.laws.PLACES[p][1] for p in fdb.laws.US_PLACES} - {"ccpa"}


@dataclass
class Letter:
    law: str  # upstream law code, e.g. "gdpr", "ccpa", "vcdpa", "policy"
    subject: str
    body: str
    ref: str


def new_ref() -> str:
    return "PTS-" + secrets.token_hex(5).upper()


def tag_subject(subject: str, ref: str) -> str:
    return f"{subject} [Ref {ref}]"


def family_of(code: str) -> Law:
    """Coarse family of a law code, matched against a curated route's ``laws``."""
    if code == "ccpa":
        return Law.ccpa
    if code in _US_CODES:
        return Law.us_state
    if code in ("gdpr", "es_gdpr", "uk_gdpr"):
        return Law.gdpr
    if code in ("pipeda", "quebec"):
        return Law.pipeda
    return Law.generic


def choose_law(method: RemovalMethod, profile: SubjectProfile) -> str:
    """The law of the place the person lives, if the broker route accepts that family of law;
    otherwise a request under the company's own privacy policy."""
    code = fdb.law_for(fdb.place_of(profile))
    if code == "policy" or family_of(code) in set(method.laws) | {Law.generic}:
        return code
    return "policy"


def _keep_clause(broker: Broker) -> str | None:
    if broker.category == "platform":
        return fdb.LETTER_APP_KEEP
    if broker.category == "telecom":
        return fdb.LETTER_TEL_KEEP
    return None


def render_request(
    broker: Broker,
    method: RemovalMethod,
    profile: SubjectProfile,
    ref: str | None = None,
    law: str | None = None,
) -> Letter:
    law = fdb.normalize_law(law) if law else choose_law(method, profile)
    ref = ref or new_ref()
    # Share only what the broker needs to find the record (data minimisation),
    # with the full name and email always included.
    wanted = list(dict.fromkeys([Field_.full_name, Field_.email, *method.required_fields]))
    if Field_.full_name in wanted:
        wanted = [f for f in wanted if f not in (Field_.first_name, Field_.last_name)]
    identifiers = [
        (FIELD_LABELS[f], profile.value(f, broker.id))
        for f in wanted
        if f in FIELD_LABELS and profile.value(f, broker.id)
    ]
    if profile.aliases:
        identifiers.insert(1, ("Other names", ", ".join(profile.aliases)))
    place = fdb.place_of(profile)
    body = _env.get_template("request.j2").render(
        broker=broker,
        name=profile.full_name,
        email=profile.value(Field_.email),
        place_name=fdb.place_names().get(place) if place and place != "other" else None,
        law_text=fdb.request_text(law),
        ask=fdb.LETTER_BROKER_ASK if broker.category != "platform" else None,
        keep=_keep_clause(broker),
        close=fdb.LETTER_CLOSE,
        identifiers=identifiers,
        profile_urls=profile.profile_urls.get(broker.id, []),
        ref=ref,
    )
    subject = broker.request_subject or fdb.law_name(law)
    return Letter(
        law=law,
        subject=tag_subject(f"{subject} from {profile.full_name}", ref),
        body=re.sub(r"\n{3,}", "\n\n", body).strip() + "\n",
        ref=ref,
    )


def regulator_name(law: str | None) -> str | None:
    reg = fdb.regulator(law)
    return reg[0] if reg and reg[0] else None


def render_followup(
    broker: Broker,
    profile: SubjectProfile,
    law: str,
    ref: str,
    sent_on: dt.date,
    original_body: str,
) -> Letter:
    law = fdb.normalize_law(law)
    regulator = regulator_name(law)
    deadline = sent_on + dt.timedelta(days=fdb.deadline_days(law)) if law != "policy" else None
    body = _env.get_template("followup.j2").render(
        broker=broker,
        ref=ref,
        sent_on=sent_on.isoformat(),
        law_deadline=deadline.isoformat() if deadline else None,
        regulator=regulator,
        name=profile.full_name,
        email=profile.value(Field_.email),
        original_body=original_body,
    )
    return Letter(
        law=law,
        subject=tag_subject("Follow-up: overdue data removal request", ref),
        body=body.strip() + "\n",
        ref=ref,
    )
