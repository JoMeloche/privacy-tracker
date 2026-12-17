"""Renders legal removal requests as plain-text emails."""

from __future__ import annotations

import datetime as dt
import secrets
from dataclasses import dataclass

from jinja2 import Environment, PackageLoader, StrictUndefined

from .catalog import Broker, Field_, Law, RemovalMethod
from .profile import SubjectProfile

_env = Environment(
    loader=PackageLoader("pts.removal", "templates/letters"),
    undefined=StrictUndefined,
    autoescape=False,  # plain-text email
    keep_trailing_newline=True,
    trim_blocks=True,
)

SUBJECTS = {
    Law.gdpr: "Erasure request under Article 17 GDPR",
    Law.ccpa: "CCPA request to delete and to opt out of sale/sharing",
    Law.us_state: "Consumer privacy request: delete my personal data",
    Law.pipeda: "Request to withdraw consent and delete my personal information",
    Law.generic: "Request to remove my personal information",
}
DEADLINE_DAYS = {Law.gdpr: 30, Law.ccpa: 45, Law.us_state: 45, Law.pipeda: 30, Law.generic: 30}
REGULATORS = {
    Law.gdpr: "the data protection authority of my country",
    Law.ccpa: "the California Privacy Protection Agency",
    Law.us_state: "my state Attorney General",
    Law.pipeda: "the Office of the Privacy Commissioner of Canada",
}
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


@dataclass
class Letter:
    law: Law
    subject: str
    body: str
    ref: str


def new_ref() -> str:
    return "PTS-" + secrets.token_hex(5).upper()


def tag_subject(subject: str, ref: str) -> str:
    return f"{subject} [Ref {ref}]"


def choose_law(method: RemovalMethod, profile: SubjectProfile) -> Law:
    """Most protective law that both the broker route accepts and the person can invoke."""
    accepted = set(method.laws) | {Law.generic}
    for law in profile.applicable_laws():
        if law in accepted:
            return law
    return Law.generic


def render_request(
    broker: Broker,
    method: RemovalMethod,
    profile: SubjectProfile,
    ref: str | None = None,
    law: Law | None = None,
) -> Letter:
    law = law or choose_law(method, profile)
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
    addr = profile.current_address
    body = _env.get_template(f"{law.value}.j2").render(
        broker=broker,
        identifiers=identifiers,
        profile_urls=profile.profile_urls.get(broker.id, []),
        name=profile.full_name,
        email=profile.value(Field_.email),
        state=addr.state if addr and addr.country.upper() == "US" else None,
    )
    return Letter(
        law=law, subject=tag_subject(SUBJECTS[law], ref), body=body.strip() + "\n", ref=ref
    )


def render_followup(
    broker: Broker,
    profile: SubjectProfile,
    law: Law,
    ref: str,
    sent_on: dt.date,
    original_body: str,
) -> Letter:
    deadline = sent_on + dt.timedelta(days=DEADLINE_DAYS[law]) if law in REGULATORS else None
    body = _env.get_template("followup.j2").render(
        broker=broker,
        ref=ref,
        sent_on=sent_on.isoformat(),
        law_deadline=deadline.isoformat() if deadline else None,
        regulator=REGULATORS.get(law),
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
