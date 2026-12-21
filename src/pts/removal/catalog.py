"""Data broker catalog: who holds data, and how to get it removed."""

from __future__ import annotations

import re
from enum import StrEnum
from functools import lru_cache
from importlib import resources
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, HttpUrl, model_validator


class Field_(StrEnum):
    """Personal data fields a broker may require for a removal request."""

    full_name = "full_name"
    first_name = "first_name"
    last_name = "last_name"
    email = "email"
    phone = "phone"
    street = "street"
    city = "city"
    state = "state"
    postal_code = "postal_code"
    country = "country"
    dob = "dob"
    profile_url = "profile_url"  # URL of the listing on the broker's site


class MethodType(StrEnum):
    email = "email"  # legal request sent by email (GDPR/CCPA/PIPEDA...)
    web_form = "web_form"  # opt-out form filled by the headless browser
    manual = "manual"  # needs a human: phone call, ID upload, account, mail
    platform = "platform"  # government one-stop platform (e.g. California DROP)


class Law(StrEnum):
    gdpr = "gdpr"
    ccpa = "ccpa"
    us_state = "us_state"
    pipeda = "pipeda"
    generic = "generic"


FDB_PREFIX = "fdb-"
# Campaign form groups of upstream companies: (label, categories, checked by default).
BROKER_GROUPS: dict[str, tuple[str, tuple[str, ...], bool]] = {
    "data_brokers": (
        "Registered data brokers and people-search companies",
        ("registered_broker", "international_broker"),
        True,
    ),
    "platforms": ("Apps and platforms (your accounts are kept)", ("platform",), False),
    "telecom": ("Phone companies (your service is kept)", ("telecom",), False),
}


class FormStep(BaseModel):
    """One explicit browser step. Values may reference profile fields as {field}."""

    action: str = Field(pattern="^(goto|fill|select|check|click|wait|expect_text)$")
    selector: str | None = None
    value: str | None = None
    timeout_ms: int | None = None


class RemovalMethod(BaseModel):
    type: MethodType
    email: str | None = None
    url: HttpUrl | None = None
    laws: list[Law] = Field(default_factory=lambda: [Law.generic])
    required_fields: list[Field_] = Field(default_factory=list)
    # Explicit steps for the form engine; when empty the engine fills the form
    # heuristically by matching labels/names/placeholders to profile fields.
    steps: list[FormStep] = Field(default_factory=list)
    submit_selector: str | None = None
    success_text: list[str] = Field(default_factory=list)
    captcha: bool = False
    id_verification: bool = False
    phone_verification: bool = False
    email_confirmation: bool = False  # broker emails a link that must be opened
    one_per_email: bool = False
    instructions: str | None = None

    @model_validator(mode="after")
    def _check(self) -> RemovalMethod:
        if self.type is MethodType.email and not self.email:
            raise ValueError("email method needs an email address")
        if self.type in (MethodType.web_form, MethodType.platform) and not self.url:
            raise ValueError(f"{self.type} method needs a url")
        return self

    @property
    def automatable(self) -> bool:
        if self.type is MethodType.email:
            return not self.id_verification
        if self.type is MethodType.web_form:
            return not (self.captcha or self.id_verification or self.phone_verification)
        return False


class Broker(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]*$")
    name: str
    url: HttpUrl
    domains: list[str] = Field(default_factory=list)
    category: str = "people_search"
    regions: list[str] = Field(default_factory=lambda: ["us"])
    parent: str | None = None
    covers: list[str] = Field(default_factory=list)  # sister sites removed by the same request
    search_url: HttpUrl | None = None  # where the user finds their listing
    recheck_days: int = 90  # listings often reappear; re-scan after this
    # Upstream place keys (see fdb.laws.PLACES) this company only serves; empty = everyone.
    places: list[str] = Field(default_factory=list)
    request_subject: str | None = None  # subject line the company asks for
    methods: list[RemovalMethod]
    notes: str | None = None
    source: str | None = None
    last_verified: str | None = None

    @model_validator(mode="after")
    def _domains(self) -> Broker:
        host = self.url.host or ""
        bare = host.removeprefix("www.")
        if bare and bare not in self.domains:
            self.domains.append(bare)
        return self

    def owns_url(self, url: str) -> bool:
        from urllib.parse import urlsplit

        host = (urlsplit(url).hostname or "").lower()
        return any(host == d or host.endswith("." + d) for d in self.domains)


class Catalog(BaseModel):
    brokers: list[Broker]

    @model_validator(mode="after")
    def _unique(self) -> Catalog:
        seen: set[str] = set()
        for b in self.brokers:
            if b.id in seen:
                raise ValueError(f"duplicate broker id {b.id}")
            seen.add(b.id)
        return self

    def get(self, broker_id: str) -> Broker:
        for b in self.brokers:
            if b.id == broker_id:
                return b
        if synthetic := site_broker(broker_id):
            return synthetic
        raise KeyError(broker_id)

    def for_url(self, url: str) -> Broker | None:
        return next((b for b in self.brokers if b.owns_url(url)), None)

    def curated(self) -> list[Broker]:
        """Hand-written entries (each one is listed on the campaign form)."""
        return [b for b in self.brokers if not b.id.startswith(FDB_PREFIX)]

    def in_group(self, group: str, place: str | None) -> list[Broker]:
        """Upstream (f*ck_data_brokers) companies in ``group`` that apply where the person
        lives: entries limited to some places (upstream ``only``) are left out elsewhere."""
        cats = BROKER_GROUPS[group][1]
        return [
            b
            for b in self.brokers
            if b.id.startswith(FDB_PREFIX)
            and b.category in cats
            and (not b.places or place in b.places)
        ]

    def for_region(self, region: str) -> list[Broker]:
        return [b for b in self.brokers if region in b.regions or "global" in b.regions]

    def merged(self, other: Catalog) -> Catalog:
        """Entries in ``other`` replace same-id entries here."""
        by_id = {b.id: b for b in self.brokers}
        by_id.update({b.id: b for b in other.brokers})
        return Catalog(brokers=list(by_id.values()))


# ------------------------------------------------------------------------------
# Sites found by a scan that aren't in the catalog: a people-search page, one of
# your own accounts, or a service that leaked your data. They get a manual
# request with an id that encodes the domain, so no extra storage is needed.

SITE_KINDS = {
    "site": (
        "people_search",
        "Look for an opt-out, privacy or 'remove my information' link on this site (often in "
        "the footer) and ask them to remove your listing. The listing URL is below.",
    ),
    "account": (
        "account",
        "If this account is yours and you no longer use it, sign in and delete it (or make it "
        "private). If it isn't yours, dismiss this task.",
    ),
    "breach": (
        "breach",
        "This service leaked your data in a breach. Sign in and delete your account, or find "
        "their privacy page and ask them to erase your data. If your password was exposed, "
        "change it everywhere you reused it.",
    ),
}
_SITE_ID = re.compile(r"^(site|account|breach)-([a-z0-9_-]+)$")


def site_broker_id(kind: str, domain: str) -> str:
    domain = domain.lower().strip().removeprefix("www.")
    return f"{kind}-" + re.sub(r"[^a-z0-9-]", "_", domain)


def site_broker(broker_id: str, label: str | None = None) -> Broker | None:
    m = _SITE_ID.match(broker_id)
    if not m:
        return None
    kind, enc = m.groups()
    domain = enc.replace("_", ".")
    category, instructions = SITE_KINDS[kind]
    return Broker(
        id=broker_id,
        name=label or domain,
        url=f"https://{domain}/",
        category=category,
        regions=["global"],
        methods=[
            RemovalMethod(
                type=MethodType.manual,
                url=f"https://{domain}/",
                required_fields=[Field_.profile_url] if kind != "breach" else [],
                instructions=instructions,
            )
        ],
        notes="Added from a scan result; not in the broker catalog.",
    )


def load_catalog_file(path: str | Path) -> Catalog:
    return Catalog.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def builtin_catalog() -> Catalog:
    text = resources.files("pts.removal").joinpath("data/brokers.yaml").read_text(encoding="utf-8")
    return Catalog.model_validate(yaml.safe_load(text))


def fdb_catalog(curated: Catalog, path: str | Path | None = None) -> Catalog:
    """Companies from f*ck_data_brokers.py that aren't already curated here."""
    from . import fdb

    domains = {d for b in curated.brokers for d in b.domains}
    return Catalog(brokers=fdb.upstream_brokers(fdb.load_raw(path), domains))


def with_fdb(curated: Catalog, path: str | Path | None = None) -> Catalog:
    """Curated entries plus the f*ck_data_brokers.py companies. Curated entries get the
    company's registered privacy email as a last automatic route (``with_fallback_email``)."""
    from . import fdb

    emails = fdb.privacy_emails(fdb.load_raw(path))
    own = [with_fallback_email(b, emails) for b in curated.brokers]
    return Catalog(brokers=own + fdb_catalog(curated, path).brokers)


def with_fallback_email(broker: Broker, emails: dict[str, str]) -> Broker:
    """Add the company's privacy email (from the registries) as a last automatic route.

    A legal deletion request by email needs only a name and an email address, so a broker
    whose form wants a listing URL, a captcha or a phone call gets an email instead of a
    to-do for the person. Brokers that already list that address are left as they are."""
    email = next((emails[d] for d in broker.domains if d in emails), None)
    known = {(m.email or "").lower() for m in broker.methods}
    if not email or email.lower() in known:
        return broker
    fallback = RemovalMethod(
        type=MethodType.email,
        email=email,
        laws=list(Law),
        required_fields=[Field_.full_name, Field_.email],
    )
    return broker.model_copy(update={"methods": [*broker.methods, fallback]})


@lru_cache
def get_catalog() -> Catalog:
    from .config import get_settings

    settings = get_settings()
    cat = builtin_catalog()
    if settings.include_fdb_brokers:
        path = settings.fdb_brokers_file if Path(settings.fdb_brokers_file).is_file() else None
        try:
            cat = with_fdb(cat, path)
        except (OSError, ValueError) as e:  # a bad downloaded copy must not break the app
            import logging

            logging.getLogger(__name__).warning("f*ck_data_brokers list not loaded: %s", e)
            if path:
                cat = with_fdb(cat)
    extra = settings.extra_catalog
    if extra:
        cat = cat.merged(load_catalog_file(extra))
    return cat
