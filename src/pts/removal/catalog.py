"""Data broker catalog: who holds data, and how to get it removed."""

from __future__ import annotations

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
        raise KeyError(broker_id)

    def for_region(self, region: str) -> list[Broker]:
        return [b for b in self.brokers if region in b.regions or "global" in b.regions]

    def merged(self, other: Catalog) -> Catalog:
        """Entries in ``other`` replace same-id entries here."""
        by_id = {b.id: b for b in self.brokers}
        by_id.update({b.id: b for b in other.brokers})
        return Catalog(brokers=list(by_id.values()))


def load_catalog_file(path: str | Path) -> Catalog:
    return Catalog.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def builtin_catalog() -> Catalog:
    text = resources.files("pts.removal").joinpath("data/brokers.yaml").read_text(encoding="utf-8")
    return Catalog.model_validate(yaml.safe_load(text))


@lru_cache
def get_catalog() -> Catalog:
    from .config import get_settings

    cat = builtin_catalog()
    extra = get_settings().extra_catalog
    if extra:
        cat = cat.merged(load_catalog_file(extra))
    return cat
