"""The person whose data is being removed, and how their data is stored."""

from __future__ import annotations

import datetime as dt
import json

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, EmailStr, Field

from .catalog import Field_, Law

EU_EEA_UK = {
    "AT",
    "BE",
    "BG",
    "HR",
    "CY",
    "CZ",
    "DK",
    "EE",
    "FI",
    "FR",
    "DE",
    "GR",
    "HU",
    "IE",
    "IT",
    "LV",
    "LT",
    "LU",
    "MT",
    "NL",
    "PL",
    "PT",
    "RO",
    "SK",
    "SI",
    "ES",
    "SE",
    "IS",
    "LI",
    "NO",
    "GB",
    "UK",
    "CH",
}
# US states with a comprehensive consumer privacy law that grants a deletion right.
US_PRIVACY_STATES = {
    "CA",
    "VA",
    "CO",
    "CT",
    "UT",
    "TX",
    "OR",
    "MT",
    "IA",
    "DE",
    "NH",
    "NJ",
    "TN",
    "MN",
    "MD",
    "IN",
    "KY",
    "RI",
    "NE",
}


class Address(BaseModel):
    street: str | None = None
    city: str | None = None
    state: str | None = None  # state / province / region code
    postal_code: str | None = None
    country: str = "US"  # ISO 3166-1 alpha-2


class SubjectProfile(BaseModel):
    first_name: str
    last_name: str
    middle_name: str | None = None
    aliases: list[str] = Field(default_factory=list)
    emails: list[EmailStr] = Field(min_length=1)
    phones: list[str] = Field(default_factory=list)
    addresses: list[Address] = Field(default_factory=list)  # first = current
    dob: dt.date | None = None
    # Listing URLs found on broker sites (by broker id), e.g. from a scan.
    profile_urls: dict[str, list[str]] = Field(default_factory=dict)

    @property
    def full_name(self) -> str:
        parts = [self.first_name, self.middle_name, self.last_name]
        return " ".join(p for p in parts if p)

    @property
    def current_address(self) -> Address | None:
        return self.addresses[0] if self.addresses else None

    def value(self, field: Field_ | str, broker_id: str | None = None) -> str | None:
        """Value of a catalog field for this person, or None if unknown."""
        f = Field_(field)
        addr = self.current_address
        match f:
            case Field_.full_name:
                return self.full_name
            case Field_.first_name:
                return self.first_name
            case Field_.last_name:
                return self.last_name
            case Field_.email:
                return str(self.emails[0])
            case Field_.phone:
                return self.phones[0] if self.phones else None
            case Field_.dob:
                return self.dob.isoformat() if self.dob else None
            case Field_.profile_url:
                urls = self.profile_urls.get(broker_id or "", [])
                return urls[0] if urls else None
            case Field_.street | Field_.city | Field_.state | Field_.postal_code | Field_.country:
                return getattr(addr, f.value) if addr else None
        return None

    def values(self, broker_id: str | None = None) -> dict[str, str]:
        out = {}
        for f in Field_:
            v = self.value(f, broker_id)
            if v:
                out[f.value] = v
        return out

    def missing(self, fields: list[Field_], broker_id: str | None = None) -> list[Field_]:
        return [f for f in fields if not self.value(f, broker_id)]

    def applicable_laws(self) -> list[Law]:
        """Laws this person can invoke, most protective first."""
        laws: list[Law] = []
        countries = {a.country.upper() for a in self.addresses}
        if countries & EU_EEA_UK:
            laws.append(Law.gdpr)
        for a in self.addresses:
            if a.country.upper() == "US" and (a.state or "").upper() == "CA":
                laws.append(Law.ccpa)
                break
        if any(
            a.country.upper() == "US" and (a.state or "").upper() in US_PRIVACY_STATES - {"CA"}
            for a in self.addresses
        ):
            laws.append(Law.us_state)
        if "CA" in countries:
            laws.append(Law.pipeda)
        laws.append(Law.generic)
        return list(dict.fromkeys(laws))


class ProfileCipher:
    """Encrypts profiles at rest with Fernet. Without a key, stores plain JSON
    (acceptable for a local single-user install, not for the hosted service)."""

    def __init__(self, key: str | None):
        self._f = Fernet(key.encode()) if key else None

    @property
    def enabled(self) -> bool:
        return self._f is not None

    def dump(self, profile: SubjectProfile) -> str:
        raw = profile.model_dump_json()
        return "fernet:" + self._f.encrypt(raw.encode()).decode() if self._f else "plain:" + raw

    def load(self, blob: str) -> SubjectProfile:
        kind, _, data = blob.partition(":")
        if kind == "fernet":
            if not self._f:
                raise ValueError("profile is encrypted but PTS_REMOVAL_PROFILE_KEY is not set")
            try:
                data = self._f.decrypt(data.encode()).decode()
            except InvalidToken as e:
                raise ValueError("cannot decrypt profile: wrong PTS_REMOVAL_PROFILE_KEY") from e
        return SubjectProfile.model_validate(json.loads(data))


def generate_key() -> str:
    return Fernet.generate_key().decode()
