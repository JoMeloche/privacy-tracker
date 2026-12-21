"""Adapter for data vendored from f*ck_data_brokers.py (MIT, see UPSTREAM.md and LICENSE).

* ``upstream_brokers()`` turns upstream's company list into catalog ``Broker`` entries.
* ``place_of(profile)`` and ``law_for(place)`` pick the law a letter quotes for where the
  person lives (55+ jurisdictions), using upstream's ``laws.PLACES``.
* ``LETTER_*`` hold the parts of upstream's letter wording that we reuse.
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from . import laws

log = logging.getLogger(__name__)

UPSTREAM_REPO = "https://github.com/gary23w/f-ck_data_brokers"
UPSTREAM_RAW = (
    "https://raw.githubusercontent.com/gary23w/f-ck_data_brokers/main/"
    "src/fuck_data_brokers/data/brokers.json"
)

# Letter wording, after upstream templates.py.
LETTER_BROKER_ASK = (
    "This request covers all records you hold about me, not just a single listing. Please locate "
    "only records matching me and the details below; do not affect people who share my name. "
    "Delete matching personal information, opt me out of its sale or sharing, and keep only the "
    "minimum suppression record needed to prevent re-listing. If you hold no matching record, "
    "please confirm that."
)
LETTER_APP_KEEP = (
    "I am limiting this request. I hold or may hold an account with you, and I am not asking you "
    "to close it or to delete what I keep in it. Please apply the request above to the personal "
    "information you hold about me outside that account, such as information obtained from other "
    "companies, from other websites and apps, or from other people, and to any sale, sharing or "
    "use of my personal information for targeted advertising. If you hold nothing of that kind, "
    "please confirm that."
)
LETTER_TEL_KEEP = (
    "I am limiting this request. I am, or was, your customer, and I am not asking you to close my "
    "account, end my service, or delete what you need to provide it, bill me or meet a legal duty. "
    "Please apply the request above as follows. Stop selling and sharing my personal information, "
    "and stop using it for targeted advertising or in any advertising, marketing, analytics or "
    "insights program, including one I was placed in by default. Do not use my call records, my "
    "location or the other information your network holds about my use of it to market to me or "
    "to anyone else, and treat this as my opt-out from that use. I withdraw any consent I gave to "
    "those uses. Remove me from your telemarketing, direct mail, marketing email and text lists. "
    "Leave my information out of anything you sell, license or share with other companies. Please "
    "apply this to every line and service on my account, and confirm what you changed."
)
LETTER_CLOSE = (
    "Please reply to this address with confirmation of the action taken and the date it was "
    "completed, or the specific reason any part of this request is declined. Please do not use "
    "these details for any purpose other than processing this request."
)

# ISO country -> upstream place key (US states and Canadian provinces handled separately).
EU_EEA = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "SE", "IS", "LI", "NO",
}  # fmt: skip
COUNTRY_PLACE = {
    "ES": "spain", "GB": "uk", "UK": "uk", "BR": "brazil", "AU": "australia", "NZ": "new_zealand",
    "CH": "switzerland", "MX": "mexico", "ZA": "south_africa", "JP": "japan", "CL": "chile",
    "AR": "argentina", "CO": "colombia", "EC": "ecuador", "PE": "peru", "UY": "uruguay",
    "IL": "israel", "IN": "india", "TR": "turkey", "KR": "south_korea", "SG": "singapore",
    "HK": "hong_kong", "TW": "taiwan", "AL": "albania", "BA": "bosnia_herzegovina",
    "XK": "kosovo", "ME": "montenegro", "MK": "north_macedonia", "RS": "serbia", "UA": "ukraine",
    "MD": "moldova", "PH": "philippines", "CR": "costa_rica", "SV": "el_salvador",
    "NI": "nicaragua", "PA": "panama", "DO": "dominican_republic", "JM": "jamaica",
    "BB": "barbados", "BS": "bahamas", "PY": "paraguay", "BZ": "belize", "GT": "guatemala",
    "HN": "honduras", "TT": "trinidad_tobago", "GY": "guyana",
}  # fmt: skip
US_STATES = {
    "CA": "california", "CO": "colorado", "CT": "connecticut", "DE": "delaware", "IN": "indiana",
    "IA": "iowa", "KY": "kentucky", "MD": "maryland", "MN": "minnesota", "MT": "montana",
    "NE": "nebraska", "NH": "new_hampshire", "NJ": "new_jersey", "OR": "oregon",
    "RI": "rhode_island", "TN": "tennessee", "TX": "texas", "UT": "utah", "VA": "virginia",
}  # fmt: skip
LEGACY_LAWS = {"generic": "policy", "us_state": "us_other"}  # codes stored before upstream laws


def place_of(profile) -> str | None:
    """Upstream place key for where the person lives (their first address)."""
    addr = profile.current_address
    if addr is None:
        return None
    country = (addr.country or "").upper()
    state = (addr.state or "").upper()
    if country == "US":
        return US_STATES.get(state, "us_other")
    if country == "CA":
        return "quebec" if state == "QC" else "canada_other"
    if country in EU_EEA:
        return "eu"
    place = COUNTRY_PLACE.get(country)
    return place if place in laws.PLACES else None


def law_for(place: str | None) -> str:
    if place and place in laws.PLACES:
        return laws.applicable(laws.PLACES[place][1])
    return "policy"


def normalize_law(code: str | None) -> str:
    code = LEGACY_LAWS.get(code or "", code or "policy")
    return code if code in laws.DEADLINE_DAYS else "policy"


def deadline_days(code: str | None) -> int:
    return laws.DEADLINE_DAYS.get(normalize_law(code), 30)


def law_name(code: str) -> str:
    return laws.LAW_NAME.get(code) or laws.LAW_NAME.get("policy", "Personal data deletion request")


def request_text(code: str) -> str:
    return laws.request_text(normalize_law(code))


def regulator(code: str | None) -> tuple[str, str] | None:
    return laws.REGULATOR.get(normalize_law(code))


def place_names() -> dict[str, str]:
    return {k: v[0] for k, v in laws.PLACES.items()}


# ----------------------------------------------------------------- brokers
def _url(value: str | None) -> str | None:
    v = (value or "").strip().split()[0] if (value or "").strip() else ""
    if not v or " " in v or "." not in v:
        return None
    return v if v.startswith(("http://", "https://")) else "https://" + v


def _category(key: str) -> str:
    prefix = key.split("-", 1)[0]
    return {
        "ca": "registered_broker", "or": "registered_broker", "tx": "registered_broker",
        "more": "international_broker", "app": "platform", "tel": "telecom",
    }.get(prefix, "registered_broker")  # fmt: skip


def bundled_path() -> Path:
    return Path(str(resources.files("pts.removal.fdb").joinpath("brokers.json")))


def load_raw(path: str | Path | None = None) -> dict[str, Any]:
    data = json.loads(Path(path or bundled_path()).read_text(encoding="utf-8"))
    if not isinstance(data.get("brokers"), dict):
        raise ValueError("not an f*ck_data_brokers brokers.json (no 'brokers' object)")
    return data


def upstream_brokers(data: dict[str, Any], skip_domains: set[str]) -> list:
    """Catalog entries for upstream companies. Duplicates (``same_as``) and companies already
    in our curated catalog (by domain) are skipped."""
    from ..catalog import Broker, Field_, Law, MethodType, RemovalMethod

    out = []
    seen_domains = set(skip_domains)
    for key, e in data["brokers"].items():
        if e.get("same_as"):
            continue
        website = _url(e.get("website"))
        rights = _url(e.get("delete_url")) or _url(e.get("rights_url")) or website
        email = (e.get("email") or "").strip()
        if not website or not (email or rights):
            continue
        cat = _category(key)
        methods = []
        if email and "@" in email:
            methods.append(
                RemovalMethod(
                    type=MethodType.email,
                    email=email,
                    laws=list(Law),  # upstream quotes the person's own law to every company
                    required_fields=[Field_.full_name, Field_.email],
                )
            )
        if rights:
            methods.append(
                RemovalMethod(
                    type=MethodType.manual,
                    url=rights,
                    instructions=(
                        "Submit a deletion and opt-out request on this company's privacy page. "
                        "Use the values below; don't upload an ID unless the law requires it."
                    ),
                )
            )
        places = [p for p in (e.get("only") or []) if p in laws.PLACES]
        try:
            b = Broker(
                id="fdb-" + key.lower().replace("_", "-"),
                name=(e.get("name") or key).strip()[:200],
                url=website,
                category=cat,
                regions=["global"] if cat in ("platform", "international_broker") else ["us"],
                places=places,
                request_subject=e.get("request_subject"),
                methods=methods,
                source=f"f*ck_data_brokers: {e.get('source') or key}",
            )
        except ValueError:
            continue
        if set(b.domains) & seen_domains:
            continue
        seen_domains.update(b.domains)
        out.append(b)
    return out


def privacy_emails(data: dict[str, Any]) -> dict[str, str]:
    """Privacy email of each upstream company, by its website's domain."""
    from urllib.parse import urlsplit

    out: dict[str, str] = {}
    for e in data["brokers"].values():
        website, email = _url(e.get("website")), (e.get("email") or "").strip()
        if website and "@" in email:
            host = (urlsplit(website).hostname or "").lower().removeprefix("www.")
            out.setdefault(host, email)
    return out


@lru_cache
def learned_phrases() -> list[tuple[str, str]]:
    """(phrase, kind) pairs from upstream's learned.json."""
    raw = json.loads(
        resources.files("pts.removal.fdb").joinpath("learned.json").read_text(encoding="utf-8")
    )
    return [
        (phrase.lower(), kind)
        for item in raw
        if isinstance(item, list) and len(item) == 2
        for kind, phrase in [item]
    ]
