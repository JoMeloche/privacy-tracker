"""Where do my full name, home address and phone number show up?

People-search sites block automated lookups, so instead of scraping them this runs
exact-phrase web searches (Brave Search API, set PTS_BRAVE_API_KEY; the free monthly
credit covers about 1,000 searches) and flags results on known data broker and
people-search domains. Broker hits carry the removal catalog's broker id, so they
can feed a data removal campaign.

Without a key it still returns ready-made search links so the check can be done by hand.
"""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote_plus, urlsplit

import httpx

from pts.scanners.base import Finding, Severity
from pts.scanners.http import setting

BRAVE_URL = "https://api.search.brave.com/res/v1/web/search"
# people-search sites, on top of the removal catalog's broker domains
PEOPLE_SEARCH_DOMAINS = {
    "whitepages.com", "spokeo.com", "beenverified.com", "truepeoplesearch.com",
    "fastpeoplesearch.com", "radaris.com", "radaris.ca", "mylife.com", "intelius.com",
    "peoplefinders.com", "instantcheckmate.com", "truthfinder.com", "thatsthem.com",
    "usphonebook.com", "411.com", "canada411.ca", "peekyou.com", "clustrmaps.com",
    "nuwber.com", "nuwber.ca", "familytreenow.com", "searchpeoplefree.com", "addresses.com",
    "zabasearch.com", "officialusa.com", "cyberbackgroundchecks.com", "peoplelooker.com",
    "ussearch.com", "192.com", "advancedbackgroundchecks.com", "smartbackgroundchecks.com",
    "publicrecordsnow.com", "neighbor.report", "rehold.com", "peoplesearchnow.com",
    "411locate.com", "locatefamily.com", "anywho.com", "infotracer.com", "checkpeople.com",
}  # fmt: skip
PHONE_RE = re.compile(r"^\+?[\d\s().-]{7,20}$")


@dataclass
class Person:
    names: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)


def is_phone(text: str) -> bool:
    return bool(PHONE_RE.match(text.strip())) and sum(c.isdigit() for c in text) >= 7


def phone_variants(phone: str) -> list[str]:
    """'+1 (514) 555-0199' -> ['514-555-0199', '(514) 555-0199'] for North American numbers."""
    digits = re.sub(r"\D", "", phone)
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) == 10:
        a, b, c = digits[:3], digits[3:6], digits[6:]
        return [f"{a}-{b}-{c}", f"({a}) {b}-{c}"]
    return [phone.strip()]


def street_part(address: str) -> str:
    """'123 Main St, Apt 4, Montreal QC' -> '123 Main St' (what listings print verbatim)."""
    return address.split(",")[0].strip()


def build_queries(person: Person) -> list[tuple[str, str]]:
    """(label, query) pairs, most revealing first."""
    q: list[tuple[str, str]] = []
    for name in person.names:
        for addr in person.addresses:
            q.append((f"{name} + address", f'"{name}" "{street_part(addr)}"'))
        for phone in person.phones:
            q.append((f"{name} + phone", f'"{name}" "{phone_variants(phone)[0]}"'))
    for addr in person.addresses:
        q.append((f"address {street_part(addr)}", f'"{street_part(addr)}"'))
    for phone in person.phones:
        q.append((f"phone {phone}", " OR ".join(f'"{v}"' for v in phone_variants(phone))))
    for name in person.names:
        q.append((f"name {name}", f'"{name}" (address OR phone OR "lives in" OR age)'))
    seen: dict[str, tuple[str, str]] = {}
    for label, query in q:
        seen.setdefault(query, (label, query))
    return list(seen.values())


def broker_lookup():
    """Return a function url -> (broker_id or None, is_people_search)."""
    try:
        from pts.removal.catalog import get_catalog

        brokers = get_catalog().brokers
    except Exception:  # noqa: BLE001  (removal module optional for scanning)
        brokers = []

    def lookup(url: str) -> tuple[str | None, bool]:
        for b in brokers:
            if b.owns_url(url):
                return b.id, True
        host = (urlsplit(url).hostname or "").lower().removeprefix("www.")
        return None, any(host == d or host.endswith("." + d) for d in PEOPLE_SEARCH_DOMAINS)

    return lookup


def _mentions(text: str, person: Person) -> list[str]:
    low = text.lower()
    hits = []
    for addr in person.addresses:
        if street_part(addr).lower() in low:
            hits.append("address")
            break
    for phone in person.phones:
        if any(v.lower() in low for v in phone_variants(phone)):
            hits.append("phone")
            break
    return hits


async def brave_search(
    client: httpx.AsyncClient, key: str, query: str, count: int = 20
) -> list[dict]:
    resp = await client.get(
        BRAVE_URL,
        params={"q": query, "count": count, "safesearch": "off"},
        headers={"X-Subscription-Token": key, "Accept": "application/json"},
    )
    if resp.status_code == 429:
        raise RuntimeError("Brave Search: rate limited")
    if resp.status_code in (401, 403):
        raise RuntimeError("Brave Search: API key rejected")
    resp.raise_for_status()
    return ((resp.json() or {}).get("web") or {}).get("results") or []


async def check_person(
    client: httpx.AsyncClient, person: Person, options: dict[str, Any], errors: list[str]
) -> list[Finding]:
    queries = build_queries(person)[: int(options.get("max_web_searches", 12))]
    if not queries:
        return []
    key = setting(options, "brave_api_key")
    if not key:
        errors.append(
            "Name/address/phone web search skipped: set PTS_BRAVE_API_KEY "
            "(Brave Search API, free monthly credit). Manual search links are listed instead."
        )
        return [
            Finding(
                category="people.search_link",
                title=f"Search by hand: {label}",
                value=query,
                severity=Severity.info,
                source_url=f"https://duckduckgo.com/?q={quote_plus(query)}",
                raw={"query": query},
            )
            for label, query in queries
        ]

    lookup = broker_lookup()
    sem = asyncio.Semaphore(2)

    async def run(label: str, query: str):
        async with sem:
            return label, query, await brave_search(client, key, query)

    findings: dict[str, Finding] = {}
    for outcome in await asyncio.gather(*(run(*q) for q in queries), return_exceptions=True):
        if isinstance(outcome, BaseException):
            errors.append(f"web search: {outcome}")
            continue
        label, query, results = outcome
        for r in results:
            url = r.get("url") or ""
            if not url or url in findings:
                continue
            broker_id, people_site = lookup(url)
            text = re.sub(r"<[^>]+>", "", f"{r.get('title', '')} {r.get('description', '')}")
            exposed = _mentions(text, person)
            if not people_site and not exposed:
                continue  # an ordinary page that only shares the name
            sev = Severity.high if exposed else Severity.medium
            what = " and ".join(exposed) if exposed else "your name"
            findings[url] = Finding(
                category="people.listing" if people_site else "people.mention",
                title=(
                    f"People-search listing shows {what}"
                    if people_site
                    else f"Web page shows {what}"
                ),
                value=url,
                severity=sev,
                source_url=url,
                raw={
                    "query": query,
                    "matched": label,
                    "exposed": exposed,
                    "broker_id": broker_id,
                    "snippet": text[:300],
                },
            )
    return sorted(findings.values(), key=lambda f: (f.severity != Severity.high, f.value))
