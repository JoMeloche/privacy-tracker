"""Is a removed listing back? Checked 30 to 60 days after a broker confirms a removal.

Two signals, strongest first:

1. The listing URLs the user gave for this broker: 404/410 means gone, a page on the
   broker's own domain that still shows the person's name means it's back.
2. An exact-name web search limited to the broker's domain (``site:``), through the same
   engines the people scanner uses. A result on that domain with the name means it's back.

People-search sites often block automated visits, so "can't tell" is a real outcome; the
caller turns it into a to-do for the user rather than guessing.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

import httpx

from .catalog import Broker
from .profile import SubjectProfile

Search = Callable[[httpx.AsyncClient, str, dict[str, Any]], Awaitable[tuple[list[dict], str]]]

# brokers whose listings are public pages worth looking for
LISTING_CATEGORIES = {"people_search", "genealogy", "face_search"}


class Verdict(StrEnum):
    present = "present"
    gone = "gone"
    unknown = "unknown"


@dataclass
class ListingCheck:
    verdict: Verdict
    evidence: str | None = None  # URL where the listing was seen
    detail: str = ""


def verifiable(broker: Broker, profile: SubjectProfile | None = None) -> bool:
    return (
        broker.category in LISTING_CATEGORIES
        or broker.search_url is not None
        or bool(profile and profile.profile_urls.get(broker.id))
    )


def _names(profile: SubjectProfile) -> list[tuple[str, str]]:
    out = [(profile.first_name, profile.last_name)]
    for alias in profile.aliases:
        parts = alias.split()
        if len(parts) >= 2:
            out.append((parts[0], parts[-1]))
    return [(f.strip(), last.strip()) for f, last in out if f.strip() and last.strip()]


def shows_person(text: str, profile: SubjectProfile) -> bool:
    low = re.sub(r"<[^>]+>", " ", text).lower()
    return any(
        re.search(rf"\b{re.escape(f.lower())}\b", low)
        and re.search(rf"\b{re.escape(last.lower())}\b", low)
        for f, last in _names(profile)
    )


def _default_search() -> Search:
    from pts.search import web_search

    return web_search


async def check_listing(
    client: httpx.AsyncClient,
    broker: Broker,
    profile: SubjectProfile,
    options: dict[str, Any] | None = None,
    search: Search | None = None,
) -> ListingCheck:
    options = options or {}
    gone_urls = 0
    for url in profile.profile_urls.get(broker.id, [])[:3]:
        try:
            resp = await client.get(url)
        except httpx.HTTPError:
            continue
        if resp.status_code in (404, 410):
            gone_urls += 1
        elif (
            resp.status_code == 200
            and broker.owns_url(str(resp.url))
            and shows_person(resp.text, profile)
        ):
            return ListingCheck(Verdict.present, url, "your listing page is online again")

    domain = broker.domains[0] if broker.domains else (broker.url.host or "")
    first, last = _names(profile)[0]
    query = f'site:{domain} "{first} {last}"'
    try:
        results, engine = await (search or _default_search())(client, query, options)
    except Exception as e:  # noqa: BLE001  (SearchUnavailable, HTTP errors: can't tell)
        if gone_urls:
            return ListingCheck(Verdict.gone, None, "your listing page is gone (HTTP 404)")
        return ListingCheck(Verdict.unknown, None, f"web search failed: {e}")
    for r in results:
        url = r.get("url") or ""
        text = f"{r.get('title', '')} {r.get('description', '')}"
        if url and broker.owns_url(url) and shows_person(text, profile):
            return ListingCheck(Verdict.present, url, f"found by a {engine} search")
    return ListingCheck(Verdict.gone, None, f"a {engine} search found no listing")
