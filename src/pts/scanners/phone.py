"""What does a phone number give away, and where is it published?

Offline (no network):
  * Parses the number with Google's libphonenumber (the ``phonenumbers`` package):
    valid or not, country and region, original carrier, line type (mobile, landline,
    VoIP, toll-free...) and time zone. VoIP and prepaid-looking numbers are worth
    knowing about because they are often used to impersonate people.

Online:
  * Exact-phrase web searches for every common way of writing the number, with results
    on people-search and data broker sites flagged (shared with the ``everything`` scan's
    people check, so broker hits carry the removal catalog's broker id).
  * Public messaging links (wa.me, t.me) and caller-ID / spam report sites that list the
    number.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote_plus, urlsplit

import phonenumbers
from phonenumbers import PhoneNumberFormat, PhoneNumberType, carrier, geocoder, timezone

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.http import close_client, make_client
from pts.scanners.people import broker_lookup
from pts.search import web_search

LINE_TYPES = {
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE: "landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "landline or mobile",
    PhoneNumberType.TOLL_FREE: "toll-free",
    PhoneNumberType.PREMIUM_RATE: "premium rate",
    PhoneNumberType.SHARED_COST: "shared cost",
    PhoneNumberType.VOIP: "VoIP",
    PhoneNumberType.PERSONAL_NUMBER: "personal number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "company number",
    PhoneNumberType.VOICEMAIL: "voicemail",
}
# sites where a listed number means "someone reported or looked this up"
CALLER_ID_DOMAINS = {
    "whocalledme.com", "800notes.com", "callercenter.com", "shouldianswer.com",
    "tellows.com", "tellows.ca", "who-called.co.uk", "whocallsme.com", "sync.me",
    "callername.com", "numberguru.com", "spokeo.com", "truecaller.com", "unknownphone.com",
    "reversephonelookup.com", "calleridtest.com", "okcaller.com", "robokiller.com",
}  # fmt: skip
MESSAGING_DOMAINS = {"wa.me", "api.whatsapp.com", "t.me", "telegram.me", "signal.me", "viber.me"}


def parse_phone(value: str, region: str = "US") -> phonenumbers.PhoneNumber:
    """Parse a number typed any way. Without +country code, ``region`` is assumed."""
    text = value.strip()
    if text.startswith("00"):
        text = "+" + text[2:]
    try:
        return phonenumbers.parse(text, None if text.startswith("+") else region.upper())
    except phonenumbers.NumberParseException as exc:
        raise ValueError(f"not a phone number: {value!r} ({exc})") from None


def number_variants(num: phonenumbers.PhoneNumber) -> list[str]:
    """Ways people write the number on the web, most common first, without duplicates."""
    e164 = phonenumbers.format_number(num, PhoneNumberFormat.E164)
    national = phonenumbers.format_number(num, PhoneNumberFormat.NATIONAL)
    intl = phonenumbers.format_number(num, PhoneNumberFormat.INTERNATIONAL)
    nsn = phonenumbers.national_significant_number(num)
    out = [national, intl, e164]
    if num.country_code == 1 and len(nsn) == 10:
        a, b, c = nsn[:3], nsn[3:6], nsn[6:]
        out = [f"{a}-{b}-{c}", f"({a}) {b}-{c}", f"{a}.{b}.{c}", f"+1 {a}-{b}-{c}", *out]
    seen: dict[str, None] = {}
    for v in out:
        seen.setdefault(v)
    return list(seen)


def describe(num: phonenumbers.PhoneNumber, lang: str = "en") -> dict[str, Any]:
    region = phonenumbers.region_code_for_number(num)
    return {
        "valid": phonenumbers.is_valid_number(num),
        "possible": phonenumbers.is_possible_number(num),
        "e164": phonenumbers.format_number(num, PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(num, PhoneNumberFormat.INTERNATIONAL),
        "country_code": num.country_code,
        "region": region,
        "location": geocoder.description_for_number(num, lang) or None,
        "carrier": carrier.name_for_number(num, lang) or None,
        "line_type": LINE_TYPES.get(phonenumbers.number_type(num), "unknown"),
        "time_zones": [t for t in timezone.time_zones_for_number(num) if t != "Etc/Unknown"],
    }


def info_findings(info: dict[str, Any]) -> list[Finding]:
    e164 = info["e164"]
    findings = [
        Finding(
            category="phone.info",
            title="Phone number details",
            value=" · ".join(
                str(x)
                for x in (
                    info["international"],
                    info["line_type"],
                    info["location"] or info["region"],
                    info["carrier"],
                )
                if x
            ),
            raw=info,
        )
    ]
    if info["location"]:
        findings.append(
            Finding(
                category="phone.location",
                title="Area the number is tied to",
                value=info["location"],
                severity=Severity.low,
                raw={
                    "advice": "Anyone with the number can see this area. It comes from the "
                    "number itself and can't be removed, only avoided by using another number.",
                    "e164": e164,
                },
            )
        )
    if info["line_type"] == "VoIP":
        findings.append(
            Finding(
                category="phone.voip",
                title="VoIP number",
                value=e164,
                severity=Severity.info,
                raw={
                    "advice": "Some banks and sites refuse VoIP numbers for two-factor codes. "
                    "If this is your real number, that's fine; if someone gave it to you as "
                    "theirs, it is easy to get anonymously."
                },
            )
        )
    return findings


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().removeprefix("www.")


def _on(host: str, domains: set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in domains)


def build_queries(variants: list[str]) -> list[tuple[str, str]]:
    quoted = " OR ".join(f'"{v}"' for v in variants[:4])
    e164 = next((v for v in variants if v.startswith("+") and " " not in v), variants[0])
    digits = e164.lstrip("+")
    return [
        ("anywhere", quoted),
        ("people-search sites", f"{quoted} (address OR owner OR name OR age)"),
        ("caller ID and spam reports", f"{quoted} (who called OR spam OR scam OR caller)"),
        ("messaging links", f'"wa.me/{digits}" OR "t.me/+{digits}"'),
    ]


def _mentions(text: str, variants: list[str], digits: str) -> bool:
    if any(v.lower() in text.lower() for v in variants):
        return True
    # numbers written with odd spacing: compare digit runs
    return digits[-10:] in re.sub(r"\D", "", text)


async def search_exposure(
    client: Any,
    variants: list[str],
    digits: str,
    options: dict[str, Any],
    errors: list[str],
) -> list[Finding]:
    queries = build_queries(variants)[: int(options.get("max_web_searches", 4))]
    lookup = broker_lookup()
    sem = asyncio.Semaphore(2)

    async def one(query: str):
        async with sem:
            return await web_search(client, query, options)

    outcomes = await asyncio.gather(*(one(q) for _, q in queries), return_exceptions=True)
    findings: dict[str, Finding] = {}
    links: list[Finding] = []
    for (label, query), outcome in zip(queries, outcomes, strict=True):
        if isinstance(outcome, BaseException):
            if not any(str(outcome) in e for e in errors):
                errors.append(f"web search failed: {outcome}")
            links.append(
                Finding(
                    category="phone.search_link",
                    title=f"Search by hand: {label}",
                    value=query,
                    source_url=f"https://duckduckgo.com/?q={quote_plus(query)}",
                    raw={"query": query},
                )
            )
            continue
        results, engine = outcome
        for r in results:
            url = r.get("url") or ""
            if not url or url in findings:
                continue
            host = _host(url)
            text = f"{r.get('title', '')} {r.get('description', '')}"
            broker_id, people_site = lookup(url)
            if host in MESSAGING_DOMAINS:
                cat, title, sev = "phone.messaging", "Public messaging link", Severity.medium
            elif people_site:
                # same category as the people check, so "Request removal" picks it up
                cat, title, sev = (
                    "people.listing",
                    "People-search listing shows phone",
                    Severity.high,
                )
            elif _on(host, CALLER_ID_DOMAINS):
                cat, title, sev = "phone.caller_id", "Listed on a caller-ID site", Severity.low
            elif _mentions(text, variants, digits):
                cat, title, sev = "phone.mention", "Web page shows this number", Severity.medium
            else:
                continue
            findings[url] = Finding(
                category=cat,
                title=title,
                value=url,
                severity=sev,
                source_url=url,
                raw={
                    "query": query,
                    "matched": label,
                    "engine": engine,
                    "broker_id": broker_id,
                    "exposed": ["phone"] if cat == "people.listing" else [],
                    "snippet": re.sub(r"<[^>]+>", "", text)[:300],
                },
            )
    order = {Severity.high: 0, Severity.medium: 1, Severity.low: 2, Severity.info: 3}
    return sorted(findings.values(), key=lambda f: (order[f.severity], f.value)) + links


@register
class PhoneScanner(Scanner):
    name = "phone"
    title = "Phone number check"
    description = (
        "Carrier, line type and area of a phone number, and where it is published: "
        "people-search sites, caller-ID sites, messaging links and other web pages."
    )
    target_kind = "phone"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        result = ScanResult(
            scanner=self.name, target=target.strip(), started_at=self.now(), finished_at=self.now()
        )
        try:
            num = parse_phone(target, str(options.get("default_region", "US")))
        except ValueError as exc:
            result.errors.append(str(exc))
            result.finished_at = self.now()
            return result
        info = describe(num)
        result.target = info["international"]
        result.findings += info_findings(info)
        if not info["valid"]:
            result.errors.append(
                f"{info['international']} is not a valid number for "
                f"{info['region'] or 'any country'}; web results may be unrelated. "
                "Add the country code (e.g. +1, +44) if it is missing."
            )

        if options.get("web_search", True):
            client = make_client(options)
            try:
                result.findings += await search_exposure(
                    client,
                    number_variants(num),
                    info["e164"].lstrip("+"),
                    options,
                    result.errors,
                )
            finally:
                await close_client(client, options)
        order = {Severity.high: 0, Severity.medium: 1, Severity.low: 2, Severity.info: 3}
        result.findings.sort(key=lambda f: order[f.severity])  # stable: details stay first
        result.finished_at = self.now()
        return result
