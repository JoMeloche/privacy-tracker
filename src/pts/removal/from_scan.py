"""Turn a finished scan into a pre-filled removal campaign.

What a scan can feed in:

* ``people.listing`` findings on a catalog broker: that broker, with the listing URL
  (which most opt-out forms need) pre-filled.
* ``people.listing`` findings on other people-search sites: a manual request per site.
* ``account`` findings: a "review or delete this account" task per site. Accounts
  guessed from a name (not searched directly) start unticked.
* ``breach`` findings: a "delete your data" task per breached service.
* The identity that was scanned (names, emails, phones, addresses) pre-fills the
  profile. The person reviews everything before anything is sent.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .catalog import Catalog, site_broker_id

CA_POSTAL = re.compile(r"\b([A-Z]\d[A-Z]) ?(\d[A-Z]\d)\b", re.I)
US_ZIP = re.compile(r"\b(\d{5})(?:-\d{4})?\b")
REGION = re.compile(r"\b([A-Z]{2})\b")
CA_PROVINCES = {"AB", "BC", "MB", "NB", "NL", "NS", "NT", "NU", "ON", "PE", "QC", "SK", "YT"}
PROVINCE_NAMES = {
    "alberta": "AB", "british columbia": "BC", "manitoba": "MB", "new brunswick": "NB",
    "newfoundland and labrador": "NL", "nova scotia": "NS", "ontario": "ON",
    "prince edward island": "PE", "quebec": "QC", "québec": "QC", "saskatchewan": "SK",
}  # fmt: skip
UNIT = re.compile(r"^(apt|apartment|unit|suite|ste|app|appt|#)\b", re.I)


@dataclass
class PlanItem:
    broker_id: str
    kind: str  # broker | site | account | breach
    label: str
    reason: str
    urls: list[str] = field(default_factory=list)
    checked: bool = True


@dataclass
class Plan:
    profile: dict[str, Any]  # values for the profile form (strings)
    items: list[PlanItem]
    scan_label: str

    def item(self, broker_id: str) -> PlanItem | None:
        return next((i for i in self.items if i.broker_id == broker_id), None)


def split_name(name: str) -> tuple[str, str, str]:
    parts = name.split()
    if not parts:
        return "", "", ""
    if len(parts) == 1:
        return parts[0], "", ""
    return parts[0], " ".join(parts[1:-1]), parts[-1]


def parse_address(text: str) -> dict[str, str]:
    """Best-effort split of a one-line address; the person can correct it on the form."""
    out = {"street": "", "city": "", "state": "", "postal_code": "", "country": ""}
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if not parts:
        return out
    while len(parts) > 1 and UNIT.match(parts[1]):
        parts[0:2] = [f"{parts[0]}, {parts[1]}"]
    out["street"] = parts[0]
    rest = " ".join(parts[1:])
    for name, code in PROVINCE_NAMES.items():
        rest, n = re.subn(rf"\b{name}\b", code, rest, flags=re.I)
        if n:
            break
    if m := CA_POSTAL.search(rest):
        out["postal_code"] = f"{m.group(1)} {m.group(2)}".upper()
        out["country"] = "CA"
        rest = rest[: m.start()] + rest[m.end() :]
    elif m := US_ZIP.search(rest):
        out["postal_code"] = m.group(1)
        out["country"] = "US"
        rest = rest[: m.start()] + rest[m.end() :]
    for m in REGION.finditer(rest):
        code = m.group(1)
        if code in ("US", "USA", "CA") and not out["state"]:
            continue
        out["state"] = code
        if code in CA_PROVINCES:
            out["country"] = "CA"
        elif not out["country"]:
            out["country"] = "US"
        rest = rest[: m.start()] + rest[m.end() :]
        break
    rest = re.sub(r"\b(USA|United States|Canada)\b", "", rest, flags=re.I)
    out["city"] = " ".join(rest.replace(",", " ").split())
    return out


def _inputs(job_scanner: str, target: str, findings: list[dict]) -> dict[str, list[str]]:
    for f in findings:
        if f.get("category") == "summary" and isinstance((f.get("raw") or {}).get("inputs"), dict):
            return {k: list(v) for k, v in f["raw"]["inputs"].items()}
    kinds: dict[str, list[str]] = {"emails": [], "usernames": [], "names": [], "phones": []}
    kinds["addresses"] = []
    if job_scanner == "email":
        kinds["emails"] = [target]
    elif job_scanner == "username":
        kinds["usernames"] = [target]
    return kinds


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().removeprefix("www.")


def build_plan(job_scanner: str, target: str, result: dict, catalog: Catalog) -> Plan:
    findings: list[dict] = list(result.get("findings") or [])
    inputs = _inputs(job_scanner, target, findings)

    first, middle, last = split_name((inputs.get("names") or [""])[0])
    addr = parse_address((inputs.get("addresses") or [""])[0])
    profile = {
        "first_name": first,
        "middle_name": middle,
        "last_name": last,
        "aliases": ", ".join(inputs.get("names", [])[1:] + inputs.get("usernames", [])),
        "emails": "\n".join(inputs.get("emails", [])),
        "phones": "\n".join(inputs.get("phones", [])),
        **addr,
        "country": addr["country"] or "US",
    }

    items: dict[str, PlanItem] = {}

    def add(bid: str, kind: str, label: str, reason: str, url: str | None, checked=True):
        it = items.get(bid)
        if it is None:
            it = items[bid] = PlanItem(bid, kind, label, reason, [], checked)
        else:
            it.checked = it.checked or checked
        if url and url not in it.urls:
            it.urls.append(url)

    for f in findings:
        cat, raw, url = f.get("category"), f.get("raw") or {}, f.get("value") or ""
        if cat == "people.listing":
            try:
                broker = catalog.get(raw["broker_id"]) if raw.get("broker_id") else None
            except KeyError:
                broker = None
            broker = broker or catalog.for_url(url)
            exposed = " and ".join(raw.get("exposed") or []) or "your name"
            if broker:
                add(broker.id, "broker", broker.name, f"Listing shows {exposed}", url)
            elif host := _host(url):
                add(site_broker_id("site", host), "site", host, f"Listing shows {exposed}", url)
        elif cat == "account" and url.startswith(("http://", "https://")):
            host = _host(url)
            if not host:
                continue
            guessed = "guessed from the name" in (f.get("title") or "")
            label = raw.get("site") or host
            reason = "Account found" + (
                " (guessed from your name, may not be you)" if guessed else ""
            )
            add(site_broker_id("account", host), "account", label, reason, url, not guessed)
        elif cat == "breach":
            domain = (raw.get("domain") or "").lower().strip()
            if not domain or "." not in domain:
                continue
            exposed = ", ".join((raw.get("data_exposed") or [])[:4])
            reason = f"Data breach: {f.get('value')}" + (f" ({exposed})" if exposed else "")
            add(site_broker_id("breach", domain), "breach", f.get("value") or domain, reason, None)

    order = {"broker": 0, "site": 1, "breach": 2, "account": 3}
    plan_items = sorted(items.values(), key=lambda i: (order[i.kind], i.label.lower()))
    return Plan(profile=profile, items=plan_items, scan_label=target)
