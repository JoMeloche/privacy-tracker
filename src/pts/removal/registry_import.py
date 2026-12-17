"""Turn the California Data Broker Registry CSV into catalog entries.

The registry (https://cppa.ca.gov/data_broker_registry/) lists every broker
registered in California with a contact email and website. Column names change
from year to year, so they are matched by keyword.
"""

from __future__ import annotations

import csv
import io
import re
from datetime import date

from .catalog import Broker, Catalog, Law, MethodType, RemovalMethod

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")


def _col(headers: list[str], *keywords: str, exclude: tuple[str, ...] = ()) -> str | None:
    for h in headers:
        low = h.lower()
        if all(k in low for k in keywords) and not any(x in low for x in exclude):
            return h
    return None


def _slug(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return s[:60] or "broker"


def _url(v: str) -> str | None:
    v = (v or "").strip().split()[0] if (v or "").strip() else ""
    if not v:
        return None
    return v if v.startswith(("http://", "https://")) else "https://" + v


def import_registry(text: str, existing: Catalog | None = None) -> Catalog:
    rows = list(csv.DictReader(io.StringIO(text.lstrip("\ufeff"))))
    if not rows:
        return Catalog(brokers=[])
    headers = list(rows[0].keys())
    c_name = _col(headers, "name", exclude=("dba", "doing business", "contact"))
    c_web = _col(headers, "website") or _col(headers, "url")
    c_email = _col(headers, "email")
    if not (c_name and c_web and c_email):
        raise ValueError(f"unrecognised registry columns: {headers[:12]}")
    taken = {b.id for b in existing.brokers} if existing else set()
    known_domains = {d for b in existing.brokers for d in b.domains} if existing else set()
    out: list[Broker] = []
    for row in rows:
        name = (row.get(c_name) or "").strip()
        url = _url(row.get(c_web) or "")
        m = EMAIL_RE.search(row.get(c_email) or "")
        if not (name and url and m):
            continue
        try:
            broker = Broker(
                id="ca-" + _slug(name),
                name=name,
                url=url,
                category="registered_broker",
                regions=["us"],
                methods=[
                    RemovalMethod(
                        type=MethodType.email,
                        email=m.group(0),
                        laws=[Law.ccpa, Law.us_state, Law.generic],
                        required_fields=[],
                    )
                ],
                source="California Data Broker Registry",
                last_verified=date.today().isoformat(),
            )
        except ValueError:
            continue
        # Skip brokers already curated in the built-in catalog (by domain).
        if set(broker.domains) & known_domains or broker.id in taken:
            continue
        taken.add(broker.id)
        out.append(broker)
    return Catalog(brokers=out)
