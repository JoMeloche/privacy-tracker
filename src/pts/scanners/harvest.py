"""OSINT harvesting for a domain, written from scratch (no theHarvester code).

Sources
  * Certificate transparency logs (crt.sh, CertSpotter fallback) -> subdomains
  * DNS (A/AAAA/MX/NS/TXT/SOA/CAA, SPF, DMARC)               -> records, mail posture
  * The domain's own public pages (home, contact, security.txt) -> email addresses
"""

from __future__ import annotations

import asyncio
import html
import re
from collections.abc import Iterable
from typing import Any

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.http import close_client, make_client

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
OBFUSCATED_RE = re.compile(
    r"([A-Za-z0-9._%+-]+)\s*[\[\(\{]\s*at\s*[\]\)\}]\s*([A-Za-z0-9-]+(?:\s*[\[\(\{]\s*dot\s*[\]\)\}]\s*[A-Za-z0-9-]+)+)",
    re.I,
)
DOT_RE = re.compile(r"\s*[\[\(\{]\s*dot\s*[\]\)\}]\s*", re.I)
EMAIL_PAGES = (
    "/",
    "/contact",
    "/contact-us",
    "/about",
    "/about-us",
    "/impressum",
    "/legal",
    "/privacy",
    "/.well-known/security.txt",
    "/security.txt",
    "/humans.txt",
)
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")
# file extensions that look like emails but are image names, e.g. logo@2x.png
_FAKE_EMAIL_TLDS = {"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js"}


def normalize_domain(value: str) -> str:
    d = value.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d).split("/")[0].split(":")[0].rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    if not DOMAIN_RE.match(d):
        raise ValueError(f"not a valid domain: {value!r}")
    return d


# ----------------------------------------------------------------- CT logs ---


def parse_ct_names(names: Iterable[str], domain: str) -> set[str]:
    out: set[str] = set()
    for blob in names:
        for name in str(blob).splitlines():
            name = name.strip().lower().lstrip("*.").rstrip(".")
            if name and (name == domain or name.endswith("." + domain)) and DOMAIN_RE.match(name):
                out.add(name)
    return out


async def ct_crtsh(client: httpx.AsyncClient, domain: str) -> set[str]:
    resp = await client.get(
        "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=60
    )
    resp.raise_for_status()
    rows = resp.json()
    return parse_ct_names((r.get("name_value", "") for r in rows), domain) | parse_ct_names(
        (r.get("common_name", "") for r in rows), domain
    )


async def ct_certspotter(client: httpx.AsyncClient, domain: str) -> set[str]:
    resp = await client.get(
        "https://api.certspotter.com/v1/issuances",
        params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
    )
    resp.raise_for_status()
    return parse_ct_names((n for row in resp.json() for n in row.get("dns_names", [])), domain)


async def subdomains_from_ct(
    client: httpx.AsyncClient, domain: str, errors: list[str]
) -> tuple[set[str], str]:
    for label, fn in (("crt.sh", ct_crtsh), ("certspotter", ct_certspotter)):
        try:
            names = await fn(client, domain)
            return names, label
        except (httpx.HTTPError, ValueError) as exc:
            errors.append(f"{label}: {type(exc).__name__}: {exc}"[:300])
    return set(), ""


# --------------------------------------------------------------------- DNS ---


class DNSLookupError(Exception):
    """The lookup failed (timeout, no reachable nameserver), as opposed to "no such record"."""


async def resolve(resolver: Any, name: str, rtype: str) -> list[str]:
    try:
        answer = await resolver.resolve(name, rtype)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        raise DNSLookupError(f"{name} {rtype}: {type(exc).__name__}") from exc
    out = []
    for rr in answer:
        if rtype == "TXT":
            out.append(b"".join(rr.strings).decode("utf-8", "replace"))
        else:
            out.append(rr.to_text())
    return out


async def resolve_quiet(resolver: Any, name: str, rtype: str) -> list[str]:
    try:
        return await resolve(resolver, name, rtype)
    except DNSLookupError:
        return []


def soa_email(soa: str) -> str | None:
    """SOA RNAME 'hostmaster.example.com.' -> 'hostmaster@example.com'."""
    parts = soa.split()
    if len(parts) < 2:
        return None
    rname = parts[1].rstrip(".").replace("\\.", "\x00")
    if "." not in rname:
        return None
    local, _, host = rname.partition(".")
    return f"{local.replace(chr(0), '.')}@{host}".lower()


def dmarc_emails(record: str) -> list[str]:
    out = []
    for tag in re.findall(r"\bru[af]\s*=\s*([^;]+)", record, re.I):
        for uri in tag.split(","):
            uri = uri.strip()
            if uri.lower().startswith("mailto:"):
                out.append(uri[7:].split("!")[0].lower())
    return out


def mail_posture(domain: str, txt: list[str], dmarc: list[str], has_mx: bool) -> list[Finding]:
    findings: list[Finding] = []
    spf = [t for t in txt if t.lower().startswith("v=spf1")]
    dm = [t for t in dmarc if t.lower().startswith("v=dmarc1")]
    if not spf:
        findings.append(
            Finding(
                category="dns.mail",
                title="No SPF record",
                value=domain,
                severity=Severity.medium,
                raw={
                    "advice": "Publish an SPF record ('v=spf1 -all' if the domain sends no mail)."
                },
            )
        )
    elif any(re.search(r"[+?]all\b", s) for s in spf):
        findings.append(
            Finding(
                category="dns.mail",
                title="Permissive SPF policy",
                value=spf[0],
                severity=Severity.medium,
                raw={"advice": "End the SPF record with '-all' or '~all'."},
            )
        )
    if not dm:
        findings.append(
            Finding(
                category="dns.mail",
                title="No DMARC record",
                value=f"_dmarc.{domain}",
                severity=Severity.medium if has_mx or spf else Severity.low,
                raw={"advice": "Publish a DMARC record so others can't easily spoof this domain."},
            )
        )
    else:
        policy = re.search(r"\bp\s*=\s*(\w+)", dm[0], re.I)
        if policy and policy.group(1).lower() == "none":
            findings.append(
                Finding(
                    category="dns.mail",
                    title="DMARC policy is 'none'",
                    value=dm[0],
                    severity=Severity.low,
                    raw={
                        "advice": "Move DMARC to p=quarantine or p=reject once reports look clean."
                    },
                )
            )
    return findings


# ------------------------------------------------------------------ Emails ---


def extract_emails(text: str) -> set[str]:
    text = html.unescape(text)
    found = {m.group(0) for m in EMAIL_RE.finditer(text)}
    for local, host in OBFUSCATED_RE.findall(text):
        found.add(f"{local}@{DOT_RE.sub('.', host)}")
    return {
        e.lower().strip(".") for e in found if e.rsplit(".", 1)[-1].lower() not in _FAKE_EMAIL_TLDS
    }


def on_domain(email: str, domain: str) -> bool:
    host = email.rsplit("@", 1)[-1]
    return host == domain or host.endswith("." + domain)


async def emails_from_site(
    client: httpx.AsyncClient, domain: str, pages: Iterable[str]
) -> dict[str, str]:
    """Return {email: first page URL it was seen on}."""
    seen: dict[str, str] = {}

    async def fetch(path: str) -> tuple[str, str]:
        url = f"https://{domain}{path}"
        try:
            resp = await client.get(url)
            ctype = resp.headers.get("content-type", "")
            if resp.status_code == 200 and ("text" in ctype or "html" in ctype or not ctype):
                return str(resp.url), resp.text[:2_000_000]
        except httpx.HTTPError:
            pass
        return url, ""

    for url, body in await asyncio.gather(*(fetch(p) for p in pages)):
        for e in sorted(extract_emails(body)):
            seen.setdefault(e, url)
    return seen


# ----------------------------------------------------------------- Scanner ---


@register
class HarvestScanner(Scanner):
    name = "harvest"
    title = "OSINT harvesting"
    description = (
        "Subdomains from certificate transparency, DNS records and public email addresses."
    )
    target_kind = "domain"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        result = ScanResult(
            scanner=self.name, target=target, started_at=self.now(), finished_at=self.now()
        )
        try:
            domain = normalize_domain(target)
        except ValueError as exc:
            result.errors.append(str(exc))
            result.finished_at = self.now()
            return result
        result.target = domain

        resolver = options.get("resolver") or dns.asyncresolver.Resolver()
        if options.get("resolver") is None:
            resolver.lifetime = float(options.get("dns_timeout", 5.0))
        client = make_client(options)
        try:
            await asyncio.gather(
                self._dns(domain, resolver, result),
                self._subdomains(domain, client, resolver, options, result),
                self._site_emails(domain, client, options, result),
            )
        finally:
            await close_client(client, options)

        # one entry per email, regardless of where it came from
        emails: dict[str, Finding] = {}
        rest = []
        for f in result.findings:
            if f.category == "email":
                emails.setdefault(f.value, f)
            else:
                rest.append(f)
        result.findings = rest + sorted(emails.values(), key=lambda f: f.value)
        result.finished_at = self.now()
        return result

    async def _dns(self, domain: str, resolver: Any, result: ScanResult) -> None:
        failed: set[str] = set()

        async def lookup(name: str, rtype: str) -> list[str]:
            try:
                return await resolve(resolver, name, rtype)
            except DNSLookupError as exc:
                failed.add(f"{name}/{rtype}")
                result.errors.append(f"DNS lookup failed: {exc}")
                return []

        answers = await asyncio.gather(*(lookup(domain, t) for t in RECORD_TYPES))
        records = dict(zip(RECORD_TYPES, answers, strict=True))
        dmarc = await lookup(f"_dmarc.{domain}", "TXT")
        for rtype, values in records.items():
            for v in values:
                result.findings.append(
                    Finding(
                        category="dns",
                        title=f"{rtype} record",
                        value=v,
                        source_url=f"dns:{domain}/{rtype}",
                        raw={"type": rtype, "name": domain},
                    )
                )
        for v in dmarc:
            result.findings.append(
                Finding(
                    category="dns",
                    title="DMARC record",
                    value=v,
                    source_url=f"dns:_dmarc.{domain}/TXT",
                    raw={"type": "TXT", "name": f"_dmarc.{domain}"},
                )
            )
        if not any(records.values()):
            result.errors.append(f"no DNS records found for {domain}")
            return
        # only judge SPF/DMARC when the lookups actually answered, to avoid false alarms
        if not failed & {f"{domain}/TXT", f"_dmarc.{domain}/TXT", f"{domain}/MX"}:
            result.findings.extend(mail_posture(domain, records["TXT"], dmarc, bool(records["MX"])))

        for soa in records["SOA"]:
            if e := soa_email(soa):
                result.findings.append(
                    Finding(
                        category="email",
                        title="Email in SOA record",
                        value=e,
                        source_url=f"dns:{domain}/SOA",
                        raw={"source": "dns-soa"},
                    )
                )
        for rec in dmarc:
            for e in dmarc_emails(rec):
                result.findings.append(
                    Finding(
                        category="email",
                        title="Email in DMARC record",
                        value=e,
                        source_url=f"dns:_dmarc.{domain}/TXT",
                        raw={"source": "dns-dmarc"},
                    )
                )

    async def _subdomains(
        self,
        domain: str,
        client: httpx.AsyncClient,
        resolver: Any,
        options: dict[str, Any],
        result: ScanResult,
    ) -> None:
        if options.get("subdomains") is False:
            return
        names, source = await subdomains_from_ct(client, domain, result.errors)
        names.discard(domain)
        resolve_limit = int(options.get("resolve_limit", 200))
        live: dict[str, list[str]] = {}
        to_resolve = sorted(names)[:resolve_limit]
        sem = asyncio.Semaphore(int(options.get("concurrency", 20)))

        async def check(name: str) -> None:
            async with sem:
                ips = await resolve_quiet(resolver, name, "A") or await resolve_quiet(
                    resolver, name, "AAAA"
                )
                if ips:
                    live[name] = ips

        await asyncio.gather(*(check(n) for n in to_resolve))
        for name in sorted(names):
            ips = live.get(name)
            result.findings.append(
                Finding(
                    category="subdomain",
                    title="Subdomain (resolves)" if ips else "Subdomain",
                    value=name,
                    severity=Severity.low if ips else Severity.info,
                    source_url=f"https://crt.sh/?q={name}" if source == "crt.sh" else None,
                    raw={"source": source, "addresses": ips or [], "resolved": name in to_resolve},
                )
            )
        if len(names) > resolve_limit:
            result.errors.append(
                f"only resolved the first {resolve_limit} of {len(names)} subdomains"
            )

    async def _site_emails(
        self, domain: str, client: httpx.AsyncClient, options: dict[str, Any], result: ScanResult
    ) -> None:
        if options.get("emails") is False:
            return
        seen = await emails_from_site(client, domain, options.get("email_pages", EMAIL_PAGES))
        include_external = bool(options.get("include_external_emails", False))
        for email, url in seen.items():
            if include_external or on_domain(email, domain):
                result.findings.append(
                    Finding(
                        category="email",
                        title="Public email address",
                        value=email,
                        severity=Severity.low,
                        source_url=url,
                        raw={"source": "website"},
                    )
                )
