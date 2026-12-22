"""Domain monitoring: look-alike domains, certificate health and new subdomains.

Built on the harvest scanner's DNS and certificate transparency helpers, written from
scratch (no dnstwist code).

  * Look-alikes: typos, swapped letters, homoglyphs (rn/m, 0/o, l/1), extra hyphens,
    other TLDs and phishing-style words (login-, -secure...). Each candidate is looked
    up in DNS; registered ones are reported, worst first: a mail server (MX) means it
    can send and receive phishing email in your name. Look-alikes that point to the same
    addresses as your domain are probably defensive registrations of your own.
  * Certificates: connects over TLS to the domain, www and recently seen subdomains and
    reports expired, soon-expiring, untrusted or mismatched certificates.
  * New subdomains: certificates issued in the last ``new_days`` days (default 30) for
    names never seen before in the transparency logs, or not in ``known_subdomains``.
    A subdomain you don't recognise can be a forgotten test server or a takeover.

Run it on a schedule to get alerts when something changes.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import dns.asyncresolver
import httpx

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.harvest import DOMAIN_RE, normalize_domain, parse_ct_names, resolve_quiet
from pts.scanners.http import close_client, make_client

# ------------------------------------------------------------ look-alikes ---

# second-level suffixes, so "example.co.uk" splits as ("example", "co.uk")
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz",
    "com.br", "com.mx", "co.jp", "co.in", "co.za", "com.cn", "com.tw", "com.sg", "qc.ca",
}  # fmt: skip
ALT_TLDS = (
    "com", "net", "org", "co", "io", "info", "biz", "us", "ca", "app", "online", "site",
    "xyz", "shop", "store", "live", "support", "help", "cc", "me", "top", "club",
)  # fmt: skip
KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij",
    "i": "uok", "o": "ipl", "p": "o", "a": "qsz", "s": "awdz", "d": "sefx", "f": "drgc",
    "g": "fthv", "h": "gyjb", "j": "hukn", "k": "jilm", "l": "kop", "z": "asx",
    "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u",
    "8": "79i", "9": "80o", "0": "9p",
}  # fmt: skip
HOMOGLYPHS = {
    "o": ("0",), "0": ("o",), "l": ("1", "i"), "i": ("1", "l"), "1": ("l", "i"),
    "m": ("rn", "nn"), "w": ("vv",), "d": ("cl",), "e": ("3",), "a": ("4",), "s": ("5",),
    "g": ("q",), "b": ("6",), "rn": ("m",), "vv": ("w",), "cl": ("d",),
}  # fmt: skip
PHISHING_WORDS = ("login", "secure", "account", "support", "my", "verify", "mail", "help", "app")
VOWELS = "aeiou"


def split_domain(domain: str) -> tuple[str, str]:
    """'mail.example.co.uk' -> ('example', 'co.uk'): the registrable name and its suffix."""
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return parts[-3], ".".join(parts[-2:])
    return parts[-2], parts[-1]


def _valid_label(label: str) -> bool:
    return 1 <= len(label) <= 63 and not label.startswith("-") and not label.endswith("-")


def label_variants(name: str) -> dict[str, str]:
    """{variant: technique} for one label. The original name is never included."""
    out: dict[str, str] = {}

    def add(v: str, how: str) -> None:
        if v != name and _valid_label(v) and all(c.isalnum() or c == "-" for c in v):
            out.setdefault(v, how)

    for i, ch in enumerate(name):
        for g in HOMOGLYPHS.get(ch, ()):
            add(name[:i] + g + name[i + 1 :], "homoglyph")
    for pair, subs in HOMOGLYPHS.items():
        if len(pair) == 2 and pair in name:
            for g in subs:
                add(name.replace(pair, g, 1), "homoglyph")
    for i in range(len(name) - 1):
        add(name[:i] + name[i + 1] + name[i] + name[i + 2 :], "transposition")
    for i in range(len(name)):
        add(name[:i] + name[i + 1 :], "omission")
        add(name[:i] + name[i] + name[i:], "repetition")
        for k in KEYBOARD.get(name[i], ""):
            add(name[:i] + k + name[i + 1 :], "typo")
        if name[i] in VOWELS:
            for v in VOWELS:
                add(name[:i] + v + name[i + 1 :], "vowel swap")
    for i in range(1, len(name)):
        add(name[:i] + "-" + name[i:], "hyphenation")
    for w in PHISHING_WORDS:
        add(f"{name}-{w}", "added word")
        add(f"{w}-{name}", "added word")
        add(f"{name}{w}", "added word")
        add(f"{w}{name}", "added word")
    add(name + "s", "plural")
    return out


# most convincing first, so a candidate limit keeps the dangerous ones
TECHNIQUE_ORDER = (
    "other TLD", "homoglyph", "added word", "transposition", "omission", "hyphenation",
    "repetition", "plural", "vowel swap", "typo",
)  # fmt: skip


def lookalike_candidates(domain: str, limit: int = 400) -> list[tuple[str, str]]:
    """[(candidate domain, technique)] for the registrable part of ``domain``."""
    name, suffix = split_domain(domain)
    found: dict[str, str] = {}
    for tld in ALT_TLDS:
        if tld != suffix:
            found.setdefault(f"{name}.{tld}", "other TLD")
    if "." in suffix:  # example.co.uk -> example.uk, example.couk.com style are noise
        found.setdefault(f"{name}.{suffix.split('.')[-1]}", "other TLD")
    for variant, how in label_variants(name).items():
        found.setdefault(f"{variant}.{suffix}", how)
    found.pop(f"{name}.{suffix}", None)
    ranked = sorted(found.items(), key=lambda kv: TECHNIQUE_ORDER.index(kv[1]))
    return [(d, how) for d, how in ranked if DOMAIN_RE.match(d)][:limit]


@dataclass
class LookalikeRecord:
    domain: str
    technique: str
    a: list[str] = field(default_factory=list)
    mx: list[str] = field(default_factory=list)
    ns: list[str] = field(default_factory=list)

    @property
    def registered(self) -> bool:
        return bool(self.a or self.mx or self.ns)


def lookalike_finding(rec: LookalikeRecord, own_ips: set[str]) -> Finding:
    same_host = bool(own_ips) and bool(own_ips & set(rec.a))
    if same_host:
        sev, title = Severity.info, "Look-alike domain points to your server (probably yours)"
    elif rec.mx:
        sev, title = Severity.high, "Look-alike domain can send and receive email"
    elif rec.a:
        sev, title = Severity.medium, "Look-alike domain has a website"
    else:
        sev, title = Severity.low, "Look-alike domain is registered (no website yet)"
    return Finding(
        category="domain.lookalike",
        title=title,
        value=rec.domain,
        severity=sev,
        source_url=f"https://{rec.domain}" if rec.a else None,
        raw={
            "technique": rec.technique,
            "addresses": rec.a,
            "mail_servers": rec.mx,
            "nameservers": rec.ns,
            "advice": "Check who owns it (whois / registrar). If it is used for phishing, "
            "report it to the registrar's abuse contact and to your email provider.",
        },
    )


async def check_lookalikes(
    resolver: Any, candidates: list[tuple[str, str]], concurrency: int = 30
) -> list[LookalikeRecord]:
    sem = asyncio.Semaphore(concurrency)

    async def one(domain: str, how: str) -> LookalikeRecord:
        async with sem:
            rec = LookalikeRecord(domain, how)
            rec.a, rec.ns = await asyncio.gather(
                resolve_quiet(resolver, domain, "A"), resolve_quiet(resolver, domain, "NS")
            )
            if rec.registered:
                rec.mx = await resolve_quiet(resolver, domain, "MX")
                # "0 ." is a null MX: the domain explicitly accepts no mail
                rec.mx = [m for m in rec.mx if m.split()[-1] != "."]
            return rec

    records = await asyncio.gather(*(one(d, h) for d, h in candidates))
    return [r for r in records if r.registered]


# ----------------------------------------------------------- certificates ---


@dataclass
class CertInfo:
    host: str
    not_after: datetime
    issuer: str
    names: list[str]
    verify_error: str | None = None


class CertUnavailable(Exception):
    """No TLS on that host (closed port, timeout, no DNS)."""


def _cert_from_der(host: str, der: bytes, verify_error: str | None) -> CertInfo:
    from cryptography import x509
    from cryptography.x509.oid import ExtensionOID, NameOID

    cert = x509.load_der_x509_certificate(der)
    issuer = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) or (
        cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    )
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        names = san.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    return CertInfo(
        host=host,
        not_after=cert.not_valid_after_utc,
        issuer=str(issuer[0].value) if issuer else cert.issuer.rfc4514_string(),
        names=list(names),
        verify_error=verify_error,
    )


async def _handshake(host: str, ctx: ssl.SSLContext, timeout: float) -> bytes:
    _, writer = await asyncio.wait_for(
        asyncio.open_connection(host, 443, ssl=ctx, server_hostname=host), timeout
    )
    try:
        return writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    finally:
        writer.close()


async def fetch_cert(host: str, timeout: float = 8.0) -> CertInfo:
    verify_error = None
    try:
        der = await _handshake(host, ssl.create_default_context(), timeout)
    except ssl.SSLCertVerificationError as exc:
        verify_error = exc.verify_message or str(exc)
        insecure = ssl.create_default_context()
        insecure.check_hostname = False
        insecure.verify_mode = ssl.CERT_NONE
        try:
            der = await _handshake(host, insecure, timeout)
        except (OSError, TimeoutError, ssl.SSLError) as exc2:
            raise CertUnavailable(f"{host}: {exc2 or type(exc2).__name__}") from exc2
    except (OSError, TimeoutError, ssl.SSLError) as exc:
        raise CertUnavailable(f"{host}: {exc or type(exc).__name__}") from exc
    return _cert_from_der(host, der, verify_error)


def cert_findings(info: CertInfo, now: datetime, warn_days: int = 30) -> list[Finding]:
    days = (info.not_after - now).days
    raw = {
        "host": info.host,
        "expires": info.not_after.isoformat(),
        "days_left": days,
        "issuer": info.issuer,
        "names": info.names[:50],
    }
    out = []
    if info.verify_error:
        out.append(
            Finding(
                category="domain.certificate",
                title="Certificate is not trusted by browsers",
                value=f"{info.host}: {info.verify_error}",
                severity=Severity.high,
                source_url=f"https://{info.host}",
                raw={
                    **raw,
                    "advice": "Visitors see a security warning. Renew the certificate "
                    "or fix the chain / host name it was issued for.",
                },
            )  # fmt: skip
        )
    if days < 0:
        sev, title = Severity.high, f"Certificate expired {-days} day(s) ago"
    elif days <= 7:
        sev, title = Severity.high, f"Certificate expires in {days} day(s)"
    elif days <= warn_days:
        sev, title = Severity.medium, f"Certificate expires in {days} days"
    else:
        sev, title = Severity.info, f"Certificate valid for {days} more days"
    out.append(
        Finding(
            category="domain.certificate",
            title=title,
            value=info.host,
            severity=sev,
            source_url=f"https://{info.host}",
            raw={**raw, "advice": "Check that automatic renewal (e.g. certbot) is running."}
            if sev != Severity.info
            else raw,
        )
    )
    return out


# --------------------------------------------------------- new subdomains ---


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def first_seen(rows: list[dict[str, Any]], domain: str) -> dict[str, datetime]:
    """{subdomain: earliest certificate date} from crt.sh or CertSpotter rows."""
    out: dict[str, datetime] = {}
    for row in rows:
        when = _parse_time(row.get("not_before") or row.get("entry_timestamp"))
        if when is None:
            continue
        blobs = [row.get("name_value", ""), row.get("common_name", ""), *row.get("dns_names", [])]
        for name in parse_ct_names(blobs, domain):
            if name != domain and (name not in out or when < out[name]):
                out[name] = when
    return out


async def ct_rows(client: httpx.AsyncClient, domain: str, errors: list[str]) -> list[dict]:
    try:
        resp = await client.get(
            "https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=60
        )
        resp.raise_for_status()
        return list(resp.json())
    except (httpx.HTTPError, ValueError) as exc:
        errors.append(f"crt.sh: {type(exc).__name__}: {exc}"[:300])
    try:
        resp = await client.get(
            "https://api.certspotter.com/v1/issuances",
            params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"},
        )
        resp.raise_for_status()
        return list(resp.json())
    except (httpx.HTTPError, ValueError) as exc:
        errors.append(f"certspotter: {type(exc).__name__}: {exc}"[:300])
    return []


# ---------------------------------------------------------------- scanner ---

CertFetcher = Callable[[str], Awaitable[CertInfo]]


@register
class DomainWatchScanner(Scanner):
    name = "domainwatch"
    title = "Domain monitoring"
    description = (
        "Look-alike domains someone registered to imitate yours, certificates that are "
        "expired or about to expire, and subdomains that appeared recently."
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
            resolver.lifetime = float(options.get("dns_timeout", 4.0))
        client = make_client(options)
        try:
            new_subs = await self._new_subdomains(domain, client, resolver, options, result)
            await asyncio.gather(
                self._lookalikes(domain, resolver, options, result),
                self._certificates(domain, new_subs, options, result),
            )
        finally:
            await close_client(client, options)
        order = {Severity.high: 0, Severity.medium: 1, Severity.low: 2, Severity.info: 3}
        result.findings.sort(key=lambda f: order[f.severity])
        result.finished_at = self.now()
        return result

    async def _lookalikes(
        self, domain: str, resolver: Any, options: dict[str, Any], result: ScanResult
    ) -> None:
        if options.get("lookalikes") is False:
            return
        candidates = lookalike_candidates(domain, int(options.get("max_lookalikes", 400)))
        own_ips = set(await resolve_quiet(resolver, domain, "A"))
        records = await check_lookalikes(resolver, candidates, int(options.get("concurrency", 30)))
        for rec in records:
            result.findings.append(lookalike_finding(rec, own_ips))
        result.findings.append(
            Finding(
                category="summary",
                title=f"Checked {len(candidates)} look-alike domains",
                value=f"{len(records)} registered",
                raw={"checked": len(candidates)},
            )
        )

    async def _certificates(
        self, domain: str, extra: list[str], options: dict[str, Any], result: ScanResult
    ) -> None:
        if options.get("certificates") is False:
            return
        fetch: CertFetcher = options.get("cert_fetcher") or fetch_cert
        hosts = [domain, f"www.{domain}", *options.get("hosts", []), *extra]
        hosts = list(dict.fromkeys(h.lower() for h in hosts))[: int(options.get("cert_limit", 12))]
        now = datetime.now(UTC)
        warn = int(options.get("cert_warn_days", 30))
        outcomes = await asyncio.gather(*(fetch(h) for h in hosts), return_exceptions=True)
        reached = 0
        for host, out in zip(hosts, outcomes, strict=True):
            if isinstance(out, CertInfo):
                reached += 1
                result.findings.extend(cert_findings(out, now, warn))
            elif host == domain and not isinstance(out, CertUnavailable):
                result.errors.append(f"certificate check for {host}: {out}"[:300])
        if not reached:
            result.errors.append(f"no HTTPS certificate found on {domain} or www.{domain}")

    async def _new_subdomains(
        self,
        domain: str,
        client: httpx.AsyncClient,
        resolver: Any,
        options: dict[str, Any],
        result: ScanResult,
    ) -> list[str]:
        """Report new subdomains and return the ones that resolve (to check their certs)."""
        if options.get("subdomains") is False:
            return []
        seen = first_seen(await ct_rows(client, domain, result.errors), domain)
        if not seen:
            return []
        days = int(options.get("new_days", 30))
        cutoff = datetime.now(UTC) - timedelta(days=days)
        known = {k.strip().lower() for k in options.get("known_subdomains") or [] if k.strip()}
        if known:
            new = {n: t for n, t in seen.items() if n not in known}
            why = "not in your list of known subdomains"
        else:
            new = {n: t for n, t in seen.items() if t >= cutoff}
            why = f"first certificate in the last {days} days"
        live: list[str] = []
        for name, when in sorted(new.items(), key=lambda kv: kv[1], reverse=True)[:50]:
            ips = await resolve_quiet(resolver, name, "A")
            if ips:
                live.append(name)
            result.findings.append(
                Finding(
                    category="domain.new_subdomain",
                    title="New subdomain (resolves)" if ips else "New subdomain in CT logs",
                    value=name,
                    severity=Severity.medium if ips else Severity.low,
                    source_url=f"https://crt.sh/?q={name}",
                    raw={
                        "first_seen": when.isoformat(),
                        "addresses": ips,
                        "reason": why,
                        "advice": "Make sure you know what this is. Forgotten test servers "
                        "and subdomains pointing to deleted cloud services get taken over.",
                    },
                )  # fmt: skip
            )
        result.findings.append(
            Finding(
                category="summary",
                title=f"{len(seen)} subdomains in certificate logs",
                value=f"{len(new)} new ({why})",
                raw={"total": len(seen), "new": len(new)},
            )
        )
        return live
