"""Email footprint: breaches, public profiles, PGP keys and code commits tied to an address.

Sources (no key needed unless noted)
  * XposedOrNot           breaches the address appears in
  * Have I Been Pwned     breaches and pastes (needs PTS_HIBP_API_KEY, a paid key)
  * Gravatar              public avatar/profile linked to the address
  * keys.openpgp.org      published PGP key (exposes name and address)
  * GitHub                public commits authored with the address
  * Username discovery    on the part before the @ (option `check_local_part`, default on)
"""

from __future__ import annotations

import asyncio
import hashlib
import re
import time
from typing import Any
from urllib.parse import quote

import httpx

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.http import close_client, make_client, setting

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}$")
LOCAL_PART_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,39}$")
# local parts that are roles, not people; running username discovery on them is noise
ROLE_ACCOUNTS = {
    "admin", "contact", "hello", "info", "mail", "noreply", "no-reply", "office", "sales",
    "support", "team", "webmaster", "postmaster", "hostmaster", "abuse", "billing", "help",
}  # fmt: skip


def normalize_email(value: str) -> str:
    email = value.strip().strip("<>").lower()
    if email.startswith("mailto:"):
        email = email[7:]
    if not EMAIL_RE.match(email):
        raise ValueError(f"not a valid email address: {value!r}")
    return email


class Inconclusive(Exception):
    """A source could not answer (rate limit, outage, missing key)."""


def _check(resp: httpx.Response, source: str) -> None:
    if resp.status_code == 429:
        raise Inconclusive(f"{source}: rate limited")
    if resp.status_code >= 500:
        raise Inconclusive(f"{source}: HTTP {resp.status_code}")


# ------------------------------------------------------------------ sources ---


XON_SPACING = 1.2  # seconds between XposedOrNot calls (its limit is 2 per second per IP)
XON_MAX_RETRY_WAIT = 20.0
_xon_slots: dict[int, list] = {}  # event loop id -> [lock, time of last call]


async def _xon_turn(spacing: float) -> None:
    """Space XposedOrNot calls out across every email in this process."""
    slot = _xon_slots.setdefault(id(asyncio.get_running_loop()), [asyncio.Lock(), 0.0])
    async with slot[0]:
        wait = slot[1] + spacing - time.monotonic()
        if wait > 0:
            await asyncio.sleep(wait)
        slot[1] = time.monotonic()


async def xposedornot(
    client: httpx.AsyncClient, email: str, spacing: float = XON_SPACING
) -> list[Finding]:
    url = f"https://api.xposedornot.com/v1/breach-analytics?email={quote(email)}"
    await _xon_turn(spacing)
    resp = await client.get(url)
    if resp.status_code == 429:
        try:
            retry = float(resp.headers.get("retry-after", "0"))
        except ValueError:
            retry = 0.0
        if 0 < retry <= XON_MAX_RETRY_WAIT:
            await asyncio.sleep(retry)
            await _xon_turn(spacing)
            resp = await client.get(url)
        if resp.status_code == 429:
            raise Inconclusive(
                "XposedOrNot: hourly or daily limit reached (25 per hour, 100 per day); "
                "try this email again later"
            )
    _check(resp, "XposedOrNot")
    if resp.status_code == 404:
        return []
    if resp.status_code != 200:
        raise Inconclusive(f"XposedOrNot: HTTP {resp.status_code}")
    data = resp.json() or {}
    details = ((data.get("ExposedBreaches") or {}).get("breaches_details")) or []
    findings = []
    for b in details:
        name = b.get("breach") or "Unknown breach"
        exposed = b.get("xposed_data") or ""
        findings.append(
            Finding(
                category="breach",
                title=f"In data breach: {name}",
                value=name,
                severity=Severity.high if "password" in exposed.lower() else Severity.medium,
                source_url="https://xposedornot.com/",
                raw={
                    "source": "xposedornot",
                    "domain": b.get("domain"),
                    "date": b.get("xposed_date"),
                    "data_exposed": [x.strip() for x in exposed.split(";") if x.strip()],
                    "records": b.get("xposed_records"),
                },
            )
        )
    return findings


async def hibp(client: httpx.AsyncClient, email: str, key: str) -> list[Finding]:
    headers = {"hibp-api-key": key}
    base = "https://haveibeenpwned.com/api/v3"
    findings: list[Finding] = []
    resp = await client.get(
        f"{base}/breachedaccount/{quote(email)}?truncateResponse=false", headers=headers
    )
    _check(resp, "Have I Been Pwned")
    if resp.status_code in (401, 403):
        raise Inconclusive(f"Have I Been Pwned: key rejected (HTTP {resp.status_code})")
    if resp.status_code == 200:
        for b in resp.json():
            classes = b.get("DataClasses") or []
            findings.append(
                Finding(
                    category="breach",
                    title=f"In data breach: {b.get('Title') or b.get('Name')}",
                    value=b.get("Name", ""),
                    severity=Severity.high if "Passwords" in classes else Severity.medium,
                    source_url=f"https://haveibeenpwned.com/PwnedWebsites#{b.get('Name', '')}",
                    raw={
                        "source": "hibp",
                        "domain": b.get("Domain"),
                        "date": b.get("BreachDate"),
                        "data_exposed": classes,
                        "records": b.get("PwnCount"),
                    },
                )
            )
    resp = await client.get(f"{base}/pasteaccount/{quote(email)}", headers=headers)
    _check(resp, "Have I Been Pwned pastes")
    if resp.status_code == 200:
        for p in resp.json() or []:
            findings.append(
                Finding(
                    category="paste",
                    title=f"In a public paste ({p.get('Source')})",
                    value=p.get("Title") or p.get("Id") or "untitled paste",
                    severity=Severity.medium,
                    raw={"source": "hibp", **p},
                )
            )
    return findings


async def gravatar(client: httpx.AsyncClient, email: str) -> list[Finding]:
    digest = hashlib.sha256(email.encode()).hexdigest()
    resp = await client.get(f"https://api.gravatar.com/v3/profiles/{digest}")
    _check(resp, "Gravatar")
    if resp.status_code == 200:
        p = resp.json() or {}
        exposed = {
            k: p.get(k)
            for k in ("display_name", "location", "job_title", "company", "description")
            if p.get(k)
        }
        return [
            Finding(
                category="profile",
                title="Public Gravatar profile",
                value=p.get("profile_url") or f"https://gravatar.com/{digest}",
                severity=Severity.medium if exposed else Severity.low,
                source_url=p.get("profile_url") or f"https://gravatar.com/{digest}",
                raw={"source": "gravatar", **exposed},
            )
        ]
    if resp.status_code != 404:
        # profile API needs a key on some plans; the avatar check still tells us it exists
        avatar = await client.get(f"https://gravatar.com/avatar/{digest}?d=404")
        if avatar.status_code == 200:
            return [
                Finding(
                    category="profile",
                    title="Gravatar picture linked to this email",
                    value=f"https://gravatar.com/avatar/{digest}",
                    severity=Severity.low,
                    source_url=f"https://gravatar.com/avatar/{digest}?s=200",
                    raw={"source": "gravatar"},
                )
            ]
    return []


async def pgp_key(client: httpx.AsyncClient, email: str) -> list[Finding]:
    url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(email)}"
    resp = await client.get(url)
    _check(resp, "keys.openpgp.org")
    if resp.status_code == 200 and "BEGIN PGP PUBLIC KEY" in resp.text:
        return [
            Finding(
                category="profile",
                title="Published PGP key (keys.openpgp.org)",
                value=url,
                severity=Severity.low,
                source_url=url,
                raw={"source": "keys.openpgp.org"},
            )
        ]
    return []


async def github_commits(client: httpx.AsyncClient, email: str, token: str) -> list[Finding]:
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    resp = await client.get(
        "https://api.github.com/search/commits",
        params={"q": f"author-email:{email}", "per_page": 5},
        headers=headers,
    )
    _check(resp, "GitHub")
    if resp.status_code == 403:
        raise Inconclusive("GitHub: rate limited (set PTS_GITHUB_TOKEN)")
    if resp.status_code != 200:
        return []
    data = resp.json() or {}
    total = int(data.get("total_count") or 0)
    if not total:
        return []
    items = data.get("items") or []
    repos = sorted({i.get("repository", {}).get("full_name", "") for i in items} - {""})
    logins = sorted({(i.get("author") or {}).get("login", "") for i in items} - {""})
    return [
        Finding(
            category="code",
            title=f"{total} public GitHub commit(s) with this email",
            value=", ".join(repos) or email,
            severity=Severity.medium,
            source_url=f"https://github.com/search?q=author-email%3A{quote(email)}&type=commits",
            raw={"source": "github", "total": total, "repositories": repos, "accounts": logins},
        )
    ]


# ------------------------------------------------------------------ scanner ---


@register
class EmailScanner(Scanner):
    name = "email"
    title = "Email footprint"
    description = "Breaches, pastes, public profiles, PGP keys and code commits tied to an email."
    target_kind = "email"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        result = ScanResult(
            scanner=self.name, target=target, started_at=self.now(), finished_at=self.now()
        )
        try:
            email = normalize_email(target)
        except ValueError as exc:
            result.errors.append(str(exc))
            return result
        result.target = email

        client = make_client(options)
        hibp_key = setting(options, "hibp_api_key")
        sources: dict[str, Any] = {
            "XposedOrNot": xposedornot(
                client, email, float(options.get("xon_spacing", XON_SPACING))
            ),
            "Gravatar": gravatar(client, email),
            "keys.openpgp.org": pgp_key(client, email),
            "GitHub": github_commits(client, email, setting(options, "github_token")),
        }
        if hibp_key:
            sources["Have I Been Pwned"] = hibp(client, email, hibp_key)
        try:
            outcomes = await asyncio.gather(*sources.values(), return_exceptions=True)
        finally:
            await close_client(client, options)

        breaches: dict[str, Finding] = {}
        for name, outcome in zip(sources, outcomes, strict=True):
            if isinstance(outcome, Inconclusive):
                result.errors.append(str(outcome))
            elif isinstance(outcome, BaseException):
                result.errors.append(f"{name}: {type(outcome).__name__}")
            else:
                for f in outcome:
                    if f.category == "breach":  # same breach from two sources -> keep one
                        breaches.setdefault(f.value.lower(), f)
                    else:
                        result.findings.append(f)
        result.findings[:0] = breaches.values()
        if not hibp_key and not options.get("quiet_missing_keys"):
            result.errors.append(
                "Have I Been Pwned skipped: set PTS_HIBP_API_KEY to add it as a breach source"
            )

        local = email.split("@", 1)[0]
        if (
            options.get("check_local_part", True)
            and LOCAL_PART_USERNAME_RE.match(local)
            and local not in ROLE_ACCOUNTS
        ):
            from pts.scanners.username import UsernameScanner

            sub = await UsernameScanner().run(local, options)
            for f in sub.findings:
                if f.category == "account":
                    f.title += " (same name as the email, may be someone else)"
                    f.raw["via"] = "email local part"
                    result.findings.append(f)
            result.errors.extend(
                e if e.startswith("Reddit not checked") else f"as username '{local}': {e}"
                for e in sub.errors
            )

        counts = {c: sum(f.category == c for f in result.findings) for c in ("breach", "account")}
        result.findings.append(
            Finding(
                category="summary",
                title=f"Email footprint for {email}",
                value=f"{counts['breach']} breach(es), {counts['account']} possible account(s), "
                f"{len(result.findings) - sum(counts.values())} other finding(s)",
                raw={"sources": list(sources)},
            )
        )
        result.finished_at = self.now()
        return result
