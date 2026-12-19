"""Sherlock-style username discovery, written from scratch."""

from __future__ import annotations

import asyncio
import json
import os
import time
from enum import StrEnum
from typing import Any

import httpx

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.http import close_client, make_client, setting
from pts.scanners.username_sites import SITES, Site


class Status(StrEnum):
    found = "found"
    missing = "missing"
    unknown = "unknown"  # rate limited, blocked, network error...
    skipped = "skipped"  # username not valid on that site


def _dig(obj: Any, path: tuple[str | int, ...]) -> Any:
    for key in path:
        try:
            obj = obj[key]
        except (KeyError, IndexError, TypeError):
            return None
    return obj


CHALLENGE_MARKERS = (
    "<title>Client Challenge</title>",
    "<title>Just a moment...</title>",
    "cf-chl-",
    "challenges.cloudflare.com",
    "g-recaptcha",
    "hcaptcha.com/1/api.js",
)


def classify(site: Site, resp: httpx.Response) -> tuple[Status, str]:
    code = resp.status_code
    if code == 429:
        return Status.unknown, "rate limited"
    if 200 <= code < 300 and "html" in resp.headers.get("content-type", ""):
        head = resp.text[:20_000]
        if any(m in head for m in CHALLENGE_MARKERS):
            return Status.unknown, "bot challenge"
    if site.check == "status":
        if 200 <= code < 300:
            return Status.found, ""
        if code in site.missing_codes:
            return Status.missing, ""
        return Status.unknown, f"HTTP {code}"
    if site.check in ("json_empty", "json_key"):
        if code in site.missing_codes:
            return Status.missing, ""
        if not 200 <= code < 300:
            return Status.unknown, f"HTTP {code}"
        try:
            value = _dig(resp.json(), site.json_path)
        except (json.JSONDecodeError, ValueError):
            return Status.unknown, "invalid JSON"
        if site.check == "json_empty":
            return (Status.found, "") if value else (Status.missing, "")
        # json_key: missing when the key is truthy, or the whole document is null
        if site.json_path == ():
            return (Status.missing, "") if value is None else (Status.found, "")
        return (Status.missing, "") if value is not None else (Status.found, "")
    if site.check in ("text_absent", "text_present"):
        if code in site.missing_codes:
            return Status.missing, ""
        if not 200 <= code < 300:
            return Status.unknown, f"HTTP {code}"
        hit = any(m in resp.text for m in site.markers)
        if site.check == "text_absent":
            return (Status.missing, "") if hit else (Status.found, "")
        return (Status.found, "") if hit else (Status.missing, "")
    raise ValueError(f"unknown check mode {site.check!r} for {site.name}")


REDDIT_KEYS_NOTE = (
    "Reddit not checked: it blocks scripts without an API key. Create a free 'script' app "
    "at https://www.reddit.com/prefs/apps and set PTS_REDDIT_CLIENT_ID and "
    "PTS_REDDIT_CLIENT_SECRET"
)
TRANSIENT_RETRIES = 2
TRANSIENT_ERRORS = (
    httpx.RemoteProtocolError,
    httpx.ConnectError,
    httpx.ReadError,
    httpx.WriteError,
)
_reddit_tokens: dict[str, tuple[str, float]] = {}


async def reddit_token(client: httpx.AsyncClient, client_id: str, secret: str) -> str:
    """App-only OAuth token (client credentials), cached until shortly before it expires."""
    cached = _reddit_tokens.get(client_id)
    if cached and cached[1] > time.monotonic():
        return cached[0]
    resp = await client.post(
        "https://www.reddit.com/api/v1/access_token",
        data={"grant_type": "client_credentials"},
        auth=(client_id, secret),
    )
    resp.raise_for_status()
    data = resp.json()
    token = data["access_token"]
    _reddit_tokens[client_id] = (token, time.monotonic() + int(data.get("expires_in", 3600)) - 60)
    return token


async def check_site(
    client: httpx.AsyncClient, site: Site, username: str, tokens: dict[str, str] | None = None
) -> tuple[Status, str]:
    if not site.accepts(username):
        return Status.skipped, "username not valid on this site"
    tokens = tokens or {}
    headers = dict(site.headers)
    if site.auth == "reddit":
        cid, secret = tokens.get("REDDIT_CLIENT_ID"), tokens.get("REDDIT_CLIENT_SECRET")
        if not (cid and secret):
            return Status.skipped, REDDIT_KEYS_NOTE
        try:
            headers["Authorization"] = f"Bearer {await reddit_token(client, cid, secret)}"
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            return Status.unknown, f"Reddit sign-in failed ({type(exc).__name__})"
    if site.token_env and (
        token := (tokens or {}).get(site.token_env) or os.environ.get(site.token_env)
    ):
        headers["Authorization"] = f"Bearer {token}"
    url = site.probe(username)
    for attempt in range(TRANSIENT_RETRIES + 1):
        try:
            resp = await client.get(url, headers=headers or None)
            break
        except TRANSIENT_ERRORS as exc:
            # dropped connections (e.g. Tumblr's RemoteProtocolError) usually work on retry
            if attempt == TRANSIENT_RETRIES:
                return Status.unknown, type(exc).__name__
            await asyncio.sleep(0.5 * (attempt + 1))
        except httpx.HTTPError as exc:
            return Status.unknown, type(exc).__name__
    return classify(site, resp)


@register
class UsernameScanner(Scanner):
    name = "username"
    title = "Social media discovery"
    description = "Find a username across public social, developer, creative and gaming sites."
    target_kind = "username"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        username = target.strip().lstrip("@")
        result = ScanResult(
            scanner=self.name, target=username, started_at=self.now(), finished_at=self.now()
        )
        if not username:
            result.errors.append("empty username")
            result.finished_at = self.now()
            return result

        wanted = options.get("sites")  # optional list of site names
        sites = [s for s in SITES if not wanted or s.name in wanted]
        tokens = dict(options.get("tokens") or {})
        for key, name in (
            ("GITHUB_TOKEN", "github_token"),
            ("REDDIT_CLIENT_ID", "reddit_client_id"),
            ("REDDIT_CLIENT_SECRET", "reddit_client_secret"),
        ):
            if key not in tokens and (value := setting(options, name)):
                tokens[key] = value
        sem = asyncio.Semaphore(int(options.get("concurrency", 10)))
        client = make_client(options)

        async def one(site: Site) -> tuple[Site, Status, str]:
            async with sem:
                status, note = await check_site(client, site, username, tokens)
                return site, status, note

        try:
            results = await asyncio.gather(*(one(s) for s in sites))
        finally:
            await close_client(client, options)

        for site, status, _ in results:
            if status is Status.found:
                result.findings.append(
                    Finding(
                        category="account",
                        title=f"Account on {site.name}",
                        value=site.url(username),
                        severity=Severity.low,
                        source_url=site.url(username),
                        raw={
                            "site": site.name,
                            "site_category": site.category,
                            "username": username,
                        },
                    )
                )

        # one line for every site that couldn't answer, instead of one line per site
        unknown = [
            f"{site.name} ({note})" for site, status, note in results if status is Status.unknown
        ]
        if unknown:
            result.errors.append(f"couldn't check {len(unknown)} site(s): {', '.join(unknown)}")
        if any(note == REDDIT_KEYS_NOTE for _, _, note in results):
            result.errors.append(REDDIT_KEYS_NOTE)

        inconclusive = sum(st is Status.unknown for _, st, _ in results)
        found = len(result.findings)
        result.findings.append(
            Finding(
                category="summary",
                title=f"Checked {len(sites)} sites for '{username}'",
                value=f"{found} found, {inconclusive} inconclusive",
                raw={
                    "checked": [s.name for s in sites],
                    "found": [s.name for s, st, _ in results if st is Status.found],
                    "skipped": [s.name for s, st, _ in results if st is Status.skipped],
                },
            )
        )
        result.finished_at = self.now()
        return result
