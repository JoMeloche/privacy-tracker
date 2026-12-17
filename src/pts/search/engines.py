"""Search engine clients. Each returns a list of {"url", "title", "description"}."""

from __future__ import annotations

import html
import re
from urllib.parse import parse_qs, unquote, urlsplit

import httpx


class SearchUnavailable(Exception):
    """The engine could not answer (blocked, rate limited, down, not configured)."""


def _clean(text: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", text or "")).strip()


def _check(resp: httpx.Response, name: str) -> None:
    if resp.status_code == 429:
        raise SearchUnavailable(f"{name} rate limited")
    if resp.status_code in (401, 403):
        raise SearchUnavailable(f"{name} refused the request (HTTP {resp.status_code})")
    if resp.status_code >= 400:
        raise SearchUnavailable(f"{name} HTTP {resp.status_code}")


async def searxng_search(client: httpx.AsyncClient, base_url: str, query: str) -> list[dict]:
    resp = await client.get(
        f"{base_url}/search",
        params={"q": query, "format": "json", "safesearch": 0},
        # the bundled instance runs with its bot limiter off; these keep it from warning
        headers={"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"},
        timeout=30,
    )
    _check(resp, "SearXNG")
    data = resp.json() or {}
    results = [
        {"url": r.get("url", ""), "title": _clean(r.get("title", "")),
         "description": _clean(r.get("content", ""))}
        for r in data.get("results") or []
        if r.get("url")
    ]  # fmt: skip
    if not results and data.get("unresponsive_engines"):
        failed = ", ".join(e[0] for e in data["unresponsive_engines"])
        raise SearchUnavailable(f"SearXNG engines did not answer ({failed})")
    return results


async def brave_search(client: httpx.AsyncClient, key: str, query: str) -> list[dict]:
    resp = await client.get(
        "https://api.search.brave.com/res/v1/web/search",
        params={"q": query, "count": 20, "safesearch": "off"},
        headers={"X-Subscription-Token": key, "Accept": "application/json"},
    )
    _check(resp, "Brave Search")
    results = ((resp.json() or {}).get("web") or {}).get("results") or []
    return [
        {"url": r.get("url", ""), "title": _clean(r.get("title", "")),
         "description": _clean(r.get("description", ""))}
        for r in results
        if r.get("url")
    ]  # fmt: skip


_DDG_RESULT = re.compile(
    r'<a[^>]+class="result__a"[^>]+href="(?P<href>[^"]+)"[^>]*>(?P<title>.*?)</a>'
    r'(?:.*?class="result__snippet"[^>]*>(?P<snippet>.*?)</a>)?',
    re.S,
)


def _ddg_target(href: str) -> str:
    href = html.unescape(href)
    if href.startswith("//"):
        href = "https:" + href
    parts = urlsplit(href)
    if parts.hostname and parts.hostname.endswith("duckduckgo.com") and parts.path == "/l/":
        return unquote(parse_qs(parts.query).get("uddg", [""])[0])
    return href


def parse_duckduckgo_html(page: str) -> list[dict]:
    if "anomaly-modal" in page or "challenge-form" in page:
        raise SearchUnavailable("DuckDuckGo asked for a captcha")
    out = []
    for m in _DDG_RESULT.finditer(page):
        url = _ddg_target(m.group("href"))
        if url.startswith("http") and "duckduckgo.com/y.js" not in url:  # skip ads
            out.append({"url": url, "title": _clean(m.group("title")),
                        "description": _clean(m.group("snippet") or "")})  # fmt: skip
    return out


async def duckduckgo_search(client: httpx.AsyncClient, query: str) -> list[dict]:
    """DuckDuckGo's HTML page. No API exists, and it starts asking for captchas after
    a burst of queries, so this is only the last fallback."""
    resp = await client.post("https://html.duckduckgo.com/html/", data={"q": query, "kl": "wt-wt"})
    if resp.status_code == 202:
        raise SearchUnavailable("DuckDuckGo asked for a captcha")
    _check(resp, "DuckDuckGo")
    return parse_duckduckgo_html(resp.text)
