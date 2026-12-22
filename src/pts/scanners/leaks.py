"""Paste-site and code leak search for an email, username, domain or other term.

Sources
  * Web search restricted to paste sites (Pastebin, Rentry, JustPaste.it, ...), through
    the same engines as the people check (bundled SearXNG, Brave, DuckDuckGo).
    Up to ``max_fetch`` pastes are then downloaded (raw text) to confirm the term is
    really in them and to spot credentials (``term:password`` style lines).
  * Public code: grep.app (no key) and GitHub code search (with ``PTS_GITHUB_TOKEN``),
    which find config files, dumps and commits that mention the term.
  * Have I Been Pwned's paste index is already used by the email scan
    (with ``PTS_HIBP_API_KEY``) and is not repeated here.

Passwords found in pastes are never stored: findings keep the line with the secret masked.
"""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote, quote_plus, urlsplit

import httpx

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.http import close_client, make_client, setting
from pts.search import web_search

PASTE_SITES = (
    "pastebin.com", "rentry.co", "justpaste.it", "paste.ee", "controlc.com", "pastes.io",
    "dpaste.org", "ghostbin.cloud", "hastebin.com", "paste.mozilla.org", "privatebin.net",
    "pastelink.net", "ideone.com", "codepad.org", "jsfiddle.net", "throwbin.io",
    "gist.github.com", "telegra.ph", "pastefs.com", "bpa.st",
)  # fmt: skip
# how to download the raw text of a paste: host -> function(url) -> raw url
RAW_URLS = {
    "pastebin.com": lambda p: f"https://pastebin.com/raw/{p.strip('/').split('/')[-1]}",
    "rentry.co": lambda p: f"https://rentry.co/{p.strip('/').split('/')[0]}/raw",
    "paste.ee": lambda p: f"https://paste.ee/r/{p.strip('/').split('/')[-1]}",
    "dpaste.org": lambda p: f"https://dpaste.org/{p.strip('/').split('/')[0]}/raw",
    "controlc.com": None,  # no raw view; the page itself is fetched
}
SENSITIVE_PATH_RE = re.compile(r"(\.env|config|secret|credential|\.sql|dump|backup)", re.I)
SECRET_WORDS = r"pass(?:word|wd)?|pwd|secret|token|api[_-]?key|auth"
SEP = r"[:;|,\t ]"


def classify_term(term: str) -> str:
    t = term.strip().lower()
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[a-z]{2,}", t):
        return "email"
    if re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", t):
        return "domain"
    if re.fullmatch(r"@?[a-z0-9_.-]{2,39}", t):
        return "username"
    return "text"


def build_queries(term: str, kind: str) -> list[tuple[str, str]]:
    """(label, query). Paste sites are split in groups so engines don't truncate the OR."""
    exact = f'"{term}"'
    if kind == "domain":
        exact = f'"@{term}" OR "{term}"'
    groups = [PASTE_SITES[i : i + 7] for i in range(0, len(PASTE_SITES), 7)]
    out = []
    for n, group in enumerate(groups, 1):
        sites = " OR ".join(f"site:{s}" for s in group)
        out.append((f"paste sites ({n}/{len(groups)})", f"{exact} ({sites})"))
    out.append(
        ("leak and dump mentions", f"{exact} (leak OR dump OR combolist OR breach OR password)")
    )
    return out


def mask(secret: str) -> str:
    tail = secret[-1:] if len(secret) > 3 else ""
    return secret[:1] + "•" * min(max(len(secret) - 2, 3), 12) + tail


def find_credentials(text: str, term: str) -> list[str]:
    """Lines that pair the term with something that looks like a password, masked.

    Catches ``term:secret`` combolist lines and ``password = ...`` near the term.
    """
    out: list[str] = []
    t = re.escape(term.strip().lower())
    combo = re.compile(rf"{t}\s*{SEP}\s*(\S{{4,128}})", re.I)
    labelled = re.compile(rf"(?:{SECRET_WORDS})\s*[:=]\s*['\"]?([^\s'\"]{{4,128}})", re.I)
    lines = text.splitlines()
    for i, line in enumerate(lines[:200_000]):
        if len(out) >= 5:
            break
        low = line.lower()
        if term.lower() not in low:
            continue
        if m := combo.search(line):
            secret = m.group(1)
            if "@" not in secret and not secret.lower().startswith("http"):
                out.append(line.strip()[:200].replace(secret, mask(secret)))
                continue
        # a password on the same line or the next two lines
        for near in lines[i : i + 3]:
            if m := labelled.search(near):
                out.append(near.strip()[:200].replace(m.group(1), mask(m.group(1))))
                break
    return out


def raw_url(url: str) -> str | None:
    parts = urlsplit(url)
    host = (parts.hostname or "").lower().removeprefix("www.")
    if host not in RAW_URLS:
        return url if host in PASTE_SITES else None
    fn = RAW_URLS[host]
    return fn(parts.path) if fn else url


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().removeprefix("www.")


def _is_paste(url: str) -> bool:
    h = _host(url)
    return any(h == s or h.endswith("." + s) for s in PASTE_SITES)


async def fetch_text(client: httpx.AsyncClient, url: str, limit: int = 3_000_000) -> str | None:
    try:
        resp = await client.get(url, timeout=20)
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    return resp.text[:limit]


# ------------------------------------------------------------------- code ---


async def grep_app(client: httpx.AsyncClient, term: str) -> list[Finding]:
    resp = await client.get("https://grep.app/api/search", params={"q": term})
    if resp.status_code == 429:
        raise RuntimeError("grep.app rate limited")
    resp.raise_for_status()
    hits = (resp.json() or {}).get("hits") or {}
    total = hits.get("total") or 0
    out = []
    for h in (hits.get("hits") or [])[:20]:
        repo = (h.get("repo") or {}).get("raw") or h.get("repo")
        path = (h.get("path") or {}).get("raw") or h.get("path")
        branch = (h.get("branch") or {}).get("raw") or "HEAD"
        if not isinstance(repo, str) or not isinstance(path, str):
            continue
        out.append(
            Finding(
                category="leak.code",
                title="Mentioned in public code",
                value=f"{repo}/{path}",
                severity=Severity.medium,
                source_url=f"https://github.com/{repo}/blob/{branch}/{quote(path)}",
                raw={"source": "grep.app", "repository": repo, "path": path, "total": total},
            )
        )
    return out


async def github_code(client: httpx.AsyncClient, term: str, token: str) -> list[Finding]:
    resp = await client.get(
        "https://api.github.com/search/code",
        params={"q": f'"{term}"', "per_page": 30},
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
    )
    if resp.status_code in (401, 403, 429):
        raise RuntimeError(f"GitHub code search refused the request (HTTP {resp.status_code})")
    resp.raise_for_status()
    data = resp.json() or {}
    out = []
    for item in (data.get("items") or [])[:30]:
        repo = (item.get("repository") or {}).get("full_name", "")
        path = item.get("path", "")
        sensitive = bool(SENSITIVE_PATH_RE.search(path))
        out.append(
            Finding(
                category="leak.code",
                title="In a sensitive-looking file on GitHub"
                if sensitive
                else "Mentioned in public code",
                value=f"{repo}/{path}",
                severity=Severity.high if sensitive else Severity.medium,
                source_url=item.get("html_url"),
                raw={
                    "source": "github",
                    "repository": repo,
                    "path": path,
                    "total": data.get("total_count"),
                },
            )  # fmt: skip
        )
    return out


# ---------------------------------------------------------------- scanner ---


@register
class LeakScanner(Scanner):
    name = "leaks"
    title = "Paste and leak search"
    description = (
        "Looks for an email, username or domain on paste sites (Pastebin and others) and in "
        "public code, and flags pastes that pair it with a password."
    )
    target_kind = "term"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        term = target.strip().removeprefix("mailto:")
        kind = classify_term(term)
        if kind == "username":
            term = term.lstrip("@")
        result = ScanResult(
            scanner=self.name, target=term, started_at=self.now(), finished_at=self.now()
        )
        if len(term) < 4:
            result.errors.append("Enter at least 4 characters, or results will be meaningless")
            result.finished_at = self.now()
            return result

        client = make_client(options)
        try:
            pastes, code = await asyncio.gather(
                self._pastes(client, term, kind, options, result.errors),
                self._code(client, term, options, result.errors),
            )
        finally:
            await close_client(client, options)
        result.findings = pastes + code
        if not setting(options, "github_token") and options.get("code", True):
            result.errors.append(
                "GitHub code search not used: set PTS_GITHUB_TOKEN to search all of GitHub "
                "(grep.app was used instead and covers fewer repositories)"
            )
        result.finished_at = self.now()
        return result

    async def _pastes(
        self,
        client: httpx.AsyncClient,
        term: str,
        kind: str,
        options: dict[str, Any],
        errors: list[str],
    ) -> list[Finding]:
        if options.get("pastes") is False:
            return []
        queries = build_queries(term, kind)
        sem = asyncio.Semaphore(2)

        async def one(query: str):
            async with sem:
                return await web_search(client, query, options)

        outcomes = await asyncio.gather(*(one(q) for _, q in queries), return_exceptions=True)
        hits: dict[str, dict[str, Any]] = {}
        manual: list[Finding] = []
        for (label, query), outcome in zip(queries, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                if not any(str(outcome) in e for e in errors):
                    errors.append(f"web search failed: {outcome}")
                manual.append(
                    Finding(
                        category="leak.search_link",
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
                text = f"{r.get('title', '')} {r.get('description', '')}"
                if not url or url in hits:
                    continue
                if _is_paste(url) or term.lower() in text.lower():
                    hits[url] = {"query": query, "engine": engine, "snippet": text[:300]}

        # confirm the top pastes and look for credentials
        max_fetch = int(options.get("max_fetch", 10))
        to_fetch = [u for u in hits if _is_paste(u) and raw_url(u)][:max_fetch]
        fetched = await asyncio.gather(*(fetch_text(client, raw_url(u)) for u in to_fetch))
        bodies = dict(zip(to_fetch, fetched, strict=True))

        findings = []
        for url, meta in hits.items():
            body = bodies.get(url)
            confirmed = body is not None and term.lower() in body.lower()
            if body is not None and not confirmed:
                continue  # downloaded and the term isn't there: the search was wrong
            creds = find_credentials(body, term) if body else []
            paste = _is_paste(url)
            if creds:
                title, sev = "Paste pairs it with a password", Severity.high
            elif paste:
                title = "In a public paste" if confirmed else "Possibly in a public paste"
                sev = Severity.medium if confirmed else Severity.low
            else:
                title, sev = "Mentioned on a page about leaks", Severity.low
            category = "leak.credentials" if creds else ("leak.paste" if paste else "leak.web")
            findings.append(
                Finding(
                    category=category,
                    title=title,
                    value=url,
                    severity=sev,
                    source_url=url,
                    raw={
                        **meta,
                        "confirmed": confirmed,
                        "credential_lines": creds,
                        "site": _host(url),
                    },
                )  # fmt: skip
            )
        if creds_found := sum(f.category == "leak.credentials" for f in findings):
            findings.insert(
                0,
                Finding(
                    category="leak.advice",
                    title=f"{creds_found} paste(s) show a password next to it",
                    value="Change that password everywhere you used it and turn on "
                    "two-factor login",
                    severity=Severity.high,
                    raw={
                        "advice": "Ask the paste site to remove the paste; most have a "
                        "'report' or abuse address."
                    },
                ),  # fmt: skip
            )
        order = {Severity.high: 0, Severity.medium: 1, Severity.low: 2, Severity.info: 3}
        findings.sort(key=lambda f: order[f.severity])
        return findings + manual

    async def _code(
        self, client: httpx.AsyncClient, term: str, options: dict[str, Any], errors: list[str]
    ) -> list[Finding]:
        if options.get("code") is False:
            return []
        token = setting(options, "github_token")
        try:
            if token:
                return await github_code(client, term, token)
            return await grep_app(client, term)
        except (httpx.HTTPError, RuntimeError, ValueError) as exc:
            errors.append(f"code search: {exc or type(exc).__name__}"[:300])
            return []
