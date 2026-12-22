"""Exposed documents and files for a domain you own (search-engine "dork" style).

Two checks:
  * Search engines: ``site:example.com filetype:pdf`` style queries for documents,
    spreadsheets, backups, logs and database dumps the engines have indexed, plus
    keyword queries ("confidential", "internal use only", "index of"). Uses the bundled
    SearXNG, Brave or DuckDuckGo like the other web checks.
  * The site itself: a short list of well-known paths that should never be public
    (``/.env``, ``/.git/config``, backups, ``phpinfo``...). A path only counts as exposed
    when the response looks like the real file, so "200 OK" error pages don't trigger it.

Optionally (``metadata=True`` and ExifTool installed), the first few documents found
are downloaded and their author / software metadata is read, like the file scan does.
"""

from __future__ import annotations

import asyncio
import os
import re
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_plus, urlsplit

import httpx

from pts.scanners.base import Finding, Scanner, ScanResult, Severity, register
from pts.scanners.harvest import normalize_domain
from pts.scanners.http import close_client, make_client
from pts.search import web_search

DOC_TYPES = {
    "documents": ("pdf", "doc", "docx", "odt", "rtf"),
    "spreadsheets": ("xls", "xlsx", "ods", "csv"),
    "presentations": ("ppt", "pptx", "odp"),
    "data and backups": ("sql", "db", "bak", "zip", "tar", "gz", "7z"),
    "logs and config": ("log", "env", "ini", "conf", "cfg", "yml", "json", "xml"),
}
SENSITIVE_WORDS = (
    "confidential", "internal use only", "not for distribution", "do not distribute",
    "password", "salary", "invoice", "passport", "social security",
)  # fmt: skip
HIGH_RISK_EXT = {"sql", "db", "bak", "env", "log", "ini", "conf", "cfg", "7z", "tar", "gz"}
MEDIUM_RISK_EXT = {"xls", "xlsx", "ods", "csv", "zip", "doc", "docx", "json", "yml", "xml"}


LOG_RE = re.compile(r"\b(PHP (Warning|Fatal)|\[error\])")
PRIVATE_PATH_RE = re.compile(
    r"admin|backup|private|secret|internal|staging|test|old|db|sql|upload", re.I
)


@dataclass(frozen=True)
class Probe:
    path: str
    title: str
    severity: Severity
    looks_real: Callable[[httpx.Response], bool]
    advice: str


def _text(resp: httpx.Response) -> str:
    try:
        return resp.text[:20_000]
    except (UnicodeDecodeError, httpx.DecodingError):
        return ""


def _not_html(resp: httpx.Response) -> bool:
    body = _text(resp).lstrip().lower()
    return not body.startswith(("<!doctype", "<html", "<head", "<?xml"))


def _env_file(resp: httpx.Response) -> bool:
    lines = [ln for ln in _text(resp).splitlines() if ln.strip() and not ln.startswith("#")]
    kv = [ln for ln in lines if re.match(r"^[A-Z][A-Z0-9_]{1,60}\s*=", ln)]
    return _not_html(resp) and len(kv) >= 2 and len(kv) >= len(lines) // 2


def _zip(resp: httpx.Response) -> bool:
    return resp.content[:4] == b"PK\x03\x04"


def _gzip(resp: httpx.Response) -> bool:
    return resp.content[:2] == b"\x1f\x8b"


def _sql(resp: httpx.Response) -> bool:
    t = _text(resp)
    return _not_html(resp) and bool(re.search(r"\b(CREATE TABLE|INSERT INTO|-- MySQL dump)", t))


PROBES: tuple[Probe, ...] = (
    Probe("/.env", "Environment file with settings", Severity.high, _env_file,
          "Block dotfiles in the web server and rotate every secret in the file."),
    Probe("/.git/config", "Git repository is downloadable", Severity.high,
          lambda r: "[core]" in _text(r) and "repositoryformatversion" in _text(r),
          "Anyone can download the full source code and history. Block /.git in the web server."),
    Probe("/.git/HEAD", "Git repository is downloadable", Severity.high,
          lambda r: _text(r).startswith("ref: refs/"),
          "Anyone can download the full source code and history. Block /.git in the web server."),
    Probe("/.svn/entries", "Subversion metadata is public", Severity.medium,
          lambda r: _not_html(r) and bool(re.match(r"^\d+\s", _text(r))),
          "Block /.svn in the web server."),
    Probe("/.DS_Store", "macOS folder listing (.DS_Store) is public", Severity.low,
          lambda r: r.content[4:8] == b"Bud1",
          "It lists file names in the folder. Delete it and block dotfiles."),
    Probe("/backup.zip", "Backup archive is downloadable", Severity.high, _zip,
          "Move backups out of the web root."),
    Probe("/backup.tar.gz", "Backup archive is downloadable", Severity.high, _gzip,
          "Move backups out of the web root."),
    Probe("/backup.sql", "Database dump is downloadable", Severity.high, _sql,
          "Move database dumps out of the web root and change the passwords in it."),
    Probe("/dump.sql", "Database dump is downloadable", Severity.high, _sql,
          "Move database dumps out of the web root and change the passwords in it."),
    Probe("/wp-config.php.bak", "WordPress config backup is public", Severity.high,
          lambda r: "DB_PASSWORD" in _text(r),
          "Delete the backup and change the database password."),
    Probe("/config.php.bak", "Config backup is public", Severity.high,
          lambda r: _not_html(r) and "<?php" in _text(r),
          "Delete the backup and change any passwords in it."),
    Probe("/phpinfo.php", "phpinfo() page is public", Severity.medium,
          lambda r: "PHP Version" in _text(r) and "phpinfo" in _text(r).lower(),
          "It shows server paths, versions and sometimes secrets. Delete it."),
    Probe("/server-status", "Apache server-status page is public", Severity.medium,
          lambda r: "Apache Server Status" in _text(r),
          "It shows visitor IPs and URLs. Restrict it to localhost."),
    Probe("/.htpasswd", "Password file (.htpasswd) is public", Severity.high,
          lambda r: _not_html(r) and bool(re.search(r"^[^:\s]+:\$?[\w./$]{10,}", _text(r), re.M)),
          "Block it in the web server and change those passwords."),
    Probe("/id_rsa", "Private SSH key is public", Severity.high,
          lambda r: "PRIVATE KEY-----" in _text(r),
          "Remove it, then replace the key everywhere it is trusted."),
    Probe("/.aws/credentials", "AWS credentials file is public", Severity.high,
          lambda r: "aws_access_key_id" in _text(r).lower(),
          "Remove it and deactivate the keys in AWS now."),
    Probe("/error.log", "Error log is public", Severity.medium,
          lambda r: _not_html(r) and bool(LOG_RE.search(_text(r))),
          "Logs leak paths, IPs and sometimes user data. Move them out of the web root."),
)  # fmt: skip


def build_queries(domain: str) -> list[tuple[str, str, tuple[str, ...]]]:
    """(label, query, extensions)."""
    out = []
    for label, exts in DOC_TYPES.items():
        ft = " OR ".join(f"filetype:{e}" for e in exts)
        out.append((label, f"site:{domain} ({ft})", exts))
    words = " OR ".join(f'"{w}"' for w in SENSITIVE_WORDS)
    out.append(("sensitive words", f"site:{domain} ({words})", ()))
    out.append(("open folders", f'site:{domain} intitle:"index of" ("parent directory")', ()))
    return out


def extension(url: str) -> str:
    path = urlsplit(url).path.lower()
    name = path.rsplit("/", 1)[-1]
    return name.rsplit(".", 1)[-1] if "." in name else ""


def on_domain(url: str, domain: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    return host == domain or host.endswith("." + domain)


def classify_result(url: str, text: str, label: str) -> tuple[str, str, Severity]:
    """(category, title, severity) for one search result on the domain."""
    ext = extension(url)
    low = text.lower()
    hits = [w for w in SENSITIVE_WORDS if w in low]
    if label == "open folders" or "index of /" in low:
        return "document.listing", "Open folder listing", Severity.medium
    if ext in HIGH_RISK_EXT:
        sev = Severity.high
    elif ext in MEDIUM_RISK_EXT or hits:
        sev = Severity.medium
    else:
        sev = Severity.low
    if hits and sev != Severity.high:
        sev = Severity.high if any(w in hits for w in SENSITIVE_WORDS[:4]) else Severity.medium
    kind = ext.upper() if ext else "Page"
    title = f"Indexed {kind} file" if ext else "Indexed page"
    if hits:
        title += f" mentioning {', '.join(hits[:2])}"
    return "document.indexed", title, sev


async def probe_paths(
    client: httpx.AsyncClient, base: str, probes: tuple[Probe, ...]
) -> list[Finding]:
    sem = asyncio.Semaphore(5)

    async def one(p: Probe) -> Finding | None:
        url = base + p.path
        async with sem:
            try:
                resp = await client.get(url, follow_redirects=False, timeout=10)
            except httpx.HTTPError:
                return None
        if resp.status_code != 200 or not resp.content or not p.looks_real(resp):
            return None
        return Finding(
            category="document.exposed",
            title=p.title,
            value=url,
            severity=p.severity,
            source_url=url,
            raw={"path": p.path, "bytes": len(resp.content), "advice": p.advice},
        )

    found = [f for f in await asyncio.gather(*(one(p) for p in probes)) if f]
    # /.git/config and /.git/HEAD are the same problem
    seen: set[str] = set()
    out = []
    for f in found:
        if f.title not in seen:
            seen.add(f.title)
            out.append(f)
    return out


async def robots_paths(client: httpx.AsyncClient, base: str) -> list[Finding]:
    """Disallowed paths in robots.txt often name the private parts of a site."""
    try:
        resp = await client.get(base + "/robots.txt", timeout=10)
    except httpx.HTTPError:
        return []
    if resp.status_code != 200 or not _not_html(resp):
        return []
    paths = []
    for line in _text(resp).splitlines():
        m = re.match(r"\s*disallow\s*:\s*(\S+)", line, re.I)
        if m and m.group(1) not in ("/", "*") and m.group(1) not in paths:
            paths.append(m.group(1))
    interesting = [p for p in paths if PRIVATE_PATH_RE.search(p)]
    if not interesting:
        return []
    return [
        Finding(
            category="document.robots",
            title="robots.txt points to private-sounding paths",
            value=", ".join(interesting[:10]),
            severity=Severity.low,
            source_url=base + "/robots.txt",
            raw={
                "paths": interesting,
                "advice": "robots.txt is public and tells everyone where these paths are. "
                "Protect them with a login instead of hiding them.",
            },
        )
    ]


async def document_metadata(
    client: httpx.AsyncClient, urls: list[str], options: dict[str, Any], errors: list[str]
) -> list[Finding]:
    from pts.scanners.metadata import classify, find_exiftool, read_metadata

    exiftool = find_exiftool(options)
    if not exiftool:
        errors.append("document metadata not read: ExifTool is not installed")
        return []
    max_bytes = int(options.get("max_download_mb", 10)) * 1024 * 1024
    out: list[Finding] = []
    for url in urls:
        try:
            async with client.stream("GET", url, timeout=30) as resp:
                if resp.status_code != 200:
                    continue
                data = b""
                async for chunk in resp.aiter_bytes():
                    data += chunk
                    if len(data) > max_bytes:
                        break
        except httpx.HTTPError:
            continue
        if len(data) > max_bytes:
            continue
        fd, path = tempfile.mkstemp(suffix="." + (extension(url) or "bin"))
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            meta = await read_metadata(path, exiftool, 60)
        except (RuntimeError, TimeoutError, ValueError) as exc:
            errors.append(f"metadata for {url}: {exc}"[:300])
            continue
        finally:
            os.unlink(path)
        for f in classify(meta):
            if f.severity in (Severity.medium, Severity.high):
                f.category = "document.metadata"
                f.title = f"{f.title} (in a published document)"
                f.source_url = url
                f.raw = {**f.raw, "document": url}
                out.append(f)
    return out


@register
class DocumentScanner(Scanner):
    name = "documents"
    title = "Exposed documents"
    description = (
        "Documents, spreadsheets, backups and config files from a domain you own that search "
        "engines have indexed or that anyone can download (.env, .git, database dumps...)."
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
        client = make_client(options)
        try:
            searched, probed, robots = await asyncio.gather(
                self._search(client, domain, options, result.errors),
                probe_paths(client, f"https://{domain}", PROBES)
                if options.get("probe", True)
                else asyncio.sleep(0, []),
                robots_paths(client, f"https://{domain}")
                if options.get("probe", True)
                else asyncio.sleep(0, []),
            )
            result.findings = probed + searched + robots
            if options.get("metadata", True):
                docs = [
                    f.value
                    for f in searched
                    if f.category == "document.indexed"
                    and extension(f.value) in {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx"}
                ][: int(options.get("max_metadata_docs", 5))]
                if docs:
                    result.findings += await document_metadata(client, docs, options, result.errors)
        finally:
            await close_client(client, options)
        order = {Severity.high: 0, Severity.medium: 1, Severity.low: 2, Severity.info: 3}
        result.findings.sort(key=lambda f: order[f.severity])
        result.finished_at = self.now()
        return result

    async def _search(
        self, client: httpx.AsyncClient, domain: str, options: dict[str, Any], errors: list[str]
    ) -> list[Finding]:
        if options.get("web_search") is False:
            return []
        queries = build_queries(domain)
        sem = asyncio.Semaphore(2)

        async def one(query: str):
            async with sem:
                return await web_search(client, query, options)

        outcomes = await asyncio.gather(*(one(q) for _, q, _ in queries), return_exceptions=True)
        findings: dict[str, Finding] = {}
        manual = []
        for (label, query, exts), outcome in zip(queries, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                if not any(str(outcome) in e for e in errors):
                    errors.append(f"web search failed: {outcome}")
                manual.append(
                    Finding(
                        category="document.search_link",
                        title=f"Search by hand: {label}",
                        value=query,
                        source_url=f"https://www.google.com/search?q={quote_plus(query)}",
                        raw={"query": query},
                    )
                )
                continue
            results, engine = outcome
            for r in results:
                url = r.get("url") or ""
                if not url or url in findings or not on_domain(url, domain):
                    continue  # engines that ignore site: return other domains
                if exts and extension(url) not in exts:
                    continue  # engines that ignore filetype: return ordinary pages
                text = f"{r.get('title', '')} {r.get('description', '')}"
                cat, title, sev = classify_result(url, text, label)
                findings[url] = Finding(
                    category=cat,
                    title=title,
                    value=url,
                    severity=sev,
                    source_url=url,
                    raw={"query": query, "engine": engine, "snippet": text[:300]},
                )
        return list(findings.values()) + manual
