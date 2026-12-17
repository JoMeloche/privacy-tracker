"""Web search for scanners: SearXNG (bundled) first, then Brave (with a key), then DuckDuckGo.

``web_search(query)`` returns ``[{"url", "title", "description"}]`` from the first
engine that answers. The order comes from ``PTS_SEARCH_ENGINES``
(default ``searxng,brave,duckduckgo``); Brave is skipped without ``PTS_BRAVE_API_KEY``.
"""

from __future__ import annotations

from typing import Any

import httpx

from pts.search.engines import (
    SearchUnavailable,
    brave_search,
    duckduckgo_search,
    searxng_search,
)

__all__ = ["SearchUnavailable", "web_search", "engine_order"]


def _settings():
    from pts.config import get_settings

    return get_settings()


def engine_order(options: dict[str, Any] | None = None) -> list[str]:
    raw = (options or {}).get("search_engines") or _settings().search_engines
    return [e.strip().lower() for e in str(raw).split(",") if e.strip()]


async def _searxng_url(options: dict[str, Any]) -> str | None:
    if url := options.get("searxng_url") or _settings().searxng_url:
        return str(url).rstrip("/")
    if not _settings().searxng_embedded:
        return None
    from pts.search.embedded import embedded_searxng

    return await embedded_searxng().url()


async def web_search(
    client: httpx.AsyncClient, query: str, options: dict[str, Any] | None = None
) -> tuple[list[dict[str, str]], str]:
    """Return (results, engine name). Raises SearchUnavailable if every engine failed."""
    options = options or {}
    problems: list[str] = []
    for engine in engine_order(options):
        try:
            if engine == "searxng":
                url = await _searxng_url(options)
                if not url:
                    problems.append("searxng: not installed (run `pts setup-search`)")
                    continue
                return await searxng_search(client, url, query), engine
            if engine == "brave":
                key = options.get("brave_api_key") or _settings().brave_api_key
                if not key:
                    continue
                return await brave_search(client, key, query), engine
            if engine == "duckduckgo":
                return await duckduckgo_search(client, query), engine
            problems.append(f"{engine}: unknown search engine")
        except (SearchUnavailable, httpx.HTTPError) as exc:
            problems.append(f"{engine}: {exc or type(exc).__name__}")
    raise SearchUnavailable("; ".join(problems) or "no search engine configured")
