"""Shared HTTP client settings for scanners."""

from __future__ import annotations

from typing import Any

import httpx

USER_AGENT = "PrivacyTraceScanner/0.1 (self-audit; +https://github.com/JoMeloche/privacy-tracker)"


def make_client(options: dict[str, Any] | None = None, **kw: Any) -> httpx.AsyncClient:
    """Build the client a scanner uses. Tests pass `options["http_client"]` to inject one."""
    options = options or {}
    if (client := options.get("http_client")) is not None:
        return client
    return httpx.AsyncClient(
        timeout=float(options.get("timeout", 15.0)),
        follow_redirects=True,
        headers={"User-Agent": USER_AGENT, "Accept-Language": "en-US,en;q=0.8"},
        **kw,
    )


async def close_client(client: httpx.AsyncClient, options: dict[str, Any] | None) -> None:
    if (options or {}).get("http_client") is not client:
        await client.aclose()


def setting(options: dict[str, Any] | None, name: str) -> str:
    """Read an optional scanner setting (API key), from options first, then PTS_* settings."""
    if value := (options or {}).get(name):
        return str(value)
    try:
        from pts.config import get_settings

        return str(getattr(get_settings(), name, "") or "")
    except Exception:  # noqa: BLE001  (settings are optional for scanners)
        return ""
