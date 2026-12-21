"""Settings an admin can change from the Settings page, on top of PTS_* environment values.

Values saved here win over the environment. Secrets (API keys) are encrypted with a key
derived from PTS_SECRET_KEY. Scanners never read this module directly: the job runner
passes the values in a scan's runtime options, which scanners already read first.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.config import get_settings
from pts.models import AppSetting


@dataclass(frozen=True)
class Field:
    key: str  # Settings attribute name, also the scanner option name
    label: str
    help: str
    group: Literal["keys", "scanning"]
    kind: Literal["secret", "text", "int", "float"] = "text"
    link: str = ""
    minimum: float | None = None
    maximum: float | None = None
    steps: tuple[str, ...] = ()  # "How to get it" / "When to change it", shown on the page

    @property
    def env(self) -> str:
        return f"PTS_{self.key.upper()}"


FIELDS: list[Field] = [
    Field(
        "hibp_api_key",
        "Have I Been Pwned API key",
        "Paid. Adds a second breach and paste source for email checks.",
        "keys",
        "secret",
        "https://haveibeenpwned.com/API/Key",
        steps=(
            "Open haveibeenpwned.com/API/Key and pick a plan (the smallest one is enough).",
            "After paying, copy the key from the email or your HIBP dashboard.",
            "Paste it here and save. Email checks use it from the next scan.",
            "Without it, breaches still come from XposedOrNot, which is free.",
        ),
    ),
    Field(
        "reddit_client_id",
        "Reddit client ID",
        "Reddit blocks scripts without a key. Create a free 'script' app and paste its ID.",
        "keys",
        "secret",
        "https://www.reddit.com/prefs/apps",
        steps=(
            "Sign in to Reddit and open reddit.com/prefs/apps.",
            "Click 'create another app', choose 'script', give it any name.",
            "Use http://localhost:8080 as the redirect URI (it is not used).",
            "The client ID is the short code under the app name. Paste it here.",
            "Paste the 'secret' value into Reddit client secret below.",
        ),
    ),
    Field(
        "reddit_client_secret",
        "Reddit client secret",
        "The secret shown under the same Reddit app.",
        "keys",
        "secret",
        "https://www.reddit.com/prefs/apps",
    ),
    Field(
        "github_token",
        "GitHub token",
        "Optional. Raises GitHub's rate limits. A token with no scopes is enough.",
        "keys",
        "secret",
        "https://github.com/settings/tokens",
        steps=(
            "Open github.com/settings/tokens and generate a fine-grained token.",
            "Choose 'Public repositories (read-only)' and no other permissions.",
            "Copy the token (it starts with github_pat_) and paste it here.",
        ),
    ),
    Field(
        "brave_api_key",
        "Brave Search API key",
        "Optional. Used for people searches when the bundled search can't answer.",
        "keys",
        "secret",
        "https://brave.com/search/api/",
        steps=(
            "Sign up at brave.com/search/api and choose the free plan.",
            "Create an API key in the dashboard and paste it here.",
            "Add 'brave' to Search engine order on the Scanning tab if you removed it.",
        ),
    ),
    Field(
        "search_engines",
        "Search engine order",
        "Comma-separated, tried in order. Choices: searxng, brave, duckduckgo.",
        "scanning",
        steps=(
            "Used by name, address and phone checks to find people-search listings.",
            "searxng is the search engine bundled with the app. Keep it first.",
            "brave is skipped unless a Brave Search key is set.",
            "duckduckgo is a free fallback, but it often limits automated searches.",
        ),
    ),
    Field(
        "concurrency",
        "Sites checked at once",
        "How many sites a username check asks in parallel. Lower it if sites rate-limit you.",
        "scanning",
        "int",
        minimum=1,
        maximum=50,
        steps=(
            "Default is 10. Allowed range: 1 to 50.",
            "Lower it (for example to 4) if many sites show as 'couldn't check' in reports.",
            "Raise it for faster scans on a fast, unrestricted connection.",
        ),
    ),
    Field(
        "timeout",
        "Request timeout (seconds)",
        "How long to wait for each site before giving up.",
        "scanning",
        "float",
        minimum=2,
        maximum=120,
        steps=(
            "Default is 15 seconds. Allowed range: 2 to 120.",
            "Raise it on slow or shared connections, or behind a VPN.",
            "Higher values make scans slower when sites don't answer.",
        ),
    ),
]
FIELD_BY_KEY = {f.key: f for f in FIELDS}
DEFAULTS: dict[str, str] = {"concurrency": "10", "timeout": "15"}


def _cipher() -> Fernet:
    digest = hashlib.sha256(b"pts.app_settings:" + get_settings().secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _encode(field: Field, value: str) -> str:
    return _cipher().encrypt(value.encode()).decode() if field.kind == "secret" else value


def _decode(field: Field, stored: str) -> str:
    if field.kind != "secret":
        return stored
    try:
        return _cipher().decrypt(stored.encode()).decode()
    except InvalidToken:  # PTS_SECRET_KEY changed: treat as unset
        return ""


def env_value(field: Field) -> str:
    return str(getattr(get_settings(), field.key, "") or "")


async def saved_values(session: AsyncSession) -> dict[str, str]:
    rows = (await session.scalars(select(AppSetting))).all()
    out = {}
    for row in rows:
        if (field := FIELD_BY_KEY.get(row.key)) and (value := _decode(field, row.value)):
            out[row.key] = value
    return out


async def runtime_options(session: AsyncSession) -> dict[str, Any]:
    """Saved values, typed, ready to merge under a scan's own options."""
    out: dict[str, Any] = {}
    for key, value in (await saved_values(session)).items():
        kind = FIELD_BY_KEY[key].kind
        out[key] = int(value) if kind == "int" else float(value) if kind == "float" else value
    return out


def mask(value: str) -> str:
    return "•" * 8 + value[-4:] if len(value) > 8 else "•" * 8


async def describe(session: AsyncSession) -> list[dict[str, Any]]:
    """Each field with where its current value comes from, for the Settings page."""
    saved = await saved_values(session)
    rows = []
    for f in FIELDS:
        env = env_value(f)
        if f.key in saved:
            source, value = "saved", saved[f.key]
        elif env:
            source, value = "environment", env
        else:
            source, value = "default", DEFAULTS.get(f.key, "")
        rows.append(
            {
                "field": f,
                "source": source,
                "value": mask(value) if f.kind == "secret" and value else value,
                "saved": saved.get(f.key, "") if f.kind != "secret" else "",
                "set": bool(value),
            }
        )
    return rows


class InvalidSetting(ValueError):
    pass


def _clean(field: Field, raw: str) -> str:
    raw = raw.strip()
    if field.kind in ("int", "float") and raw:
        try:
            number = int(raw) if field.kind == "int" else float(raw)
        except ValueError as exc:
            raise InvalidSetting(f"{field.label} must be a number") from exc
        if field.minimum is not None and number < field.minimum:
            raise InvalidSetting(f"{field.label} must be at least {field.minimum:g}")
        if field.maximum is not None and number > field.maximum:
            raise InvalidSetting(f"{field.label} must be at most {field.maximum:g}")
        return str(number)
    if field.key == "search_engines" and raw:
        engines = [e.strip().lower() for e in raw.split(",") if e.strip()]
        unknown = [e for e in engines if e not in ("searxng", "brave", "duckduckgo")]
        if unknown:
            raise InvalidSetting(f"Unknown search engine: {', '.join(unknown)}")
        return ",".join(engines)
    if len(raw) > 500:
        raise InvalidSetting(f"{field.label} is too long")
    return raw


async def save(
    session: AsyncSession,
    form: dict[str, str],
    clear: set[str],
    user_id: Any = None,
) -> list[str]:
    """Apply a Settings form. Blank secret boxes keep the saved value. Returns changed keys."""
    changed: list[str] = []
    cleaned: dict[str, str] = {}
    for f in FIELDS:
        if f.key in clear:
            continue
        if f.key in form:
            cleaned[f.key] = _clean(f, form[f.key])  # raises before anything is written
    for f in FIELDS:
        row = await session.get(AppSetting, f.key)
        if f.key in clear:
            if row is not None:
                await session.delete(row)
                changed.append(f.key)
            continue
        if f.key not in cleaned:
            continue
        value = cleaned[f.key]
        if f.kind == "secret" and not value:
            continue  # blank password box: keep what is saved
        if not value:
            if row is not None:
                await session.delete(row)
                changed.append(f.key)
            continue
        if row is not None and _decode(f, row.value) == value:
            continue
        if row is None:
            row = AppSetting(key=f.key)
            session.add(row)
        row.value = _encode(f, value)
        row.updated_at = datetime.now(UTC)
        row.updated_by = user_id
        changed.append(f.key)
    return changed
