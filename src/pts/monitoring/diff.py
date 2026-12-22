"""What changed between two results of the same scan."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Findings that describe the scan rather than something exposed about you.
IGNORED_CATEGORIES = {"summary", "people.search_link", "hint", "error"}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def finding_key(f: dict[str, Any]) -> tuple[str, str]:
    return (str(f.get("category", "")), str(f.get("value", "")).strip().lower())


def _relevant(result: dict[str, Any] | None) -> dict[tuple[str, str], dict[str, Any]]:
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for f in (result or {}).get("findings", []) or []:
        if f.get("category") in IGNORED_CATEGORIES:
            continue
        out.setdefault(finding_key(f), f)
    return out


@dataclass
class Changes:
    added: list[dict[str, Any]] = field(default_factory=list)
    removed: list[dict[str, Any]] = field(default_factory=list)

    @property
    def breaches(self) -> list[dict[str, Any]]:
        return [f for f in self.added if f.get("category") == "breach"]

    @property
    def other_added(self) -> list[dict[str, Any]]:
        return [f for f in self.added if f.get("category") != "breach"]

    def __bool__(self) -> bool:
        return bool(self.added or self.removed)


def compare(old: dict[str, Any] | None, new: dict[str, Any] | None) -> Changes:
    """Findings in ``new`` but not ``old`` (added) and the reverse (removed),
    most severe first."""
    before, after = _relevant(old), _relevant(new)

    def order(items):
        return sorted(items, key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 9), f["value"]))

    return Changes(
        added=order(f for k, f in after.items() if k not in before),
        removed=order(f for k, f in before.items() if k not in after),
    )


def describe(findings: list[dict[str, Any]], limit: int = 8) -> str:
    """Short bullet list for a notification body."""
    lines = [f"- {f.get('title', '')}: {f.get('value', '')}"[:200] for f in findings[:limit]]
    if len(findings) > limit:
        lines.append(f"- and {len(findings) - limit} more")
    return "\n".join(lines)
