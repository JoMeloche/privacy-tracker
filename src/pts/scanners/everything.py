"""Scan everything at once: emails, usernames, full names, home addresses, phone numbers
and domains in one search.

The target is free text, one entry per line (commas also separate entries, except on
address lines). Each entry is classified automatically, or callers can pass explicit
lists in options: ``emails``, ``usernames``, ``names``, ``domains``, ``addresses``, ``phones``.
"""

from __future__ import annotations

import asyncio
import re
import unicodedata
from typing import Any

from pts.scanners.base import Finding, Scanner, ScanResult, register
from pts.scanners.email import EMAIL_RE, EmailScanner
from pts.scanners.harvest import DOMAIN_RE, HarvestScanner
from pts.scanners.http import close_client, make_client, setting
from pts.scanners.people import Person, check_person, is_phone
from pts.scanners.username import UsernameScanner

KINDS = ("emails", "usernames", "names", "domains", "addresses", "phones")
ADDRESS_RE = re.compile(r"^\d+[A-Za-z]?(?:-\d+)?\s+\S+.*[A-Za-z]")
MAX_ENTRIES = 25
USERNAME_RE = re.compile(r"^@?[A-Za-z0-9_.-]{2,39}$")


def classify_entries(text: str) -> dict[str, list[str]]:
    """Split free text into emails, domains, names and usernames."""
    out: dict[str, list[str]] = {k: [] for k in KINDS}
    pieces: list[str] = []
    for line in re.split(r"[\n;]+", text):
        line = line.strip()
        if ADDRESS_RE.match(line) and not is_phone(line):
            out["addresses"].append(" ".join(line.split()))  # commas belong to the address
        else:
            pieces += line.split(",")
    for raw in pieces:
        entry = raw.strip()
        if not entry:
            continue
        low = entry.lower().removeprefix("mailto:")
        if is_phone(entry):
            out["phones"].append(entry)
        elif EMAIL_RE.match(low):
            out["emails"].append(low)
        elif " " in entry.strip():
            out["names"].append(" ".join(entry.split()))
        elif DOMAIN_RE.match(re.sub(r"^https?://", "", low).split("/")[0].removeprefix("www.")):
            out["domains"].append(low)
        elif USERNAME_RE.match(entry):
            out["usernames"].append(entry.lstrip("@"))
    return out


def _ascii(s: str) -> str:
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()


def name_to_usernames(name: str) -> list[str]:
    """'Jo Anne Meloche' -> ['joannemeloche', 'jo.meloche', 'jo_meloche', 'jmeloche']"""
    parts = [re.sub(r"[^a-z0-9]", "", _ascii(p)) for p in name.split()]
    parts = [p for p in parts if p]
    if len(parts) < 2:
        return parts
    first, last = parts[0], parts[-1]
    seen: dict[str, None] = {}
    for c in (
        "".join(parts),
        f"{first}{last}",
        f"{first}.{last}",
        f"{first}_{last}",
        f"{first[0]}{last}",
    ):
        if 3 <= len(c) <= 39:
            seen.setdefault(c)
    return list(seen)[:4]


def _group_problems(problems: dict[str, list[str]]) -> list[str]:
    """One line per distinct problem, naming the inputs it affected."""
    lines = []
    for message, inputs in problems.items():
        if message.startswith("Reddit not checked"):
            lines.append(message)  # the same for every username
            continue
        who = ", ".join(inputs[:3]) + (f" and {len(inputs) - 3} more" if len(inputs) > 3 else "")
        lines.append(f"{who}: {message}")
    return lines


def _merge_lists(options: dict[str, Any], target: str) -> dict[str, list[str]]:
    entries = classify_entries(target or "")
    for kind in KINDS:
        extra = options.get(kind) or []
        if isinstance(extra, str):
            extra = classify_entries(extra)[kind] or [extra]
        entries[kind] += [str(x).strip() for x in extra if str(x).strip()]
        unique: dict[str, str] = {}  # keep order, drop duplicates (case-insensitive)
        for x in entries[kind]:
            unique.setdefault(x.lower(), x)
        entries[kind] = list(unique.values())
    return entries


@register
class EverythingScanner(Scanner):
    name = "everything"
    title = "Scan everything"
    description = (
        "Emails, usernames, full names, home addresses, phone numbers and domains in one "
        "search. Enter one per line; each is detected and sent to the right checks."
    )
    target_kind = "mixed"

    async def run(self, target: str, options: dict[str, Any]) -> ScanResult:
        entries = _merge_lists(options, target)
        total = sum(len(v) for v in entries.values())
        label = ", ".join(x for k in KINDS for x in entries[k])[:200] or target.strip()[:200]
        result = ScanResult(
            scanner=self.name, target=label, started_at=self.now(), finished_at=self.now()
        )
        if not total:
            result.errors.append(
                "Nothing to scan: enter emails, usernames, names, addresses, phones or domains"
            )
            return result
        if total > MAX_ENTRIES:
            result.errors.append(f"Only the first {MAX_ENTRIES} entries were scanned")

        # usernames already searched directly don't need a second pass via names or emails
        direct = {u.lower() for u in entries["usernames"]}
        jobs: list[tuple[str, str, Any]] = []  # (input label, via, coroutine factory)
        sub_opts = {k: v for k, v in options.items() if k not in KINDS}
        for email in entries["emails"]:
            local = email.split("@", 1)[0].lower()
            opts = {**sub_opts, "check_local_part": local not in direct, "quiet_missing_keys": True}
            jobs.append((email, "email", lambda e=email, o=opts: EmailScanner().run(e, o)))
        for user in entries["usernames"]:
            jobs.append((user, "username", lambda u=user: UsernameScanner().run(u, sub_opts)))
        for name in entries["names"]:
            for cand in name_to_usernames(name):
                if cand.lower() in direct:
                    continue
                direct.add(cand.lower())
                jobs.append(
                    (name, f"name → {cand}", lambda c=cand: UsernameScanner().run(c, sub_opts))
                )
        for domain in entries["domains"]:
            jobs.append((domain, "domain", lambda d=domain: HarvestScanner().run(d, sub_opts)))
        jobs = jobs[: MAX_ENTRIES * 2]

        person = Person(entries["names"], entries["addresses"], entries["phones"])
        people_errors: list[str] = []

        async def people_check() -> ScanResult:
            client = make_client(sub_opts)
            try:
                found = await check_person(client, person, sub_opts, people_errors)
            finally:
                await close_client(client, sub_opts)
            sub = ScanResult(
                scanner="people", target="", started_at=self.now(), finished_at=self.now()
            )
            sub.findings, sub.errors = found, people_errors
            return sub

        if person.names or person.addresses or person.phones:
            jobs.insert(0, ("name / address / phone", "people", people_check))

        sem = asyncio.Semaphore(int(options.get("parallel_inputs", 3)))

        async def one(factory):
            async with sem:
                return await factory()

        outcomes = await asyncio.gather(*(one(f) for _, _, f in jobs), return_exceptions=True)
        seen_accounts: set[str] = set()
        problems: dict[str, list[str]] = {}  # message -> inputs it happened for
        for (label_, via, _), outcome in zip(jobs, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                problems.setdefault(f"{type(outcome).__name__}: {outcome}", []).append(label_)
                continue
            for e in outcome.errors:
                inputs = problems.setdefault(e, [])
                if label_ not in inputs:
                    inputs.append(label_)
            for f in outcome.findings:
                if f.category == "summary":
                    continue
                if f.category == "account":
                    if f.value in seen_accounts:
                        continue
                    seen_accounts.add(f.value)
                    if via.startswith("name"):
                        f.title += " (guessed from the name, may be someone else)"
                f.raw = {**f.raw, "input": label_, "via": f.raw.get("via") or via}
                result.findings.append(f)

        result.errors.extend(_group_problems(problems))
        if entries["emails"] and not setting(options, "hibp_api_key"):
            result.errors.append(
                "Have I Been Pwned not used (optional, paid): set PTS_HIBP_API_KEY to add it "
                "as a second breach source"
            )

        by_kind = ", ".join(f"{len(v)} {k}" for k, v in entries.items() if v)
        result.findings.append(
            Finding(
                category="summary",
                title=f"Scanned {by_kind}",
                value=f"{len(result.findings)} finding(s)",
                raw={"inputs": entries},
            )
        )
        result.finished_at = self.now()
        return result
