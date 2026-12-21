"""Privacy score: one number from 0 to 100 for how exposed a user is, plus its history.

The score is worked out from the user's own finished scans, so it needs no table of its own
and covers scans run before the feature existed. For every target (scanner + what was
scanned) only the most recent result counts, so re-scanning after a removal raises the score.
Findings that show up in several scans are counted once.

    exposure = sum of severity weights of the distinct findings
    score    = 100 / (1 + exposure / HALF_POINT)

so the score halves when exposure reaches ``HALF_POINT`` and never quite reaches 0.
"""

from __future__ import annotations

import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from pts.models import JobStatus, ScanJob

WEIGHTS = {"high": 10, "medium": 4, "low": 1, "info": 0}
HALF_POINT = 50
# file metadata scans are about one file, not about the person; echo is the pipeline test
EXCLUDED_SCANNERS = {"metadata", "echo"}
IGNORED_CATEGORIES = {"summary"}


@dataclass
class ScorePoint:
    at: datetime
    score: int
    exposure: int


@dataclass
class PrivacyScore:
    score: int | None  # None until the user has a finished scan
    grade: str = ""  # "good", "fair" or "poor"
    label: str = ""
    counts: dict[str, int] = field(default_factory=dict)
    history: list[ScorePoint] = field(default_factory=list)

    @property
    def change(self) -> int | None:
        """Points gained (+) or lost (-) since the previous day with a score."""
        if len(self.history) < 2:
            return None
        return self.history[-1].score - self.history[-2].score

    def as_json(self) -> dict[str, Any]:
        return {
            "score": self.score,
            "grade": self.grade,
            "label": self.label,
            "counts": self.counts,
            "change": self.change,
            "history": [
                {"at": p.at.isoformat(), "score": p.score, "exposure": p.exposure}
                for p in self.history
            ],
        }


def score_from_exposure(exposure: int) -> int:
    return round(100 / (1 + exposure / HALF_POINT))


def grade(score: int) -> tuple[str, str]:
    if score >= 80:
        return "good", "Low exposure"
    if score >= 50:
        return "fair", "Some exposure"
    return "poor", "High exposure"


def _key(finding: dict[str, Any]) -> tuple[str, str]:
    return (str(finding.get("category", "")), str(finding.get("value", "")).strip().lower())


def _distinct(latest: dict[tuple[str, str], list[dict]]) -> dict[tuple[str, str], str]:
    """Distinct findings across the latest result per target, keeping the worst severity."""
    out: dict[tuple[str, str], str] = {}
    for findings in latest.values():
        for f in findings:
            if f.get("category") in IGNORED_CATEGORIES:
                continue
            sev = str(f.get("severity", "info"))
            key = _key(f)
            if WEIGHTS.get(sev, 0) >= WEIGHTS.get(out.get(key, "info"), 0):
                out[key] = sev
    return out


def compute(jobs: list[ScanJob]) -> PrivacyScore:
    """Score and daily history from a user's jobs (any order, unfinished ones are skipped)."""
    done = sorted(
        (
            j
            for j in jobs
            if j.status == JobStatus.succeeded
            and j.result
            and j.finished_at
            and j.scanner not in EXCLUDED_SCANNERS
        ),
        key=lambda j: j.finished_at,
    )
    if not done:
        return PrivacyScore(score=None)

    latest: dict[tuple[str, str], list[dict]] = {}
    by_day: dict[str, ScorePoint] = {}
    distinct: dict[tuple[str, str], str] = {}
    for job in done:
        latest[(job.scanner, job.target.strip().lower())] = job.result.get("findings") or []
        distinct = _distinct(latest)
        exposure = sum(WEIGHTS.get(s, 0) for s in distinct.values())
        # one point per day: the last scan of the day wins
        by_day[job.finished_at.date().isoformat()] = ScorePoint(
            at=job.finished_at, score=score_from_exposure(exposure), exposure=exposure
        )

    history = list(by_day.values())
    current = history[-1].score
    counts = {sev: 0 for sev in ("high", "medium", "low")}
    for sev in distinct.values():
        if sev in counts:
            counts[sev] += 1
    g, label = grade(current)
    return PrivacyScore(score=current, grade=g, label=label, counts=counts, history=history)


async def for_user(session: AsyncSession, user_id: uuid.UUID) -> PrivacyScore:
    jobs = (
        await session.scalars(
            select(ScanJob).where(
                ScanJob.user_id == user_id,
                ScanJob.status == JobStatus.succeeded,
                ScanJob.scanner.not_in(EXCLUDED_SCANNERS),
            )
        )
    ).all()
    return compute(list(jobs))


def chart(history: list[ScorePoint], width: int = 640, height: int = 160) -> dict[str, Any]:
    """SVG geometry for the history line (the template draws it). Y runs 0..100."""
    pad_l, pad_r, pad_t, pad_b = 34, 12, 10, 24
    plot_w, plot_h = width - pad_l - pad_r, height - pad_t - pad_b
    n = len(history)

    def x(i: int) -> float:
        return pad_l + (plot_w * i / (n - 1) if n > 1 else plot_w / 2)

    def y(v: float) -> float:
        return pad_t + plot_h * (1 - v / 100)

    points = [
        {
            "x": round(x(i), 1),
            "y": round(y(p.score), 1),
            "score": p.score,
            "date": p.at.strftime("%Y-%m-%d"),
        }
        for i, p in enumerate(history)
    ]
    # label at most ~6 dates along the axis, always the first and last
    step = max(1, math.ceil(n / 6))
    ticks = [p for i, p in enumerate(points) if i % step == 0 or i == n - 1]
    if len(ticks) > 1 and ticks[-1]["x"] - ticks[-2]["x"] < 60:
        ticks.pop(-2)
    # keep the end labels inside the chart
    ticks = [
        {
            **t,
            "anchor": "start"
            if t["x"] <= pad_l
            else "end"
            if t["x"] >= width - pad_r
            else "middle",
        }
        for t in ticks
    ]
    return {
        "width": width,
        "height": height,
        "left": pad_l,
        "right": width - pad_r,
        "baseline": round(y(0), 1),
        "grid": [{"v": v, "y": round(y(v), 1)} for v in (0, 50, 100)],
        "points": points,
        "line": " ".join(f"{p['x']},{p['y']}" for p in points),
        "ticks": ticks,
    }
