import asyncio
from datetime import UTC, datetime, timedelta

from conftest import login

from pts import score
from pts.models import JobStatus, ScanJob

T0 = datetime(2026, 12, 1, 12, tzinfo=UTC)


def job(scanner, target, findings, days=0, status=JobStatus.succeeded):
    return ScanJob(
        scanner=scanner,
        target=target,
        purpose="p",
        status=status,
        result={"findings": findings},
        finished_at=T0 + timedelta(days=days),
    )


def f(sev, value, category="account"):
    return {"category": category, "title": "t", "value": value, "severity": sev}


def test_no_scans_means_no_score():
    assert score.compute([]).score is None
    assert score.compute([job("metadata", "/x.jpg", [f("high", "gps")])]).score is None


def test_score_counts_distinct_findings_from_latest_scan_per_target():
    jobs = [
        job("username", "jo", [f("high", "a"), f("medium", "b"), f("low", "c")], days=0),
        # same finding from another scanner counts once
        job(
            "everything",
            "jo\nx@y.z",
            [f("high", "A"), f("info", "d"), f("high", "s", "summary")],
            days=1,
        ),
    ]
    s = score.compute(jobs)
    assert s.counts == {"high": 1, "medium": 1, "low": 1}
    assert s.score == score.score_from_exposure(10 + 4 + 1) == 77
    assert s.grade == "fair"
    assert len(s.history) == 2 and s.history[0].score == s.history[1].score

    # re-scanning "jo" after removals: only the new result counts for that target
    jobs.append(job("username", "JO", [f("low", "c")], days=2))
    jobs.append(job("everything", "jo\nx@y.z", [], days=2))
    s = score.compute(jobs)
    assert s.score == score.score_from_exposure(1) == 98 and s.grade == "good"
    assert len(s.history) == 3 and s.change == 98 - 77


def test_one_point_per_day_and_failed_scans_ignored():
    jobs = [
        job("username", "a", [f("high", "1")], days=0),
        job("username", "b", [f("high", "2")], days=0),
        job("username", "c", [f("high", "3")], days=1, status=JobStatus.failed),
    ]
    s = score.compute(jobs)
    assert len(s.history) == 1 and s.history[0].exposure == 20 and s.score == 71


def test_chart_geometry():
    points = [score.ScorePoint(T0 + timedelta(days=i), v, 0) for i, v in enumerate([0, 50, 100])]
    c = score.chart(points)
    ys = [p["y"] for p in c["points"]]
    assert ys[0] == c["baseline"] and ys[0] > ys[1] > ys[2]
    assert c["points"][0]["x"] == c["left"] and c["points"][-1]["x"] == c["right"]
    assert c["ticks"][0]["date"] == "2026-12-01" and c["ticks"][-1]["date"] == "2026-12-03"


def _add_jobs(email, jobs):
    from sqlalchemy import select

    from pts.db import sessionmaker
    from pts.models import User

    async def go():
        async with sessionmaker()() as s:
            user = await s.scalar(select(User).where(User.email == email))
            for j in jobs:
                j.user_id = user.id
                s.add(j)
            await s.commit()

    asyncio.run(go())


def test_dashboard_and_api_show_score(make_client):
    client = make_client()
    login(client)
    assert "Your privacy score" not in client.get("/").text
    assert client.get("/api/score").json()["score"] is None

    _add_jobs(
        "admin@example.com",
        [
            job("username", "jo", [f("high", "a"), f("high", "b")], days=0),
            job("username", "jo", [f("high", "a")], days=3),
        ],
    )
    page = client.get("/").text
    assert "Your privacy score" in page and '<svg class="score-chart"' in page
    assert "+12 since last time" in page  # 71 -> 83
    data = client.get("/api/score").json()
    assert data["score"] == 83 and data["grade"] == "good"
    assert [p["score"] for p in data["history"]] == [71, 83]
