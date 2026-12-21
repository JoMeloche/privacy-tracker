import asyncio
import datetime as dt

from arq import cron
from conftest import csrf_from, login


def test_monitoring_page_flow(make_client, run_jobs_inline, monkeypatch):
    import pts.monitoring.service as svc
    from pts.scanners import SCANNERS

    # the pipeline test scanner makes no network calls
    monkeypatch.setattr(svc, "schedulable_scanners", lambda: [SCANNERS["echo"]])
    monkeypatch.setattr("pts.monitoring.pages.schedulable_scanners", lambda: [SCANNERS["echo"]])
    sent = []

    async def fake_send(session, channel, n, http=None):
        sent.append((channel.kind, n.title))

    monkeypatch.setattr("pts.monitoring.notify.send", fake_send)
    client = make_client()
    login(client)
    page = client.get("/monitoring/")
    assert page.status_code == 200 and "Schedule a scan" in page.text
    csrf = csrf_from(page.text)

    r = client.post(
        "/monitoring/channels",
        data={"csrf": csrf, "kind": "discord", "webhook_url": "https://example.com/x",
              "events": ["breach.new"]},
    )  # fmt: skip
    assert "error=" in str(r.url)
    r = client.post(
        "/monitoring/channels",
        data={"csrf": csrf, "kind": "ntfy", "ntfy_server": "https://ntfy.sh",
              "ntfy_topic": "pts-test", "name": "Phone",
              "events": ["monitor.changes", "scan.finished"]},
    )  # fmt: skip
    assert "Added Phone" in r.text and "ntfy.sh / pts…" in r.text

    r = client.post(
        "/monitoring/monitors",
        data={"csrf": csrf, "scanner": "echo", "target": "jo", "purpose": "self audit",
              "interval_days": "7", "start_now": "true"},
    )  # fmt: skip
    assert "Scheduled" in r.text
    monitors = client.get("/monitoring/api/monitors").json()
    assert len(monitors) == 1 and monitors[0]["last_job_id"]
    job = client.get(f"/api/scans/{monitors[0]['last_job_id']}").json()
    assert job["status"] == "succeeded"
    # first run of a schedule is the baseline: no alert
    assert client.get("/monitoring/api/alerts").json() == []

    # a scan started by hand notifies "scan.finished"
    client.post("/api/scans", json={"scanner": "echo", "target": "x", "purpose": "p"})
    alerts = client.get("/monitoring/api/alerts").json()
    assert alerts[0]["event"] == "scan.finished" and sent == [("ntfy", "Scan finished: x")]

    # the scan page offers to watch it; the link pre-fills the form
    scan_page = client.get(f"/scans/{job['id']}")
    assert "Scheduled scan" in scan_page.text
    channels = client.get("/monitoring/api/channels").json()
    assert channels[0]["sends_to"] == "ntfy.sh / pts…" and "token" not in str(channels)

    mid = monitors[0]["id"]
    client.post(f"/monitoring/monitors/{mid}/toggle", data={"csrf": csrf})
    assert client.get("/monitoring/api/monitors").json()[0]["enabled"] is False
    assert client.delete(f"/monitoring/api/monitors/{mid}").status_code == 204
    assert client.get("/monitoring/api/monitors").json() == []


def test_other_users_cannot_touch_my_schedules(make_client, run_jobs_inline):
    from pts.auth.passwords import hash_password
    from pts.db import sessionmaker
    from pts.models import User

    client = make_client()
    login(client)
    r = client.post(
        "/monitoring/api/monitors",
        json={"scanner": "email", "target": "jo@example.org", "purpose": "mine"},
    )
    assert r.status_code == 201
    mid = r.json()["id"]

    async def add_user():
        async with sessionmaker()() as s:
            s.add(User(email="bob@example.com", password_hash=hash_password("bob password 1")))
            await s.commit()

    asyncio.run(add_user())
    client.cookies.clear()
    login(client, "bob@example.com", "bob password 1")
    assert client.get("/monitoring/api/monitors").json() == []
    assert client.delete(f"/monitoring/api/monitors/{mid}").status_code == 404


async def test_local_cron_runs_jobs_when_due():
    from pts.jobs.local_cron import run_forever

    ran = []

    async def tick(ctx):
        ran.append(clock[0])

    clock = [dt.datetime(2026, 1, 1, 10, 0, 30)]

    async def fake_sleep(seconds):
        clock[0] += dt.timedelta(seconds=seconds)
        if clock[0] > dt.datetime(2026, 1, 1, 10, 40):
            raise asyncio.CancelledError

    job = cron(tick, minute={2, 32})
    try:
        await run_forever([job], now=lambda: clock[0], sleep=fake_sleep)
    except asyncio.CancelledError:
        pass
    assert [t.minute for t in ran] == [2, 32]
