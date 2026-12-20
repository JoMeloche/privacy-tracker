import asyncio

import httpx
from conftest import csrf_from, login


def _save(client, **fields):
    page = client.get("/settings")
    return client.post(
        "/settings", data={"csrf": csrf_from(page.text), **fields}, follow_redirects=False
    )


def test_settings_page_is_admin_only(make_client):
    from pts.auth.passwords import hash_password
    from pts.db import sessionmaker
    from pts.models import User

    client = make_client()

    async def add_user():
        async with sessionmaker()() as s:
            s.add(User(email="bob@example.com", password_hash=hash_password("bob password 1")))
            await s.commit()

    asyncio.run(add_user())
    login(client, "bob@example.com", "bob password 1")
    assert client.get("/settings").status_code == 403
    assert 'href="/settings"' not in client.get("/").text


def test_save_key_is_encrypted_masked_and_audited(make_client):
    client = make_client()
    login(client)
    page = client.get("/settings")
    assert page.status_code == 200 and "Reddit client ID" in page.text and "Not set" in page.text

    r = _save(client, reddit_client_id="abcdef123456", concurrency="5")
    assert r.status_code == 303 and r.headers["location"] == "/settings?saved=1"

    page = client.get("/settings?saved=1").text
    assert "Settings saved" in page and "abcdef123456" not in page and "3456" in page

    from pts.db import sessionmaker
    from pts.models import AppSetting

    async def stored():
        async with sessionmaker()() as s:
            return (await s.get(AppSetting, "reddit_client_id")).value

    assert "abcdef" not in asyncio.run(stored())

    audit = client.get("/admin/audit").text
    assert "settings.update" in audit and "abcdef123456" not in audit

    # a blank secret box keeps the saved key; "clear" removes it
    _save(client, reddit_client_id="")
    assert "3456" in client.get("/settings").text
    _save(client, clear="reddit_client_id")
    assert "3456" not in client.get("/settings").text


def test_invalid_values_are_rejected(make_client):
    client = make_client()
    login(client)
    r = _save(client, concurrency="500")
    assert r.status_code == 400 and "at most 50" in r.text
    r = _save(client, search_engines="google")
    assert r.status_code == 400 and "Unknown search engine" in r.text


def test_saved_settings_reach_scanners_without_being_stored(
    make_client, run_jobs_inline, monkeypatch
):
    from pts.scanners.echo import EchoScanner

    seen = {}
    original = EchoScanner.run

    async def spy(self, target, options):
        seen.update(options)
        return await original(self, target, options)

    monkeypatch.setattr(EchoScanner, "run", spy)
    client = make_client()
    login(client)
    _save(client, hibp_api_key="hibp-secret-value", timeout="30")
    r = client.post("/api/scans", json={"scanner": "echo", "target": "jo", "purpose": "self"})
    job = client.get(f"/api/scans/{r.json()['id']}").json()
    assert seen["hibp_api_key"] == "hibp-secret-value" and seen["timeout"] == 30.0
    assert "hibp_api_key" not in (job.get("options") or {})


def test_scan_page_hides_scanner_notes(make_client, run_jobs_inline):
    from pts.db import sessionmaker
    from pts.models import ScanJob

    client = make_client()
    login(client)
    r = client.post("/api/scans", json={"scanner": "echo", "target": "jo", "purpose": "self"})
    job_id = r.json()["id"]

    async def add_errors():
        import uuid

        async with sessionmaker()() as s:
            job = await s.get(ScanJob, uuid.UUID(job_id))
            job.result = {**job.result, "errors": ["couldn't check 1 site(s): Tumblr (Boom)"]}
            await s.commit()

    asyncio.run(add_errors())
    page = client.get(f"/scans/{job_id}").text
    assert "Tumblr" not in page and "jo" in page


async def test_dropped_connection_is_retried(make_http):
    from pts.scanners.username import Status, check_site
    from pts.scanners.username_sites import SITES

    calls = {"n": 0}

    def handler(request):
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.RemoteProtocolError("Server disconnected")
        return httpx.Response(200, json={"login": "alice"})

    site = next(s for s in SITES if s.name == "GitHub")
    client = make_http(handler)
    status, _ = await check_site(client, site, "alice")
    await client.aclose()
    assert status is Status.found and calls["n"] == 2


def test_guide_and_scan_form_help(make_client):
    client = make_client()
    login(client)
    guide = client.get("/guide")
    assert (
        guide.status_code == 200 and "Quick guide" in guide.text and "Scan everything" in guide.text
    )
    form = client.get("/scans/new").text
    assert form.count('name="target"') == 1 and "Recommended" in form
    settings = client.get("/settings").text
    assert "How to get it" in settings and "reddit.com/prefs/apps" in settings


def test_single_value_scan_rejects_several_lines(make_client, run_jobs_inline):
    client = make_client()
    login(client)
    page = client.get("/scans/new")
    r = client.post(
        "/scans",
        data={
            "csrf": csrf_from(page.text),
            "scanner": "echo",
            "target": "one\ntwo",
            "purpose": "self",
        },
        follow_redirects=False,
    )
    assert r.status_code == 400 and "one value at a time" in r.text
    r = client.post(
        "/scans",
        data={
            "csrf": csrf_from(page.text),
            "scanner": "echo",
            "target": "\n one \n",
            "purpose": "self",
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
