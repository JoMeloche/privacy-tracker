"""End-to-end through the real app: login, create a campaign, finish a task (dry run)."""

import re


def csrf_from(html: str) -> str:
    return re.search(r'name="csrf" value="([^"]+)"', html).group(1)


def login(client, email="admin@example.com", password="correct horse battery"):
    page = client.get("/login")
    return client.post(
        "/login",
        data={"email": email, "password": password, "csrf": csrf_from(page.text), "next": "/"},
        follow_redirects=False,
    )


def test_removal_pages_dry_run(make_client, run_jobs_inline, monkeypatch, tmp_path):
    monkeypatch.setenv("PTS_REMOVAL_DRY_RUN", "true")
    monkeypatch.setenv("PTS_REMOVAL_EVIDENCE_DIR", str(tmp_path / "ev"))
    from pts.removal.config import get_settings as removal_settings

    removal_settings.cache_clear()
    client = make_client()
    assert login(client).status_code == 303

    page = client.get("/removal/")
    assert page.status_code == 200 and "Dry-run mode" in page.text
    assert 'href="/removal/"' in page.text  # nav link

    form = client.get("/removal/new")
    assert "Spokeo" in form.text
    r = client.post(
        "/removal/new",
        data={
            "csrf": csrf_from(form.text),
            "name": "Me",
            "first_name": "Jane",
            "last_name": "Doe",
            "emails": "jane@example.org",
            "city": "Austin",
            "state": "tx",
            "listing_urls": "https://www.spokeo.com/Jane-Doe/p1\nhttps://unknown.example/x",
            "brokers": ["intelius", "pimeyes", "facecheck"],
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    assert r.headers["location"].endswith("?unmatched=1")
    detail = client.get(r.headers["location"])
    assert "Intelius" in detail.text and "dry run" in detail.text
    assert "1 listing URL(s) didn" in detail.text

    index = client.get("/removal/")
    assert "Opt-outs to finish by hand" in index.text
    assert index.text.count("Finish the opt-out on") == 2  # PimEyes and FaceCheck.ID
    task_id = re.search(r'action="/removal/tasks/([0-9a-f-]+)"', index.text).group(1)
    done = client.post(
        f"/removal/tasks/{task_id}",
        data={"csrf": csrf_from(index.text), "outcome": "completed"},
        follow_redirects=False,
    )
    assert done.status_code == 303
    index = client.get("/removal/")
    assert index.text.count("Finish the opt-out on") == 1

    # "Do all" closes the rest of a group at once; a group can't be bulk-closed differently.
    bad = client.post(
        "/removal/tasks/bulk",
        data={"csrf": csrf_from(index.text), "group": "optouts", "outcome": "completed"},
        follow_redirects=False,
    )
    assert bad.status_code == 400
    bulk = client.post(
        "/removal/tasks/bulk",
        data={"csrf": csrf_from(index.text), "group": "optouts", "outcome": "submitted"},
        follow_redirects=False,
    )
    assert bulk.status_code == 303
    assert "Nothing to do by hand right now" in client.get("/removal/").text

    api = client.get("/removal/api/campaigns").json()
    assert api[0]["counts"] == {"completed": 1, "dry_run": 1, "sent": 1}

    audit = client.get("/admin/audit").text
    assert "removal.email_dry_run" in audit
    removal_settings.cache_clear()


def test_removal_requires_login(make_client):
    client = make_client()
    r = client.get("/removal/", follow_redirects=False)
    assert r.status_code == 303 and "/login" in r.headers["location"]


def test_csrf_required(make_client):
    client = make_client()
    login(client)
    r = client.post("/removal/new", data={"first_name": "a", "last_name": "b", "emails": "a@b.org"})
    assert r.status_code == 400


def test_new_campaign_with_company_groups(make_client, run_jobs_inline, monkeypatch, tmp_path):
    from pts.removal.config import get_settings as removal_settings

    monkeypatch.setenv("PTS_REMOVAL_DRY_RUN", "true")
    monkeypatch.setenv("PTS_REMOVAL_EVIDENCE_DIR", str(tmp_path / "ev"))
    removal_settings.cache_clear()
    client = make_client()
    login(client)
    form = client.get("/removal/new")
    assert 'name="groups" value="data_brokers" checked' in form.text
    assert 'name="groups" value="telecom" >' in form.text  # off by default
    assert form.text.count('name="brokers"') < 60  # upstream companies are grouped, not listed
    r = client.post(
        "/removal/new",
        data={
            "csrf": csrf_from(form.text),
            "name": "Groups",
            "first_name": "Jane",
            "last_name": "Doe",
            "emails": "jane@example.org",
            "city": "Austin",
            "state": "TX",
            "groups": ["data_brokers"],
        },
        follow_redirects=False,
    )
    assert r.status_code == 303, r.text
    detail = client.get(r.headers["location"]).text
    assert "Nuwber Inc" in detail
